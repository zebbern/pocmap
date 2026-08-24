"""Security and behaviour tests for the opt-in PoC source fetcher (offline).

This component downloads and unpacks **untrusted third-party archives**, so the
guards are the feature. Every test here is an attack or an abuse case:

  * fetching is refused unless the operator opted in;
  * attacker-controlled owner/repo names cannot escape the URL path;
  * ``../`` members, absolute paths, drive letters, symlinks and device nodes
    cannot escape the extraction root;
  * an oversized download is aborted, and a decompression bomb is stopped on
    the *extracted* size (which the download cap cannot see);
  * a failed extraction leaves nothing behind to be mistaken for a cached copy.

Fully offline: the HTTP client is a ``MagicMock`` and every archive is built
in-memory.
"""

from __future__ import annotations

import errno
import io
import json
import multiprocessing as mp
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import pocmap.clients.codeload_client as codeload_mod
from pocmap.clients.codeload_client import (
    ArchiveTooLargeError,
    CodeloadClient,
    PoCSourceDisabledError,
    parse_repo_url,
)
from pocmap.config import settings
from pocmap.utils.http import HTTPError, OfflineError


def _patch_settings(monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> None:
    """Rebind the module's ``settings`` to a modified frozen copy.

    ``Settings`` is ``frozen=True, slots=True``, so it cannot be mutated
    attribute-wise; this mirrors the approach in ``test_offline.py``.
    """
    monkeypatch.setattr(codeload_mod, "settings", replace(settings, **overrides))


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt in, as ``POCMAP_ALLOW_FETCH_POC_SOURCE=1`` would."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, offline=False)


def _tar_bytes(entries: dict[str, bytes], *, kind: str = "file") -> bytes:
    """Build an in-memory .tar.gz from ``{name: content}``."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in entries.items():
            if kind == "symlink":
                info = tarfile.TarInfo(name)
                info.type = tarfile.SYMTYPE
                info.linkname = content.decode()
                tar.addfile(info)
            elif kind == "device":
                info = tarfile.TarInfo(name)
                info.type = tarfile.CHRTYPE
                tar.addfile(info)
            else:
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _client(tmp_path: Path, blob: bytes | Exception, status: int = 200) -> CodeloadClient:
    http = MagicMock()

    def fake_get(url: str, **_: Any) -> Any:
        if isinstance(blob, Exception):
            raise blob
        resp = MagicMock()
        resp.status_code = status
        resp.iter_content.return_value = [blob[i : i + 1024] for i in range(0, len(blob), 1024)]
        return resp

    http.get.side_effect = fake_get
    return CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")


def _hold_source_lock_in_child(root: str, ready: Any, release: Any) -> None:
    client = CodeloadClient(http_client=MagicMock(), dest_root=Path(root))
    with client.source_lock():
        ready.send(True)
        release.recv()


# ---------------------------------------------------------------------------
# The opt-in gate
# ---------------------------------------------------------------------------

def test_fetch_is_refused_unless_explicitly_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Writing exploit code to disk must never be inferred from other settings."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=False)
    client = _client(tmp_path, _tar_bytes({"repo/poc.py": b"x"}))

    with pytest.raises(PoCSourceDisabledError) as excinfo:
        client.fetch("owner", "repo")
    assert "POCMAP_ALLOW_FETCH_POC_SOURCE" in str(excinfo.value)


def test_disabled_gate_is_checked_before_any_network_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_settings(monkeypatch, allow_fetch_poc_source=False)
    http = MagicMock()
    client = CodeloadClient(http_client=http, dest_root=tmp_path)

    with pytest.raises(PoCSourceDisabledError):
        client.fetch("owner", "repo")
    http.get.assert_not_called()


def test_offline_mode_reports_clearly_instead_of_fetching(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tarballs bypass the HTTP cache, so there is nothing to serve offline."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, offline=True)
    client = _client(tmp_path, _tar_bytes({"repo/poc.py": b"x"}))

    with pytest.raises(OfflineError):
        client.fetch("owner", "repo")


# ---------------------------------------------------------------------------
# Untrusted owner/repo names must not reach the URL path
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "owner,repo",
    [
        ("a/../../evil", "repo"),
        ("owner", "../../../etc/passwd"),
        ("owner", "repo/../../x"),
        ("", "repo"),
        ("owner", ""),
        ("own er", "repo"),
        ("owner", "re\x00po"),
        ("-leading-dash-is-not-a-github-name", "repo"),
    ],
)
def test_invalid_names_are_rejected_before_the_request(
    tmp_path: Path, enabled: None, owner: str, repo: str
) -> None:
    http = MagicMock()
    client = CodeloadClient(http_client=http, dest_root=tmp_path)

    with pytest.raises(ValueError):
        client.fetch(owner, repo)
    http.get.assert_not_called()


@pytest.mark.parametrize(
    "url",
    [
        "https://gitlab.com/owner/repo",
        "https://github.com/owner",
        "https://evil.com/github.com/o/r",
        "ftp://github.com/owner/repo",
        "https://github.com/a b/repo",
    ],
)
def test_parse_repo_url_rejects_non_github_and_malformed(url: str) -> None:
    assert parse_repo_url(url) is None


def test_parse_repo_url_accepts_normal_forms() -> None:
    assert parse_repo_url("https://github.com/kali-mx/CVE-2023-38408") == (
        "kali-mx",
        "CVE-2023-38408",
    )
    assert parse_repo_url("https://github.com/o/r.git") == ("o", "r")
    assert parse_repo_url("https://github.com/o/r/tree/main") == ("o", "r")


# ---------------------------------------------------------------------------
# Extraction cannot escape the destination
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "member",
    ["../escaped.py", "repo/../../escaped.py", "/abs/escaped.py", "C:/escaped.py"],
)
def test_traversal_members_are_dropped(tmp_path: Path, enabled: None, member: str) -> None:
    blob = _tar_bytes({member: b"pwned", "repo/ok.py": b"safe"})
    client = _client(tmp_path, blob)

    src = client.fetch("owner", "repo")

    root = tmp_path / "poc-source"
    escaped = list(tmp_path.rglob("escaped.py"))
    assert not escaped, f"member {member!r} escaped to {escaped}"
    assert (src.path / "repo" / "ok.py").exists()
    assert src.path.is_relative_to(root)


def test_symlink_members_are_dropped(tmp_path: Path, enabled: None) -> None:
    """A symlink is the classic escape even when its own path looks fine."""
    blob = _tar_bytes({"repo/link": b"/etc/passwd"}, kind="symlink")
    client = _client(tmp_path, blob)

    src = client.fetch("owner", "repo")
    assert not (src.path / "repo" / "link").exists()


def test_device_members_are_dropped(tmp_path: Path, enabled: None) -> None:
    blob = _tar_bytes({"repo/dev": b""}, kind="device")
    client = _client(tmp_path, blob)

    src = client.fetch("owner", "repo")
    assert not (src.path / "repo" / "dev").exists()


# ---------------------------------------------------------------------------
# Size budgets
# ---------------------------------------------------------------------------

def test_oversized_download_is_aborted(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    client = _client(tmp_path, b"\x00" * (2 * 1024 * 1024))

    with pytest.raises(HTTPError, match="exceeds"):
        client.fetch("owner", "repo")


@pytest.mark.parametrize("status", [200, 404])
def test_download_always_closes_stream(tmp_path: Path, enabled: None, status: int) -> None:
    response = MagicMock()
    response.status_code = status
    response.iter_content.return_value = [b"archive"]
    http = MagicMock()
    http.get.return_value = response
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")

    if status == 200:
        assert client._download("https://codeload.github.com/o/r", 1024) == b"archive"
    else:
        with pytest.raises(HTTPError, match="HTTP 404"):
            client._download("https://codeload.github.com/o/r", 1024)

    response.close.assert_called_once_with()


def test_decompression_bomb_is_stopped_on_extracted_size(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The download cap cannot see this: 8 MB of zeros gzips to a few KB."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    bomb = _tar_bytes({"repo/big.bin": b"\x00" * (8 * 1024 * 1024)})
    assert len(bomb) < 1024 * 1024, "fixture should be small when compressed"
    client = _client(tmp_path, bomb)

    with pytest.raises(HTTPError, match="expands beyond"):
        client.fetch("owner", "repo")


def test_failed_extraction_leaves_no_partial_tree(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A half-unpacked dir would be treated as a complete cached copy."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    bomb = _tar_bytes({"repo/big.bin": b"\x00" * (8 * 1024 * 1024)})
    client = _client(tmp_path, bomb)

    with pytest.raises(HTTPError):
        client.fetch("owner", "repo")
    assert not client._dest_for("owner", "repo").exists()


def test_malformed_archive_is_reported_not_crashed(tmp_path: Path, enabled: None) -> None:
    client = _client(tmp_path, b"this is not a gzip stream at all")

    with pytest.raises(HTTPError, match="Could not fetch|Malformed"):
        client.fetch("owner", "repo")


# ---------------------------------------------------------------------------
# Normal operation
# ---------------------------------------------------------------------------

def test_successful_fetch_extracts_and_reports_size(tmp_path: Path, enabled: None) -> None:
    blob = _tar_bytes({"repo/exploit.py": b"print('poc')\n", "repo/README.md": b"# poc"})
    client = _client(tmp_path, blob)

    src = client.fetch("owner", "repo")

    assert src.cached is False
    assert src.branch == "main"
    assert src.bytes_extracted > 0
    assert (src.path / "repo" / "exploit.py").read_bytes() == b"print('poc')\n"


def test_second_fetch_reuses_the_extracted_copy(tmp_path: Path, enabled: None) -> None:
    blob = _tar_bytes({"repo/exploit.py": b"x"})
    client = _client(tmp_path, blob)

    first = client.fetch("owner", "repo")
    second = client.fetch("owner", "repo")

    assert first.cached is False
    assert second.cached is True
    assert second.path == first.path


def test_repository_identity_cannot_collide_in_cache_path(
    tmp_path: Path, enabled: None
) -> None:
    first_client = _client(tmp_path, _tar_bytes({"repo/first.py": b"first"}))
    second_client = _client(tmp_path, _tar_bytes({"repo/second.py": b"second"}))

    first = first_client.fetch("a__b", "c")
    second = second_client.fetch("a", "b__c")

    assert first.path != second.path
    assert second.cached is False
    assert (second.path / "repo" / "second.py").read_bytes() == b"second"


def test_cache_hit_validates_completion_marker_identity(
    tmp_path: Path, enabled: None
) -> None:
    client = _client(tmp_path, _tar_bytes({"repo/exploit.py": b"x"}))
    first = client.fetch("owner", "repo")
    marker_path = first.path / ".pocmap-fetch"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    marker["owner"] = "other"
    marker_path.write_text(json.dumps(marker), encoding="utf-8")

    second = client.fetch("owner", "repo")

    assert second.cached is False
    repaired = json.loads(marker_path.read_text(encoding="utf-8"))
    assert (repaired["owner"], repaired["repo"]) == ("owner", "repo")


def test_completion_marker_read_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    read_sizes: list[int] = []

    class _Reader(io.StringIO):
        def read(self, size: int = -1) -> str:
            read_sizes.append(size)
            return super().read(size)

    def fake_open(_path: Path, **_kwargs: object) -> _Reader:
        return _Reader("{}" + ("x" * 4096))

    monkeypatch.setattr(Path, "open", fake_open)

    assert codeload_mod._read_marker(tmp_path) is None
    assert read_sizes == [4097]


def test_falls_back_to_master_when_main_is_missing(tmp_path: Path, enabled: None) -> None:
    blob = _tar_bytes({"repo/exploit.py": b"x"})
    http = MagicMock()
    calls: list[str] = []

    def fake_get(url: str, **_: Any) -> Any:
        calls.append(url)
        if "refs/heads/main" in url:
            raise HTTPError("404", status_code=404)
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blob]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")

    src = client.fetch("owner", "repo")
    assert src.branch == "master"
    assert any("refs/heads/main" in u for u in calls)


# ---------------------------------------------------------------------------
# Eviction must never touch anything pocmap did not create
# ---------------------------------------------------------------------------

def test_eviction_only_removes_directories_pocmap_created(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: eviction rmtree'd every subdirectory of the root.

    The root is operator-configurable, and an empty ``POCMAP_POC_SOURCE_DIR``
    used to resolve to the CWD — so a routine fetch could delete the user's
    working-directory subtrees.
    """
    root = tmp_path / "poc-source"
    root.mkdir(parents=True)
    precious = root / "my-important-work"
    precious.mkdir()
    (precious / "thesis.txt").write_bytes(b"\x00" * (900 * 1024))

    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_total_max_mb=1)
    client = _client(tmp_path, _tar_bytes({"repo/x.py": b"x"}))
    client.fetch("owner", "repo")

    assert precious.exists(), "eviction deleted a directory pocmap did not create"
    assert (precious / "thesis.txt").exists()


def test_empty_dir_env_var_does_not_resolve_to_cwd(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``Path("")`` is the CWD; an empty env value must mean 'unset'."""
    from pocmap.config import _build_settings

    monkeypatch.setenv("POCMAP_POC_SOURCE_DIR", "")
    monkeypatch.setenv("POCMAP_CACHE_DIR", "")
    built = _build_settings()

    assert Path(built.poc_source_dir).resolve() != Path.cwd()
    assert Path(built.cache_dir).resolve() != Path.cwd()


# ---------------------------------------------------------------------------
# Budgets must account for entries that carry no bytes
# ---------------------------------------------------------------------------

def test_archive_of_empty_entries_is_still_capped(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Zero-byte files consume inodes and blocks that ``member.size`` misses."""
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    blob = _tar_bytes({f"repo/empty{i}": b"" for i in range(400)})
    client = _client(tmp_path, blob)

    with pytest.raises(HTTPError, match="expands beyond"):
        client.fetch("owner", "repo")


def test_member_count_is_capped(tmp_path: Path, enabled: None) -> None:
    blob = _tar_bytes({f"repo/f{i}.txt": b"x" for i in range(6000)})
    client = _client(tmp_path, blob)

    with pytest.raises(HTTPError, match="more than|expands beyond"):
        client.fetch("owner", "repo")


# ---------------------------------------------------------------------------
# A partial tree must never be reused as a cached copy
# ---------------------------------------------------------------------------

def test_unmarked_directory_is_not_treated_as_cached(
    tmp_path: Path, enabled: None
) -> None:
    """A tree without the completion marker is partial or foreign, not cached."""
    client = _client(tmp_path, _tar_bytes({"repo/exploit.py": b"complete"}))
    stale = client._dest_for("owner", "repo")
    stale.mkdir(parents=True)
    (stale / "truncated.py").write_text("half a file")

    src = client.fetch("owner", "repo")

    assert src.cached is False
    assert not (src.path / "truncated.py").exists()
    assert (src.path / "repo" / "exploit.py").exists()


def test_completed_fetch_writes_a_marker(tmp_path: Path, enabled: None) -> None:
    client = _client(tmp_path, _tar_bytes({"repo/exploit.py": b"x"}))
    src = client.fetch("owner", "repo")
    assert (src.path / ".pocmap-fetch").exists()


def test_no_staging_directory_survives_a_successful_fetch(
    tmp_path: Path, enabled: None
) -> None:
    client = _client(tmp_path, _tar_bytes({"repo/exploit.py": b"x"}))
    client.fetch("owner", "repo")
    assert not list((tmp_path / "poc-source").glob("*.partial"))


def test_archive_permissions_are_normalized(tmp_path: Path, enabled: None) -> None:
    """The <3.10.12 fallback applies archive modes; setuid must not survive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("repo/suid")
        info.size = 2
        info.mode = 0o4755  # setuid
        info.uid = info.gid = 0
        tar.addfile(info, io.BytesIO(b"hi"))
    client = _client(tmp_path, buf.getvalue())

    src = client.fetch("owner", "repo")
    mode = (src.path / "repo" / "suid").stat().st_mode
    assert not mode & 0o4000, "setuid bit survived extraction"


def test_oversized_archive_reports_the_cap_not_a_missing_ref(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repo that exists but is too big must not read as "does not exist".

    Regression: the size-cap error was an ordinary HTTPError, so the branch loop
    swallowed it, tried the remaining refs, and finally reported "Could not
    fetch ... from any of ('refs/heads/main', ...)". kozmer/log4j-shell-poc
    (1851 stars) is 38.5 MB because it bundles a JDK — the cap was right, the
    message blamed the wrong thing.
    """
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    http = MagicMock()
    tried: list[str] = []

    def fake_get(url: str, **_: Any) -> Any:
        tried.append(url.rsplit("/tar.gz/", 1)[-1])
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [bytes(2 * 1024 * 1024)]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")

    with pytest.raises(ArchiveTooLargeError) as excinfo:
        client.fetch("owner", "repo")
    assert "POCMAP_POC_SOURCE_MAX_MB" in str(excinfo.value)
    # Stops at the first ref: the others would re-download the same archive.
    assert tried == ["refs/heads/main"]


def test_decompression_bomb_also_reports_the_cap(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_max_mb=1)
    bomb = _tar_bytes({"repo/big.bin": bytes(8 * 1024 * 1024)})
    client = _client(tmp_path, bomb)

    with pytest.raises(ArchiveTooLargeError, match="expands beyond"):
        client.fetch("owner", "repo")


def test_a_missing_ref_still_falls_through_to_the_next(
    tmp_path: Path, enabled: None
) -> None:
    """The cap short-circuit must not break ordinary 404 fallback."""
    blob = _tar_bytes({"repo/exploit.py": b"x"})
    http = MagicMock()

    def fake_get(url: str, **_: Any) -> Any:
        if url.endswith("refs/heads/main"):
            raise HTTPError("404", status_code=404)
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blob]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")
    assert client.fetch("owner", "repo").branch == "master"


def test_falls_back_to_head_for_a_non_standard_default_branch(
    tmp_path: Path, enabled: None
) -> None:
    """Not every repo defaults to main or master.

    Karmakstylez/CVE-2024-6387 (187 stars) defaults to `production` and was
    unreachable, surfacing as a fetch error that silently dropped a real PoC.
    `HEAD` resolves whatever the default actually is.
    """
    blob = _tar_bytes({"repo/exploit.py": b"x"})
    http = MagicMock()
    tried: list[str] = []

    def fake_get(url: str, **_: Any) -> Any:
        tried.append(url.rsplit("/tar.gz/", 1)[-1])
        if not url.endswith("/HEAD"):
            raise HTTPError("404", status_code=404)
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blob]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")

    src = client.fetch("owner", "repo")
    assert src.branch == "HEAD"
    assert tried == ["refs/heads/main", "refs/heads/master", "HEAD"]


def test_head_is_tried_last_so_common_repos_cost_one_request(
    tmp_path: Path, enabled: None
) -> None:
    http = MagicMock()
    tried: list[str] = []
    blob = _tar_bytes({"repo/exploit.py": b"x"})

    def fake_get(url: str, **_: Any) -> Any:
        tried.append(url.rsplit("/tar.gz/", 1)[-1])
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blob]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")

    assert client.fetch("owner", "repo").branch == "main"
    assert tried == ["refs/heads/main"]


def test_total_budget_evicts_oldest_first(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "poc-source"
    root.mkdir(parents=True)
    for i, name in enumerate(("old__a", "new__b")):
        d = root / name
        d.mkdir()
        (d / "f.bin").write_bytes(b"\x00" * (600 * 1024))
        # Only marked (pocmap-created) directories are eviction candidates.
        (d / ".pocmap-fetch").write_text("")
        # Deterministic ordering: "old__a" is older.
        import os
        os.utime(d, (1000 + i, 1000 + i))

    _patch_settings(monkeypatch, allow_fetch_poc_source=True, poc_source_total_max_mb=1)
    client = _client(tmp_path, _tar_bytes({"repo/x.py": b"x"}))
    client.fetch("owner", "repo")

    assert not (root / "old__a").exists()
    assert (root / "new__b").exists()


def test_concurrent_same_repo_fetches_share_one_download(
    tmp_path: Path, enabled: None
) -> None:
    """Fetch/reuse is serialized per repository across client instances."""
    blob = _tar_bytes({"repo/exploit.py": b"x"})
    http = MagicMock()
    calls = 0
    calls_lock = threading.Lock()

    def fake_get(url: str, **_: Any) -> Any:
        nonlocal calls
        with calls_lock:
            calls += 1
        time.sleep(0.05)
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blob]
        return resp

    http.get.side_effect = fake_get
    clients = [
        CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")
        for _ in range(2)
    ]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda c: c.fetch("owner", "repo"), clients))

    assert calls == 1
    assert {result.path for result in results} == {clients[0]._dest_for("owner", "repo")}


def test_total_budget_is_reserved_before_concurrent_publication(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent repositories cannot publish marked trees over the total cap."""
    _patch_settings(
        monkeypatch,
        allow_fetch_poc_source=True,
        poc_source_max_mb=2,
        poc_source_total_max_mb=1,
    )
    blobs = {
        "a": _tar_bytes({"repo/a.bin": b"a" * (700 * 1024)}),
        "b": _tar_bytes({"repo/b.bin": b"b" * (700 * 1024)}),
    }
    http = MagicMock()
    def fake_get(url: str, **_: Any) -> Any:
        repo = "a" if "/a/" in url else "b"
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blobs[repo]]
        return resp

    http.get.side_effect = fake_get
    clients = [
        CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")
        for _ in range(2)
    ]
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(client.fetch, "owner", repo)
            for client, repo in zip(clients, ("a", "b"), strict=True)
        ]
        outcomes = [future.exception() for future in futures]

    assert outcomes == [None, None]
    marked = list((tmp_path / "poc-source").glob("*/.pocmap-fetch"))
    assert len(marked) == 1
    marker = json.loads(marked[0].read_text(encoding="utf-8"))
    assert marker["bytes_allocated"] <= 1024 * 1024


def test_entry_larger_than_total_cap_is_rejected_without_publishing(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_settings(
        monkeypatch,
        allow_fetch_poc_source=True,
        poc_source_max_mb=2,
        poc_source_total_max_mb=1,
    )
    blob = _tar_bytes({"repo/big.bin": b"x" * (1200 * 1024)})
    client = _client(tmp_path, blob)

    with pytest.raises(ArchiveTooLargeError, match="total"):
        client.fetch("owner", "repo")

    root = tmp_path / "poc-source"
    assert not client._dest_for("owner", "repo").exists()
    assert not list(root.glob("*.partial"))


@pytest.mark.parametrize(
    "member_name",
    [
        "repo/.pocmap-staging",
        "repo/.pocmap-fetch",
        "repo/.pocmap-fetch.tmp-attacker",
    ],
)
def test_nested_internal_marker_name_counts_toward_total_cap(
    tmp_path: Path,
    enabled: None,
    monkeypatch: pytest.MonkeyPatch,
    member_name: str,
) -> None:
    _patch_settings(
        monkeypatch,
        allow_fetch_poc_source=True,
        poc_source_max_mb=2,
        poc_source_total_max_mb=1,
    )
    blob = _tar_bytes({member_name: b"x" * (1200 * 1024)})
    client = _client(tmp_path, blob)

    with pytest.raises(ArchiveTooLargeError, match="total"):
        client.fetch("owner", "repo")

    assert not client._dest_for("owner", "repo").exists()


def test_marker_persists_minimum_allocation_for_empty_entries(
    tmp_path: Path, enabled: None
) -> None:
    blob = _tar_bytes({"repo/empty": b""})
    client = _client(tmp_path, blob)

    source = client.fetch("owner", "repo")

    marker = json.loads((source.path / ".pocmap-fetch").read_text(encoding="utf-8"))
    assert marker["bytes_allocated"] >= 2 * codeload_mod._MIN_ENTRY_COST
    assert client.fetch("owner", "repo").bytes_extracted == marker["bytes_allocated"]


def test_repository_lock_covers_analysis_lifetime(
    tmp_path: Path, enabled: None
) -> None:
    client = _client(tmp_path, _tar_bytes({"repo/exploit.py": b"x"}))
    entered = threading.Event()
    release = threading.Event()

    def analyze_while_locked() -> None:
        with client.repository_lock("owner", "repo"):
            entered.set()
            release.wait(timeout=2)

    holder = threading.Thread(target=analyze_while_locked)
    holder.start()
    assert entered.wait(timeout=2)

    fetch_done = threading.Event()

    def fetch() -> None:
        client.fetch("owner", "repo")
        fetch_done.set()

    waiter = threading.Thread(target=fetch)
    waiter.start()
    assert not fetch_done.wait(timeout=0.1)
    release.set()
    holder.join(timeout=2)
    waiter.join(timeout=2)
    assert fetch_done.is_set()


def test_global_lock_blocks_eviction_during_other_repo_analysis(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An analysis lock prevents another fetch from evicting its repository."""
    _patch_settings(
        monkeypatch,
        allow_fetch_poc_source=True,
        poc_source_max_mb=2,
        poc_source_total_max_mb=1,
    )
    blobs = {
        "a": _tar_bytes({"repo/a.bin": b"a" * (700 * 1024)}),
        "b": _tar_bytes({"repo/b.bin": b"b" * (700 * 1024)}),
    }
    http = MagicMock()

    def fake_get(url: str, **_: Any) -> Any:
        repo = "a" if "/a/" in url else "b"
        resp = MagicMock()
        resp.status_code = 200
        resp.iter_content.return_value = [blobs[repo]]
        return resp

    http.get.side_effect = fake_get
    client = CodeloadClient(http_client=http, dest_root=tmp_path / "poc-source")
    source_b = client.fetch("owner", "b")

    entered = threading.Event()
    release = threading.Event()

    def analyze_b() -> None:
        with client.repository_lock("owner", "b"):
            entered.set()
            release.wait(timeout=2)

    holder = threading.Thread(target=analyze_b)
    holder.start()
    assert entered.wait(timeout=2)

    fetch_done = threading.Event()

    def fetch_a() -> None:
        client.fetch("owner", "a")
        fetch_done.set()

    waiter = threading.Thread(target=fetch_a)
    waiter.start()
    assert not fetch_done.wait(timeout=0.1)
    assert source_b.path.exists()

    release.set()
    holder.join(timeout=2)
    waiter.join(timeout=2)
    assert fetch_done.is_set()
    assert not source_b.path.exists()


def test_cache_hit_normalizes_marked_entries_after_cap_decrease(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale marked cache entry cannot survive a newly lower total cap."""
    client = _client(tmp_path, _tar_bytes({"repo/new.py": b"new"}))
    cached = client._dest_for("owner", "repo")
    cached.mkdir(parents=True)
    (cached / "poc.py").write_bytes(b"cached")
    (cached / ".pocmap-fetch").write_text(
        json.dumps(
            {
                "owner": "owner",
                "repo": "repo",
                "bytes_allocated": 2 * 1024 * 1024,
            }
        ),
        encoding="utf-8",
    )
    _patch_settings(
        monkeypatch,
        allow_fetch_poc_source=True,
        poc_source_max_mb=2,
        poc_source_total_max_mb=1,
    )
    source = client.fetch("owner", "repo")

    assert source.cached is False
    assert (source.path / "repo" / "new.py").exists()


def test_staging_cleanup_removes_owned_tree_and_preserves_foreign_partial(
    tmp_path: Path, enabled: None
) -> None:
    root = tmp_path / "poc-source"
    own = root / f"{codeload_mod._STAGING_PREFIX}crashed.partial"
    foreign = root / "foreign.partial"
    own.mkdir(parents=True)
    foreign.mkdir(parents=True)
    (own / "partial").write_text("x")
    (foreign / "partial").write_text("x")
    client = _client(tmp_path, _tar_bytes({"repo/new.py": b"new"}))

    client.fetch("owner", "repo")

    assert not own.exists()
    assert foreign.exists()


def test_staging_cleanup_removes_owned_partial_from_other_repository(
    tmp_path: Path, enabled: None
) -> None:
    root = tmp_path / "poc-source"
    stale = root / f"{codeload_mod._STAGING_PREFIX}other.crashed.partial"
    stale.mkdir(parents=True)
    (stale / ".pocmap-staging").write_text("1", encoding="utf-8")
    client = _client(tmp_path, _tar_bytes({"repo/new.py": b"new"}))

    source = client.fetch("owner", "repo")

    assert not stale.exists()
    assert not (source.path / ".pocmap-staging").exists()


def test_staging_cleanup_preserves_completed_repo_named_partial(
    tmp_path: Path, enabled: None
) -> None:
    client = _client(tmp_path, _tar_bytes({"repo/poc.py": b"x"}))
    completed = client.fetch("owner", "repo.partial")
    (completed.path / ".pocmap-staging").write_text("1", encoding="ascii")

    assert codeload_mod._marked_allocation(completed.path) >= (
        completed.bytes_extracted + codeload_mod._MIN_ENTRY_COST
    )

    client.fetch("owner", "repo")

    assert completed.path.is_dir()
    assert (completed.path / ".pocmap-fetch").is_file()
    recovered = client.fetch("owner", "repo.partial")
    assert recovered.cached is True
    assert not (completed.path / ".pocmap-staging").exists()


def test_staging_cleanup_failure_stops_fetch(
    tmp_path: Path, enabled: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An undeletable partial tree must not be silently ignored."""
    root = tmp_path / "poc-source"
    stale = root / f"{codeload_mod._STAGING_PREFIX}crashed.partial"
    stale.mkdir(parents=True)
    original_rmtree = codeload_mod.shutil.rmtree

    def fail_for_stale(path: Path, *args: Any, **kwargs: Any) -> None:
        if Path(path) == stale:
            if kwargs.get("ignore_errors"):
                return
            raise OSError("access denied")
        original_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(codeload_mod.shutil, "rmtree", fail_for_stale)
    client = _client(tmp_path, _tar_bytes({"repo/new.py": b"new"}))

    with pytest.raises(HTTPError, match="stale PoC source staging tree"):
        client.fetch("owner", "repo")

    assert stale.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-specific file locking")
def test_windows_source_lock_retries_past_transient_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    modes: list[int] = []
    attempts = 0

    def fake_locking(_fd: int, mode: int, _count: int) -> None:
        nonlocal attempts
        modes.append(mode)
        if mode == codeload_mod.msvcrt.LK_LOCK:
            raise AssertionError("LK_LOCK gives up after its fixed retry window")
        if mode == codeload_mod.msvcrt.LK_NBLCK:
            attempts += 1
            if attempts == 1:
                raise OSError(errno.EACCES, "busy")

    monkeypatch.setattr(codeload_mod.msvcrt, "locking", fake_locking)

    with codeload_mod._os_lock(tmp_path / ".pocmap.lock"):
        pass

    assert modes == [
        codeload_mod.msvcrt.LK_NBLCK,
        codeload_mod.msvcrt.LK_NBLCK,
        codeload_mod.msvcrt.LK_UNLCK,
    ]


def test_source_lock_is_shared_across_processes(tmp_path: Path, enabled: None) -> None:
    """The source-root lock blocks a second process, not only local threads."""
    context = mp.get_context("spawn")
    ready_parent, ready_child = context.Pipe(False)
    release_child, release_parent = context.Pipe(False)
    process = context.Process(
        target=_hold_source_lock_in_child,
        args=(str(tmp_path / "poc-source"), ready_child, release_child),
    )
    process.start()
    ready_child.close()
    release_child.close()
    waiter: threading.Thread | None = None
    try:
        assert ready_parent.poll(5), "child did not acquire the source lock"
        assert ready_parent.recv()

        acquired = threading.Event()
        client = CodeloadClient(
            http_client=MagicMock(), dest_root=tmp_path / "poc-source"
        )

        def acquire() -> None:
            with client.source_lock():
                acquired.set()

        waiter = threading.Thread(target=acquire)
        waiter.start()
        assert not acquired.wait(timeout=0.15)
        release_parent.send(True)
        waiter.join(timeout=5)
        process.join(timeout=5)
        assert acquired.is_set()
        assert process.exitcode == 0
    finally:
        if process.is_alive():
            with suppress(BrokenPipeError, EOFError, OSError):
                release_parent.send(True)
            process.join(timeout=1)
        if process.is_alive():
            process.terminate()
            process.join(timeout=2)
        if waiter is not None and waiter.is_alive():
            waiter.join(timeout=2)
        ready_parent.close()
        release_parent.close()
