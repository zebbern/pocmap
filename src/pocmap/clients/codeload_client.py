"""Opt-in fetcher for GitHub PoC repository source, via codeload tarballs.

Why this exists
---------------
``find_github_pocs`` can only ever return *links*: the indexes it reads
(Nomi-sec, TrickestCVE) list repositories that mention a CVE, which is not the
same as repositories that exploit it. Trickest lists in particular are full of
personal repos that merely name-drop the CVE. Reading the source is the only
way to tell a real PoC from a lead.

``codeload.github.com`` serves repository tarballs and is not metered by the
REST API rate limit, so this also sidesteps the 60-requests/hour unauthenticated
budget that makes per-repo API enrichment expensive.

Safety posture
--------------
This downloads and unpacks **untrusted third-party exploit code**, so it is:

* **Off unless explicitly enabled** — ``POCMAP_ALLOW_FETCH_POC_SOURCE=1``. Never
  inferred from another setting. Endpoint protection commonly quarantines
  exploit source, so the operator has to opt in knowingly (an isolated VM or
  research host is the intended environment).
* **Never executed.** Files are written to disk and read as bytes. Nothing in
  pocmap runs, imports, or evaluates fetched content.
* **Routed through** :class:`~pocmap.utils.http.HTTPClient`, so the SSRF guard,
  per-hop redirect re-validation and DNS-rebinding check all apply — a raw
  ``urllib.request.urlopen`` would bypass every one of them.
* **Bounded** on the download, on the extracted size (a small ``.tar.gz`` can
  expand to gigabytes), on member count, and on total on-disk usage.
* **Traversal-proof**: extraction uses tarfile's ``data`` filter where
  available, plus an independent per-member path check, so neither ``../``
  members nor absolute paths, symlinks or device nodes can escape the target.
"""

from __future__ import annotations

import errno
import io
import json
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from pocmap.config import settings
from pocmap.utils.http import HTTPClient, HTTPError, OfflineError
from pocmap.utils.paths import safe_path

logger = logging.getLogger(__name__)

CODELOAD_BASE = "https://codeload.github.com"

# GitHub owner/repo grammar. These names arrive from third-party indexes and
# anyone can create a repository, so they are untrusted input interpolated into
# a URL path: without this, ``owner="a/../../evil"`` would redirect the fetch.
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")

# Refs to try, in order. ``HEAD`` resolves whatever the repository's default
# branch actually is, so it covers the ones that use neither convention —
# Karmakstylez/CVE-2024-6387 defaults to "production" and was unreachable
# without it. It is last so the common cases still take one request.
_REFS = ("refs/heads/main", "refs/heads/master", "HEAD")

# Guards a tarball with a huge number of tiny entries, which exhausts inodes
# and wall-clock rather than bytes.
_MAX_MEMBERS = 5_000

# Minimum accounted cost per archive entry. A file of 0 bytes still consumes a
# disk block and an inode, so charging only ``member.size`` lets an archive of
# empty entries bypass both the per-repo and the total budget.
_MIN_ENTRY_COST = 4096

# Written into a completed extraction. Its presence means "pocmap created this
# and finished writing it" — it gates both cache reuse and eviction, so a
# partially written or foreign directory is never mistaken for either.
_MARKER = ".pocmap-fetch"

# Extraction happens here, then renames onto the destination.
_STAGING_PREFIX = ".pocmap-staging-"
_STAGING_SUFFIX = ".partial"
_STAGING_MARKER = ".pocmap-staging"
_WINDOWS_LOCK_RETRY_SECONDS = 0.1

_BYTES_PER_MB = 1024 * 1024

# One lock serializes all opt-in source work. The RLock keeps nested fetch calls
# re-entrant in the verification service; the OS lock extends that invariant
# across processes without unbounded per-repository lock state or lock files.
_PROCESS_CACHE_LOCK = threading.RLock()
_HELD_CACHE_LOCK = threading.local()


class PoCSourceDisabledError(RuntimeError):
    """Raised when fetching is attempted without the operator opting in."""


class ArchiveTooLargeError(HTTPError):
    """Raised when a repository exceeds the configured per-repo size cap.

    Distinct from a generic :class:`HTTPError` because the two mean opposite
    things to the branch-retry loop: a 404 means "try the next ref", while this
    means "the ref resolved fine and the content is too big" — retrying other
    refs just re-downloads the same oversized archive and then reports
    "could not fetch from any of (...)", which points at the wrong cause.
    """


@dataclass(frozen=True)
class FetchedSource:
    """A PoC repository unpacked on disk.

    Attributes:
        owner: GitHub owner/organization.
        repo: Repository name.
        path: Directory the source was extracted into.
        branch: Branch that resolved (``main``/``master``), or ``None`` when cached.
        bytes_extracted: Total extracted size, in bytes.
        cached: Whether this call reused an already-fetched copy.
    """

    owner: str
    repo: str
    path: Path
    branch: str | None
    bytes_extracted: int
    cached: bool


def parse_repo_url(url: str) -> tuple[str, str] | None:
    """Extract a validated ``(owner, repo)`` from a GitHub repository URL.

    Returns *None* for anything that is not a plain ``github.com/owner/repo``
    URL, or whose components fail :data:`_NAME_RE`. Rejecting here is what keeps
    attacker-controlled names out of the request path.
    """
    if not url.startswith(("https://github.com/", "http://github.com/")):
        return None
    tail = url.split("github.com/", 1)[1].strip("/")
    parts = tail.split("/")
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not _NAME_RE.match(owner) or not _NAME_RE.match(repo):
        return None
    return owner, repo


class CodeloadClient:
    """Downloads and unpacks GitHub repository tarballs.

    Args:
        http_client: Optional HTTP client (must be SSRF-guarded).
        dest_root: Override for the extraction root (defaults to
            ``settings.poc_source_dir``).

    Example::

        client = CodeloadClient()
        src = client.fetch("kali-mx", "CVE-2023-38408")   # needs the opt-in flag
        print(src.path, src.bytes_extracted)
    """

    def __init__(
        self,
        http_client: HTTPClient | None = None,
        dest_root: Path | None = None,
    ) -> None:
        self._client = http_client or HTTPClient(headers=settings.default_headers)
        self._dest_root = Path(dest_root) if dest_root else Path(settings.poc_source_dir)

    # -- Public API --

    @staticmethod
    def is_enabled() -> bool:
        """Whether the operator opted in to writing PoC source to disk."""
        return bool(settings.allow_fetch_poc_source)

    def fetch(self, owner: str, repo: str, *, force: bool = False) -> FetchedSource:
        """Download and extract ``owner/repo`` into the source directory.

        Args:
            owner: GitHub owner/organization.
            repo: Repository name.
            force: Re-fetch even if a copy already exists.

        Returns:
            A :class:`FetchedSource` describing what is on disk.

        Raises:
            PoCSourceDisabledError: ``POCMAP_ALLOW_FETCH_POC_SOURCE`` is not set.
            ValueError: *owner*/*repo* is not a valid GitHub name.
            OfflineError: Offline mode is active (there is no tarball cache).
            HTTPError: No branch resolved, or the transfer/extraction failed.
        """
        if not self.is_enabled():
            raise PoCSourceDisabledError(
                "Fetching PoC source is disabled. Set POCMAP_ALLOW_FETCH_POC_SOURCE=1 "
                "to allow pocmap to write third-party exploit code to disk "
                "(intended for an isolated VM or research host)."
            )
        if not _NAME_RE.match(owner) or not _NAME_RE.match(repo):
            raise ValueError(f"Invalid GitHub owner/repo: {owner!r}/{repo!r}")
        if settings.offline:
            # Tarballs deliberately bypass the HTTP response cache, so there is
            # nothing to serve offline. Say that plainly instead of failing
            # somewhere less obvious.
            raise OfflineError(
                f"offline: PoC source for {owner}/{repo} is not cached "
                "(tarballs are not stored in the HTTP cache)"
            )

        dest = self._dest_for(owner, repo)
        with self.source_lock():
            self._cleanup_staging()
            self._normalize_total_budget()
            # Reuse only a completed extraction for this exact repository.
            # An absent, malformed, or mismatched marker is never a cache hit.
            if _marker_matches_repository(dest, owner, repo) and not force:
                _remove_staging_marker(dest)
                return FetchedSource(
                    owner=owner,
                    repo=repo,
                    path=dest,
                    branch=None,
                    bytes_extracted=_marked_allocation(dest),
                    cached=True,
                )

            # A deterministic destination without a marker is an interrupted
            # publication or stale partial tree. Remove it while locked before
            # downloading a replacement.
            if dest.exists():
                shutil.rmtree(dest)
                if dest.exists():
                    raise HTTPError(f"Could not remove stale PoC source {dest}")

            max_bytes = settings.poc_source_max_mb * _BYTES_PER_MB
            last_error: Exception | None = None
            for ref in _REFS:
                url = f"{CODELOAD_BASE}/{owner}/{repo}/tar.gz/{ref}"
                try:
                    blob = self._download(url, max_bytes)
                except ArchiveTooLargeError:
                    # The ref resolved; the content is simply too big. Trying
                    # another ref would re-download the same archive.
                    raise
                except HTTPError as exc:
                    last_error = exc
                    continue
                branch = ref.rsplit("/", 1)[-1] if ref.startswith("refs/") else ref
                staging, content_allocation = self._extract(blob, dest, max_bytes)
                try:
                    allocation = self._publish(
                        staging,
                        dest,
                        content_allocation,
                        max_bytes=max_bytes,
                        owner=owner,
                        repo=repo,
                        branch=branch,
                    )
                except BaseException:
                    shutil.rmtree(staging, ignore_errors=True)
                    raise
                logger.info(
                    "Fetched PoC source %s/%s@%s -> %s (%d bytes)",
                    owner, repo, branch, dest, allocation,
                )
                return FetchedSource(
                    owner=owner,
                    repo=repo,
                    path=dest,
                    branch=branch,
                    bytes_extracted=allocation,
                    cached=False,
                )

            raise HTTPError(
                f"Could not fetch {owner}/{repo} from any of {_REFS}: {last_error}"
            )

    def fetch_url(self, repo_url: str, *, force: bool = False) -> FetchedSource:
        """Convenience wrapper around :meth:`fetch` taking a repository URL."""
        parsed = parse_repo_url(repo_url)
        if parsed is None:
            raise ValueError(f"Not a GitHub repository URL: {repo_url!r}")
        return self.fetch(*parsed, force=force)

    @contextmanager
    def source_lock(self) -> Iterator[None]:
        """Hold the global source-cache lock across fetch and source analysis."""
        self._dest_root.mkdir(parents=True, exist_ok=True)
        lock_path = self._lock_path()
        with _PROCESS_CACHE_LOCK:
            root = self._dest_root.resolve()
            held_root = getattr(_HELD_CACHE_LOCK, "root", None)
            if held_root == root:
                yield
                return
            previous_root = held_root
            with _os_lock(lock_path):
                _HELD_CACHE_LOCK.root = root
                try:
                    yield
                finally:
                    _HELD_CACHE_LOCK.root = previous_root

    @contextmanager
    def repository_lock(self, owner: str, repo: str) -> Iterator[None]:
        """Compatibility alias for the global source-cache lock."""
        if not _NAME_RE.match(owner) or not _NAME_RE.match(repo):
            raise ValueError(f"Invalid GitHub owner/repo: {owner!r}/{repo!r}")
        with self.source_lock():
            yield

    def _lock_path(self) -> Path:
        return self._dest_root / ".pocmap.lock"

    def _cleanup_staging(self) -> None:
        """Remove only stale staging trees created by this fetcher."""
        if not self._dest_root.exists():
            return
        for path in self._dest_root.iterdir():
            if (
                path.is_dir()
                and path.name.startswith(_STAGING_PREFIX)
                and path.name.endswith(_STAGING_SUFFIX)
            ):
                try:
                    shutil.rmtree(path)
                except OSError as exc:
                    raise HTTPError(
                        f"Could not remove stale PoC source staging tree {path}"
                    ) from exc
                if path.exists():
                    raise HTTPError(
                        f"Could not remove stale PoC source staging tree {path}"
                    )

    def _normalize_total_budget(self) -> None:
        """Evict marked entries until the persisted total fits the cap."""
        cap = settings.poc_source_total_max_mb * _BYTES_PER_MB
        entries = _marked_entries(self._dest_root)
        total = sum(_marked_allocation(path) for path in entries)
        for path in sorted(entries, key=lambda path: path.stat().st_mtime):
            if total <= cap:
                break
            freed = _marked_allocation(path)
            try:
                shutil.rmtree(path)
            except OSError as exc:
                raise HTTPError(f"Could not evict fetched PoC source {path}") from exc
            if path.exists():
                raise HTTPError(f"Could not evict fetched PoC source {path}")
            total -= freed
            logger.info("Evicted fetched PoC source %s (%d bytes)", path.name, freed)
        actual = sum(_marked_allocation(path) for path in _marked_entries(self._dest_root))
        if actual > cap:
            raise HTTPError(
                f"Marked PoC source allocation ({actual} bytes) exceeds the total "
                f"cap ({cap} bytes) after eviction"
            )

    # -- Internals --

    def _dest_for(self, owner: str, repo: str) -> Path:
        """Resolve the extraction directory, refusing to escape the root."""
        self._dest_root.mkdir(parents=True, exist_ok=True)
        # Prefix the owner with its length so components containing ``__``
        # cannot alias another owner/repository pair.
        cache_name = f"{len(owner)}-{owner}__{repo}"
        return Path(safe_path(cache_name, str(self._dest_root)))

    def _download(self, url: str, max_bytes: int) -> bytes:
        """Stream *url* into memory, aborting past *max_bytes*."""
        resp = self._client.get(url, stream=True, timeout=settings.http_timeout)
        try:
            if resp.status_code != 200:
                raise HTTPError(
                    f"HTTP {resp.status_code} for {url}", status_code=resp.status_code
                )

            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=64 * 1024):
                if not chunk:
                    continue
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    cap = max_bytes // _BYTES_PER_MB
                    raise ArchiveTooLargeError(
                        f"Archive exceeds the {cap} MB per-repo cap: {url}. "
                        "Raise POCMAP_POC_SOURCE_MAX_MB to fetch it."
                    )
            return bytes(buf)
        finally:
            resp.close()

    def _extract(self, blob: bytes, dest: Path, max_bytes: int) -> tuple[Path, int]:
        """Unpack *blob* into *dest*, enforcing the extraction budget.

        Unpacks into a unique sibling staging directory. The caller publishes
        that directory only after reserving the total budget, so an interrupted
        run cannot leave a partial tree at *dest*.

        The compressed size passing the download cap says nothing about the
        unpacked size, so members are measured *before* extraction and the
        running total is checked against the same cap.
        """
        staging = Path(
            tempfile.mkdtemp(
                prefix=f"{_STAGING_PREFIX}{dest.name}.",
                suffix=_STAGING_SUFFIX,
                dir=str(dest.parent),
            )
        )
        written = 0
        try:
            (staging / _STAGING_MARKER).write_text("1", encoding="ascii")
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
                members = []
                for i, member in enumerate(tar):
                    if i >= _MAX_MEMBERS:
                        raise HTTPError(f"Archive has more than {_MAX_MEMBERS} entries")
                    # Only regular files and directories. Symlinks, hardlinks,
                    # FIFOs and devices are dropped: a symlink is the classic
                    # way out of an extraction root even when paths look sane.
                    if not (member.isfile() or member.isdir()):
                        continue
                    if not _member_is_contained(member.name):
                        logger.warning("Skipping unsafe archive member: %r", member.name)
                        continue
                    # Charge every entry a minimum: an archive of empty files or
                    # bare directories costs real disk blocks and inodes that a
                    # pure ``member.size`` sum would account as zero, leaving
                    # both the per-repo and total budgets unenforced.
                    written += max(member.size, _MIN_ENTRY_COST) if member.isfile() else _MIN_ENTRY_COST
                    if written > max_bytes:
                        cap = max_bytes // _BYTES_PER_MB
                        raise ArchiveTooLargeError(
                            f"Archive expands beyond the {cap} MB per-repo cap. "
                            "Raise POCMAP_POC_SOURCE_MAX_MB to fetch it."
                        )
                    # Strip archive-supplied permissions and ownership. The
                    # ``data`` filter does this itself, but the fallback path on
                    # older 3.10/3.11 patch releases applies them — which on a
                    # root-run process means an attacker-controlled archive can
                    # plant a setuid binary.
                    member.mode = 0o755 if member.isdir() else 0o644
                    member.uid = member.gid = 0
                    member.uname = member.gname = ""
                    members.append(member)
                _extractall(tar, staging, members)
            content_allocation = _tree_allocation(
                staging,
                include_root=False,
                include_marker=False,
                include_staging_marker=False,
            )
            if content_allocation > max_bytes:
                cap = max_bytes // _BYTES_PER_MB
                raise ArchiveTooLargeError(
                    f"Archive expands beyond the {cap} MB per-repo cap. "
                    "Raise POCMAP_POC_SOURCE_MAX_MB to fetch it."
                )
        except tarfile.TarError as exc:
            shutil.rmtree(staging, ignore_errors=True)
            raise HTTPError(f"Malformed archive: {exc}") from exc
        except BaseException:
            # BaseException, not Exception: a Ctrl-C during extraction is the
            # most likely way to strand a partial tree.
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return staging, content_allocation

    def _publish(
        self,
        staging: Path,
        dest: Path,
        content_allocation: int,
        *,
        max_bytes: int,
        owner: str,
        repo: str,
        branch: str,
    ) -> int:
        """Reserve total budget and atomically publish one completed tree."""
        allocation, marker = _published_allocation(
            content_allocation, owner=owner, repo=repo, branch=branch
        )
        if allocation > max_bytes:
            cap_mb = max_bytes // _BYTES_PER_MB
            raise ArchiveTooLargeError(
                f"Archive expands beyond the {cap_mb} MB per-repo cap. "
                "Raise POCMAP_POC_SOURCE_MAX_MB to fetch it."
            )
        cap = settings.poc_source_total_max_mb * _BYTES_PER_MB
        if allocation > cap:
            raise ArchiveTooLargeError(
                f"Archive allocation ({allocation} bytes) exceeds the total "
                f"PoC source cap ({cap} bytes). Raise "
                "POCMAP_POC_SOURCE_TOTAL_MAX_MB to fetch it."
            )
        with self.source_lock():
            self._normalize_total_budget()
            entries = _marked_entries(self._dest_root)
            total = sum(_marked_allocation(path) for path in entries if path != dest)
            if total + allocation > cap:
                candidates = sorted(
                    (path for path in entries if path != dest),
                    key=lambda path: path.stat().st_mtime,
                )
                for path in candidates:
                    if total + allocation <= cap:
                        break
                    freed = _marked_allocation(path)
                    try:
                        shutil.rmtree(path)
                    except OSError as exc:
                        raise HTTPError(
                            f"Could not evict fetched PoC source {path}"
                        ) from exc
                    if path.exists():
                        raise HTTPError(f"Could not evict fetched PoC source {path}")
                    total -= freed
                    logger.info("Evicted fetched PoC source %s (%d bytes)", path.name, freed)
            if total + allocation > cap:
                raise ArchiveTooLargeError(
                    f"Archive allocation ({allocation} bytes) cannot fit within "
                    f"the total PoC source cap ({cap} bytes)."
                )

            # Finalize the marker inside staging, then rename the completed,
            # marked tree into place atomically. A crash before the rename
            # leaves a recognizable ``*.partial`` tree for global cleanup.
            if dest.exists():
                shutil.rmtree(dest)
                if dest.exists():
                    raise HTTPError(f"Could not replace PoC source {dest}")
            try:
                (staging / _MARKER).write_bytes(marker)
                staging.replace(dest)
            except OSError as exc:
                raise HTTPError(
                    f"Could not finalize PoC source publication {dest}"
                ) from exc
            _remove_staging_marker(dest)
            allocation = _marked_allocation(dest)
            actual = sum(
                _marked_allocation(path) for path in _marked_entries(self._dest_root)
            )
            if actual > cap:
                try:
                    shutil.rmtree(dest)
                except OSError as exc:
                    raise HTTPError(
                        f"Could not remove over-cap PoC source {dest}"
                    ) from exc
                if dest.exists():
                    raise HTTPError(f"Could not remove over-cap PoC source {dest}")
                raise HTTPError(
                    f"Published PoC source allocation ({actual} bytes) exceeds "
                    f"the total cap ({cap} bytes)"
                )
        return allocation

    def _enforce_total_budget(self) -> None:
        """Evict oldest fetched repos until the total cap has headroom.

        Only directories carrying :data:`_MARKER` are considered. This method
        deletes trees, and the destination root is operator-configurable, so it
        must never assume everything under that root belongs to pocmap — a
        misconfigured or shared directory would otherwise have its contents
        removed on a routine fetch.
        """
        with self.source_lock():
            self._normalize_total_budget()

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> CodeloadClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@contextmanager
def _os_lock(path: Path) -> Iterator[None]:
    """Acquire an advisory lock that is shared across processes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        if sys.platform == "win32":
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                        raise HTTPError(f"Could not lock PoC source cache {path}") from exc
                    time.sleep(_WINDOWS_LOCK_RETRY_SECONDS)
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            handle.seek(0)
            if sys.platform == "win32":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _marked_entries(root: Path) -> list[Path]:
    """Return only direct, marked extraction directories."""
    if not root.exists():
        return []
    return [
        path for path in root.iterdir()
        if path.is_dir() and not path.is_symlink() and (path / _MARKER).is_file()
    ]


def _read_marker(path: Path) -> dict[str, Any] | None:
    """Read a bounded completion marker, returning only JSON objects."""
    try:
        with (path / _MARKER).open(encoding="utf-8") as handle:
            payload = handle.read(4097)
        if len(payload) > 4096:
            return None
        value = json.loads(payload)
    except (OSError, ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _marker_matches_repository(path: Path, owner: str, repo: str) -> bool:
    """Return whether *path* is a completed cache entry for this repository."""
    marker = _read_marker(path)
    return marker is not None and (
        marker.get("owner"), marker.get("repo")
    ) == (owner, repo)


def _remove_staging_marker(path: Path) -> None:
    """Best-effort recovery after the atomic staging-to-destination rename."""
    try:
        (path / _STAGING_MARKER).unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        # The completion marker and atomic rename already made this a valid
        # cache entry. Keep serving it, but account for the leftover marker.
        logger.warning("Could not remove PoC source staging marker %s: %s", path, exc)


def _marked_allocation(path: Path) -> int:
    """Read persisted allocation, with a safe legacy-marker fallback."""
    actual = _tree_allocation(path)
    marker = _read_marker(path)
    value = marker.get("bytes_allocated") if marker is not None else None
    if type(value) is int and value >= 0:
        # Never let a hand-edited or truncated marker under-account the
        # tree that eviction and cap checks are meant to protect.
        return max(value, actual)
    return actual


def _published_allocation(
    content_allocation: int, *, owner: str, repo: str, branch: str
) -> tuple[int, bytes]:
    """Return allocation plus marker bytes, including root/marker overhead."""
    allocation = content_allocation + (2 * _MIN_ENTRY_COST)
    for _ in range(3):
        marker = {
            "version": 1,
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "bytes_allocated": allocation,
        }
        marker_bytes = json.dumps(marker, separators=(",", ":")).encode("utf-8")
        candidate = content_allocation + _MIN_ENTRY_COST + max(
            len(marker_bytes), _MIN_ENTRY_COST
        )
        if candidate == allocation:
            return allocation, marker_bytes
        allocation = candidate
    return allocation, marker_bytes


def _tree_allocation(
    path: Path,
    *,
    include_root: bool = True,
    include_marker: bool = True,
    include_staging_marker: bool = True,
) -> int:
    """Charge files and directories, including minimum entry costs."""
    if not path.exists():
        return 0
    total = _MIN_ENTRY_COST if include_root else 0
    root_marker = path / _MARKER
    root_staging_marker = path / _STAGING_MARKER
    try:
        for child in path.rglob("*"):
            if child.parent == path and child.name.startswith(f"{_MARKER}.tmp-"):
                continue
            if child == root_staging_marker and not include_staging_marker:
                continue
            try:
                if child.is_symlink():
                    continue
                if child == root_marker:
                    if include_marker and child.is_file():
                        total += max(child.stat().st_size, _MIN_ENTRY_COST)
                    continue
                if child.is_dir():
                    total += _MIN_ENTRY_COST
                elif child.is_file():
                    total += max(child.stat().st_size, _MIN_ENTRY_COST)
            except OSError:
                continue
    except OSError:
        return total
    return total


def _member_is_contained(name: str) -> bool:
    """Whether an archive member path stays inside the extraction root.

    Pure string inspection — never touches the filesystem. Member names are
    POSIX-ish but can still carry Windows drive letters or backslashes when the
    archive was built on Windows, so both separators are considered.
    """
    if "\x00" in name or name.startswith(("/", "\\")):
        return False
    parts = name.replace("\\", "/").split("/")
    if any(part == ".." for part in parts):
        return False
    head = parts[0]
    has_drive = len(head) >= 2 and head[1] == ":"
    return not has_drive


def _extractall(tar: tarfile.TarFile, dest: Path, members: list[tarfile.TarInfo]) -> None:
    """Extract *members* using the ``data`` filter when the runtime has it.

    ``filter=`` landed in Python 3.12 and was backported to 3.10.12 / 3.11.4;
    pocmap supports 3.10+, so older patch releases fall back to the explicit
    per-member containment check already applied by the caller.
    """
    if hasattr(tarfile, "data_filter"):
        tar.extractall(dest, members=members, filter="data")
    else:  # pragma: no cover - only on <3.10.12 / <3.11.4
        logger.debug("tarfile data filter unavailable; relying on member validation")
        tar.extractall(dest, members=members)  # noqa: S202 - members pre-validated
