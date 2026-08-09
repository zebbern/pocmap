"""Native offline pytest for the CI-gate / watch-diff / offline CLI features.

Covers the three roadmap items wired into ``pocmap.cli``:

  * **STDIN-BULK-CI** — ``bulk -`` reads CVE ids from stdin; ``bulk --format
    {json,csv,sarif}`` emits a clean stdout summary; ``bulk --fail-on
    {critical,high,kev,epss>=N}`` turns pocmap into a build gate that exits
    ``POLICY_FAIL`` (6) on a match and ``0`` otherwise; a malformed
    ``--fail-on`` exits ``INVALID_INPUT`` (4).
  * **WATCH-DIFF** — ``latest --diff`` reports every CVE as *added* on the first
    run (no baseline) and reports the delta (e.g. a KEV flip) on the second run,
    against a temp cache dir.
  * **OFFLINE-MODE** — the global ``--offline`` flag actually flips
    ``settings.offline`` process-wide (via ``config.enable_offline``) so
    ``HTTPClient`` serves only from the cache: a warm cache is served with no
    network, and a cold cache surfaces a clean CLI error (``OfflineError``
    path), never an uncaught traceback.

Everything is fully offline: services are monkeypatched and the one real HTTP
call in the offline test is answered from a temp cache (or raises before any
socket is opened). No network or DNS call is ever made.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import pocmap.services.snapshot as snapshot_mod
import pocmap.utils.http as http_mod
from pocmap.cli import app
from pocmap.clients.cveorg_client import CVEOrgClient
from pocmap.config import settings
from pocmap.models import (
    CVEInfo,
    CVSSScore,
    CVSSVersion,
    Exploit,
    ExploitSource,
    MultiReport,
    RecentExploitResult,
    ReportEntry,
    Severity,
    SourceHealth,
    SourceHealthStatus,
)
from pocmap.services.bb_service import BugBountyFindResult, BugBountyService
from pocmap.services.cve_service import CVEService
from pocmap.services.exploit_service import ExploitFindResult, ExploitService
from pocmap.services.lab_service import LabFindResult, LabService
from pocmap.services.product_service import ProductDiscoveryService
from pocmap.services.recent_service import RecentFindResult, RecentService
from pocmap.services.report_service import ReportService
from pocmap.utils.cache import HTTPCache
from pocmap.utils.exit_codes import ExitCode
from pocmap.utils.http import FetchStatus, NotFoundError, RateLimitError, SourceStatus

runner = CliRunner()

_BIG_CAP = 200 * 1024 * 1024


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def _cve(
    cve_id: str,
    *,
    severity: Severity = Severity.CRITICAL,
    score: float | None = 9.8,
    epss: float | None = 42.0,
    kev: bool | None = False,
) -> CVEInfo:
    return CVEInfo(
        id=cve_id,
        description=f"{cve_id} description",
        cvss=CVSSScore(version=CVSSVersion.V3_1, base_score=score, severity=severity),
        epss=epss,
        kev_status=kev,
        cwes=["CWE-79"],
        vendor="Acme",
        product="Widget",
    )


def _entry(
    cve: CVEInfo,
    *,
    exploits: int = 0,
    sources: list[dict[str, object]] | None = None,
) -> ReportEntry:
    exs = [
        Exploit(source=ExploitSource.GITHUB, url=f"https://github.com/x/poc{i}")
        for i in range(exploits)
    ]
    return ReportEntry(cve_info=cve, exploits=exs, sources=sources or [])


def _multi(entries: list[ReportEntry]) -> MultiReport:
    return MultiReport(entries={e.cve_info.id: e for e in entries})


# ---------------------------------------------------------------------------
# STDIN-BULK-CI
# ---------------------------------------------------------------------------


def test_bulk_dash_reads_two_cves_from_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    """``bulk -`` reads the piped ids and reports both (via --format json)."""
    seen: dict[str, list[str]] = {}

    def fake_generate(self: ReportService, ids: list[str]) -> MultiReport:
        seen["ids"] = list(ids)
        return _multi([_entry(_cve(cid.upper())) for cid in ids])

    monkeypatch.setattr(ReportService, "generate_bulk_report", fake_generate)

    result = runner.invoke(
        app,
        ["bulk", "-", "--format", "json"],
        input="CVE-2021-44228\nCVE-2023-38408\n",
    )
    assert result.exit_code == ExitCode.OK, result.stdout
    # stdin was read, both ids reached the service.
    assert seen["ids"] == ["CVE-2021-44228", "CVE-2023-38408"]
    data = json.loads(result.stdout)
    assert data["total"] == 2
    ids = {row["cve_id"] for row in data["cves"]}
    assert ids == {"CVE-2021-44228", "CVE-2023-38408"}


def test_bulk_dash_skips_blank_and_comment_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, list[str]] = {}

    def fake_generate(self: ReportService, ids: list[str]) -> MultiReport:
        captured["ids"] = list(ids)
        return _multi([_entry(_cve(cid.upper())) for cid in ids])

    monkeypatch.setattr(ReportService, "generate_bulk_report", fake_generate)
    result = runner.invoke(
        app,
        ["bulk", "-", "--format", "json"],
        input="# a comment\nCVE-2021-44228\n\n   \nCVE-2023-38408\n",
    )
    assert result.exit_code == ExitCode.OK, result.stdout
    assert captured["ids"] == ["CVE-2021-44228", "CVE-2023-38408"]


def test_bulk_fail_on_kev_hit_exits_nonzero(monkeypatch: pytest.MonkeyPatch) -> None:
    """A KEV CVE in the set trips ``--fail-on kev`` -> exit 6 (ExitCode.POLICY_FAIL)."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi(
            [
                _entry(_cve("CVE-2021-44228", kev=True)),
                _entry(_cve("CVE-2023-38408", kev=False)),
            ]
        ),
    )
    result = runner.invoke(
        app, ["bulk", "-", "--format", "json", "--fail-on", "kev"], input="x\n"
    )
    assert result.exit_code == ExitCode.POLICY_FAIL  # 6
    # stdout stays parseable JSON; the gate note is on stderr.
    data = json.loads(result.stdout)
    assert data["total"] == 2
    assert "CVE-2021-44228" in result.stderr


def test_bulk_fail_on_kev_no_hit_exits_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """No KEV CVE -> ``--fail-on kev`` passes the gate (exit 0)."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi(
            [
                _entry(_cve("CVE-2021-44228", kev=False)),
                _entry(_cve("CVE-2023-38408", kev=False)),
            ]
        ),
    )
    result = runner.invoke(
        app, ["bulk", "-", "--format", "json", "--fail-on", "kev"], input="x\n"
    )
    assert result.exit_code == ExitCode.OK  # 0


def test_bulk_fail_on_epss_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    """``--fail-on epss>=50`` trips only when some EPSS clears the threshold."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi(
            [
                _entry(_cve("CVE-2021-44228", epss=80.0)),
                _entry(_cve("CVE-2023-38408", epss=10.0)),
            ]
        ),
    )
    hit = runner.invoke(
        app, ["bulk", "-", "--format", "json", "--fail-on", "epss>=50"], input="x\n"
    )
    assert hit.exit_code == ExitCode.POLICY_FAIL


@pytest.mark.parametrize(
    ("policy", "cve"),
    [
        ("kev", _cve("CVE-2024-0001", kev=None)),
        ("epss>=50", _cve("CVE-2024-0001", epss=None)),
    ],
)
def test_bulk_fail_on_unknown_enrichment_is_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
    policy: str,
    cve: CVEInfo,
) -> None:
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([_entry(cve)]),
    )

    result = runner.invoke(
        app,
        ["bulk", "-", "--format", "json", "--fail-on", policy],
        input="x\n",
    )

    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    payload = json.loads(result.stdout)
    assert payload["category"] == "upstream_error"
    assert "cannot be evaluated" in payload["error"]


def test_bulk_operational_lookup_failure_is_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(self: ReportService, ids: list[str]) -> MultiReport:
        raise http_mod.HTTPError("NVD unavailable", status_code=503)

    monkeypatch.setattr(ReportService, "generate_bulk_report", fail)

    result = runner.invoke(
        app, ["bulk", "-", "--format", "json"], input="CVE-2024-0001\n"
    )

    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    assert json.loads(result.stdout)["category"] == "upstream_error"


def test_bulk_machine_output_preserves_degraded_source_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry = _entry(
        _cve("CVE-2024-0001"),
        sources=[
            {
                "source": "github",
                "status": "error",
                "count": 0,
                "retryable": True,
            }
        ],
    )
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([entry]),
    )

    json_result = runner.invoke(app, ["bulk", "-", "--format", "json"], input="x\n")
    sarif_result = runner.invoke(
        app, ["bulk", "-", "--format", "sarif"], input="x\n"
    )

    payload = json.loads(json_result.stdout)
    assert payload["complete"] is False
    assert payload["cves"][0]["complete"] is False
    assert payload["cves"][0]["exploit_count"] is None
    assert payload["cves"][0]["sources"][0]["source"] == "github"
    properties = json.loads(sarif_result.stdout)["runs"][0]["results"][0]["properties"]
    assert properties["exploit_count"] is None
    assert properties["discovery_complete"] is False
    assert properties["degraded_sources"] == ["github"]


@pytest.mark.parametrize("source_name", ["cisa_kev", "epss"])
def test_bulk_enrichment_outage_does_not_make_exploit_count_unknown(
    monkeypatch: pytest.MonkeyPatch, source_name: str,
) -> None:
    entry = _entry(
        _cve("CVE-2024-0001", kev=None),
        sources=[
            {
                "source": source_name,
                "status": "error",
                "count": 0,
                "retryable": True,
            }
        ],
    )
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([entry]),
    )

    result = runner.invoke(app, ["bulk", "-", "--format", "json"], input="x\n")

    payload = json.loads(result.stdout)
    assert payload["complete"] is False
    assert payload["cves"][0]["exploit_count"] == 0


def test_bulk_fail_on_high_matches_critical(monkeypatch: pytest.MonkeyPatch) -> None:
    """``--fail-on high`` means HIGH *or worse*, so a CRITICAL trips it."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([_entry(_cve("CVE-2021-44228", severity=Severity.CRITICAL))]),
    )
    result = runner.invoke(
        app, ["bulk", "-", "--format", "json", "--fail-on", "high"], input="x\n"
    )
    assert result.exit_code == ExitCode.POLICY_FAIL


def test_bulk_bad_fail_on_exits_invalid_input(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([_entry(_cve("CVE-2021-44228"))]),
    )
    result = runner.invoke(
        app, ["bulk", "-", "--fail-on", "banana"], input="x\n"
    )
    assert result.exit_code == ExitCode.INVALID_INPUT  # 4


def test_bulk_sarif_is_valid_2_1_0(monkeypatch: pytest.MonkeyPatch) -> None:
    """``bulk --format sarif`` emits a valid SARIF 2.1.0 log for the CVE set."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi(
            [
                _entry(_cve("CVE-2021-44228", severity=Severity.CRITICAL, kev=True), exploits=3),
                _entry(_cve("CVE-2023-38408", severity=Severity.MEDIUM, score=5.0), exploits=1),
            ]
        ),
    )
    result = runner.invoke(app, ["bulk", "-", "--format", "sarif"], input="x\n")
    assert result.exit_code == ExitCode.OK, result.stdout
    log = json.loads(result.stdout)
    assert log["version"] == "2.1.0"
    assert log["$schema"]
    driver = log["runs"][0]["tool"]["driver"]
    assert driver["name"] == "pocmap"
    results = log["runs"][0]["results"]
    by_id = {r["ruleId"]: r for r in results}
    assert set(by_id) == {"CVE-2021-44228", "CVE-2023-38408"}
    # CRITICAL -> error; MEDIUM -> warning; exploit_count carried in properties.
    assert by_id["CVE-2021-44228"]["level"] == "error"
    assert by_id["CVE-2023-38408"]["level"] == "warning"
    assert by_id["CVE-2021-44228"]["properties"]["exploit_count"] == 3
    assert by_id["CVE-2021-44228"]["properties"]["kev"] is True


def test_bulk_table_default_writes_reports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The default (table) format keeps the historical JSON+HTML file output."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: _multi([_entry(_cve("CVE-2021-44228"))]),
    )
    # ``--output`` is validated against the CWD by safe_path, so run inside a
    # temp dir (portable across click versions) and write to a relative subdir.
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(
        app, ["bulk", "-", "--output", "reports"], input="CVE-2021-44228\n"
    )
    assert result.exit_code == ExitCode.OK, result.stdout
    written = list((tmp_path / "reports").iterdir())
    assert any(p.suffix == ".json" for p in written)
    assert any(p.suffix == ".html" for p in written)


def test_bulk_file_still_works(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A real file path still routes through ``generate_bulk_report_from_file``."""
    seen: dict[str, Any] = {}

    def fake_from_file(self: ReportService, path: Any) -> MultiReport:
        seen["path"] = str(path)
        return _multi([_entry(_cve("CVE-2021-44228"))])

    monkeypatch.setattr(ReportService, "generate_bulk_report_from_file", fake_from_file)
    cve_file = tmp_path / "cves.txt"
    cve_file.write_text("CVE-2021-44228\n", encoding="utf-8")

    result = runner.invoke(app, ["bulk", str(cve_file), "--format", "json"])
    assert result.exit_code == ExitCode.OK, result.stdout
    assert seen["path"] == str(cve_file)
    assert json.loads(result.stdout)["total"] == 1


def test_bulk_missing_file_exits_invalid_input() -> None:
    result = runner.invoke(app, ["bulk", "does-not-exist.txt"])
    assert result.exit_code == ExitCode.INVALID_INPUT  # 4


def test_bulk_undocumented_md_format_exits_invalid_input() -> None:
    """``bulk --format md`` is undocumented and rejected up front (exit 4)."""
    result = runner.invoke(app, ["bulk", "-", "--format", "md"], input="x\n")
    assert result.exit_code == ExitCode.INVALID_INPUT  # 4


def test_bulk_empty_report_table_exits_no_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty report is 'ran fine, found nothing' -> NO_RESULTS (2), not ERROR."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: MultiReport(entries={}),
    )
    result = runner.invoke(app, ["bulk", "-"], input="x\n")
    assert result.exit_code == ExitCode.NO_RESULTS  # 2


@pytest.mark.parametrize("fmt", ["json", "csv", "sarif"])
def test_bulk_empty_report_machine_formats_exit_no_results(
    monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    """Machine formats also exit NO_RESULTS (2) and emit a well-formed empty doc."""
    monkeypatch.setattr(
        ReportService,
        "generate_bulk_report",
        lambda self, ids: MultiReport(entries={}),
    )
    result = runner.invoke(app, ["bulk", "-", "--format", fmt], input="x\n")
    assert result.exit_code == ExitCode.NO_RESULTS, result.stdout  # 2
    if fmt == "json":
        data = json.loads(result.stdout)
        assert data == {"total": 0, "cves": []}
    elif fmt == "sarif":
        log = json.loads(result.stdout)
        assert log["version"] == "2.1.0"
        assert log["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# WATCH-DIFF: latest --diff
# ---------------------------------------------------------------------------


@pytest.fixture
def temp_snapshot_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the snapshot engine at an isolated temp cache dir."""
    monkeypatch.setattr(snapshot_mod, "settings", replace(settings, cache_dir=tmp_path))
    return tmp_path


def _recent(cve: CVEInfo, *, has_poc: bool | None = False) -> RecentExploitResult:
    sources = [ExploitSource.GITHUB] if has_poc is True else []
    return RecentExploitResult(cve_info=cve, has_poc=has_poc, poc_sources=sources)


def _recent_result(
    results: list[RecentExploitResult],
    *,
    unknown: int = 0,
    sources: list[dict[str, object]] | None = None,
    complete: bool = True,
) -> RecentFindResult:
    return RecentFindResult(
        results=results,
        filter_stats={
            "fetched": len(results),
            "after_severity": len(results),
            "after_epss": len(results),
            "after_poc": len(results),
            "returned": len(results),
            "poc_check": {
                "ok": sum(result.has_poc is True for result in results),
                "empty": sum(result.has_poc is False for result in results),
                "error": 0,
                "rate_limited": 0,
                "offline": 0,
                "unknown": unknown,
            },
            "sources": sources or [],
            "complete": complete and unknown == 0,
        },
    )


def test_latest_exposes_atomic_poc_diagnostics_and_unknown_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recent = _recent(_cve("CVE-2024-0001"), has_poc=None)
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([recent], unknown=1),
    )

    json_result = runner.invoke(app, ["latest", "--format", "json"])
    table_result = runner.invoke(app, ["latest"])
    sarif_result = runner.invoke(app, ["latest", "--format", "sarif"])

    assert json_result.exit_code == ExitCode.OK, json_result.stdout
    payload = json.loads(json_result.stdout)
    assert payload["cves"][0]["has_poc"] is None
    assert payload["filter_stats"]["poc_check"]["unknown"] == 1
    assert "incomplete" in table_result.stdout.lower()
    sarif = json.loads(sarif_result.stdout)
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["exploit_count"] is None


@pytest.mark.parametrize(
    ("args", "service", "method"),
    [
        (["latest"], RecentService, "find_recent_cves_with_stats"),
        (["discover", "nginx"], ProductDiscoveryService, "discover_by_product"),
    ],
    ids=["latest", "discover"],
)
def test_file_output_commands_reject_directory_before_query(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    service: type[object],
    method: str,
) -> None:
    called = False

    def _query(*_args: object, **_kwargs: object) -> object:
        nonlocal called
        called = True
        raise AssertionError("query should not run for an invalid output target")

    monkeypatch.setattr(service, method, _query)
    (tmp_path / "out").mkdir()
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, [*args, "--format", "json", "--output", "out"])

    assert result.exit_code == ExitCode.INVALID_INPUT
    assert called is False
    assert "directory" in result.stdout.lower()


def test_latest_diff_first_run_all_added(
    temp_snapshot_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """First ``latest --diff`` run has no baseline -> everything is 'added'."""
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([
            _recent(_cve("CVE-2024-0001")),
            _recent(_cve("CVE-2024-0002")),
        ]),
    )
    result = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert result.exit_code == ExitCode.OK, result.stdout
    diff = json.loads(result.stdout)
    added = {row["cve_id"] for row in diff["added"]}
    assert added == {"CVE-2024-0001", "CVE-2024-0002"}
    assert diff["removed"] == []
    assert diff["changed"] == []


def test_latest_diff_second_run_shows_change(
    temp_snapshot_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second run over a changed fixture reports the delta (KEV gained)."""
    # Run 1: baseline (CVE-2024-0001 NOT in KEV).
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([
            _recent(_cve("CVE-2024-0001", kev=False)),
            _recent(_cve("CVE-2024-0002")),
        ]),
    )
    first = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert first.exit_code == ExitCode.OK, first.stdout
    assert {r["cve_id"] for r in json.loads(first.stdout)["added"]} == {
        "CVE-2024-0001",
        "CVE-2024-0002",
    }

    # Run 2 (same query args -> same snapshot key): CVE-2024-0001 gains KEV,
    # CVE-2024-0002 drops out entirely.
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([
            _recent(_cve("CVE-2024-0001", kev=True))
        ]),
    )
    second = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert second.exit_code == ExitCode.OK, second.stdout
    diff = json.loads(second.stdout)

    assert diff["added"] == []
    changed = {c["cve_id"]: c for c in diff["changed"]}
    assert "CVE-2024-0001" in changed
    assert "kev_gained" in changed["CVE-2024-0001"]["reasons"]
    assert {r["cve_id"] for r in diff["removed"]} == {"CVE-2024-0002"}


def test_latest_diff_no_changes_second_run(
    temp_snapshot_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two identical runs -> an empty diff (nothing added/removed/changed)."""
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([_recent(_cve("CVE-2024-0001"))]),
    )
    runner.invoke(app, ["latest", "--diff", "--format", "json"])
    second = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert second.exit_code == ExitCode.OK, second.stdout
    diff = json.loads(second.stdout)
    assert diff["added"] == []
    assert diff["removed"] == []
    assert diff["changed"] == []
    assert "No changes" in diff["summary"]


def test_latest_diff_table_render(
    temp_snapshot_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default (table) --diff render shows a human 'changes since' view."""
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: _recent_result([_recent(_cve("CVE-2024-0001"))]),
    )
    result = runner.invoke(app, ["latest", "--diff"])
    assert result.exit_code == ExitCode.OK, result.stdout
    assert "changes since last run" in result.stdout
    assert "CVE-2024-0001" in result.stdout


def test_latest_partial_nvd_refuses_diff_without_touching_snapshot(
    temp_snapshot_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    healthy = _recent_result([_recent(_cve("CVE-2024-0001"))])
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: healthy,
    )
    first = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert first.exit_code == ExitCode.OK
    before = sorted(
        (path.relative_to(temp_snapshot_dir), path.read_bytes())
        for path in temp_snapshot_dir.rglob("*")
        if path.is_file()
    )

    partial = _recent_result(
        [_recent(_cve("CVE-2024-0002"))],
        sources=[
            {
                "source": "nvd",
                "status": "error",
                "count": 1,
                "retryable": True,
            }
        ],
        complete=False,
    )
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: partial,
    )

    second = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    after = sorted(
        (path.relative_to(temp_snapshot_dir), path.read_bytes())
        for path in temp_snapshot_dir.rglob("*")
        if path.is_file()
    )

    assert second.exit_code == ExitCode.UPSTREAM_ERROR
    assert "refusing --diff" in json.loads(second.stdout)["error"]
    assert after == before


@pytest.mark.parametrize(
    ("sources", "unknown"),
    [
        (
            [
                {
                    "source": "epss",
                    "status": "error",
                    "count": 0,
                    "retryable": True,
                }
            ],
            0,
        ),
        ([], 1),
    ],
    ids=["non-nvd-source", "poc-unknown"],
)
def test_latest_any_incomplete_result_refuses_diff_without_overwriting_baseline(
    temp_snapshot_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    sources: list[dict[str, object]],
    unknown: int,
) -> None:
    healthy = _recent_result([_recent(_cve("CVE-2024-0001"))])
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: healthy,
    )
    first = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    assert first.exit_code == ExitCode.OK, first.stdout
    before = sorted(
        (path.relative_to(temp_snapshot_dir), path.read_bytes())
        for path in temp_snapshot_dir.rglob("*")
        if path.is_file()
    )

    incomplete = _recent_result(
        [_recent(_cve("CVE-2024-0002"), has_poc=None if unknown else False)],
        unknown=unknown,
        sources=sources,
        complete=False,
    )
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: incomplete,
    )

    second = runner.invoke(app, ["latest", "--diff", "--format", "json"])
    after = sorted(
        (path.relative_to(temp_snapshot_dir), path.read_bytes())
        for path in temp_snapshot_dir.rglob("*")
        if path.is_file()
    )

    assert second.exit_code == ExitCode.UPSTREAM_ERROR
    assert "refusing --diff" in json.loads(second.stdout)["error"]
    assert after == before


def test_latest_incomplete_first_diff_does_not_create_baseline(
    temp_snapshot_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    incomplete = _recent_result(
        [_recent(_cve("CVE-2024-0001"), has_poc=None)],
        unknown=1,
        complete=False,
    )
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: incomplete,
    )

    result = runner.invoke(app, ["latest", "--diff", "--format", "json"])

    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    assert "refusing --diff" in json.loads(result.stdout)["error"]
    assert not any(path.is_file() for path in temp_snapshot_dir.rglob("*"))


def test_latest_table_warns_when_non_poc_source_is_degraded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    partial = _recent_result(
        [_recent(_cve("CVE-2024-0001"))],
        sources=[
            {
                "source": "epss",
                "status": "error",
                "count": 0,
                "retryable": True,
            }
        ],
        complete=False,
    )
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: partial,
    )

    result = runner.invoke(app, ["latest"])

    assert result.exit_code == ExitCode.OK
    assert "Recent CVE discovery incomplete" in result.stdout
    assert "epss (error)" in result.stdout


def test_latest_degraded_empty_is_upstream_error_not_no_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    partial = _recent_result(
        [],
        sources=[
            {
                "source": "nvd",
                "status": "error",
                "count": 0,
                "retryable": True,
            }
        ],
        complete=False,
    )
    monkeypatch.setattr(
        RecentService,
        "find_recent_cves_with_stats",
        lambda self, **kw: partial,
    )

    result = runner.invoke(app, ["latest"])

    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    assert "authoritative empty result" in result.stdout
    assert "No CVEs found" not in result.stdout


# ---------------------------------------------------------------------------
# OFFLINE-MODE: global --offline flag, end-to-end
# ---------------------------------------------------------------------------

_OFFLINE_URL = "https://api.example/cve"


@pytest.fixture
def restore_offline() -> Any:
    """Restore the process-wide ``settings.offline`` after a test flips it."""
    original = settings.offline
    yield
    object.__setattr__(settings, "offline", original)


@pytest.fixture
def offline_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, restore_offline: Any
) -> HTTPCache:
    """Install a temp HTTP cache and neutralize the non-CVE lookups.

    ``get_cve_info`` is redirected through the *real* module-level
    ``fetch_json`` so the offline+cache path is exercised end-to-end; the
    exploit/lab lookups are stubbed to empty so ``lookup`` completes without any
    other network dependency.
    """
    cache = HTTPCache(cache_dir=tmp_path, ttl=3600, max_bytes=_BIG_CAP, enabled=True)
    monkeypatch.setattr(http_mod, "_cache", cache)
    monkeypatch.setattr(http_mod, "_client", None)  # force a fresh default client

    def fake_get_cve_info(self: CVEService, cve: str) -> CVEInfo:
        # Real offline resolution: cache hit returns, cache miss raises OfflineError.
        http_mod.fetch_json(_OFFLINE_URL)
        return _cve("CVE-2021-44228", kev=True)

    monkeypatch.setattr(CVEService, "get_cve_info", fake_get_cve_info)
    monkeypatch.setattr(
        ExploitService,
        "find_github_pocs_with_status",
        lambda self, cve: ExploitFindResult(
            exploits=[],
            sources=[SourceStatus(name="github", status=FetchStatus.EMPTY)],
        ),
    )
    monkeypatch.setattr(
        ExploitService,
        "find_db_exploits_with_status",
        lambda self, cve: ExploitFindResult(
            exploits=[],
            sources=[SourceStatus(name="exploitdb", status=FetchStatus.EMPTY)],
        ),
    )
    monkeypatch.setattr(
        LabService,
        "find_labs_with_status",
        lambda self, cve: LabFindResult(
            labs=[],
            sources=[SourceStatus(name="vulhub", status=FetchStatus.EMPTY)],
        ),
    )
    return cache


def test_offline_warm_cache_served_end_to_end(offline_env: HTTPCache) -> None:
    """``--offline`` + a warm cache -> lookup succeeds and the flag really flipped."""
    offline_env.set(HTTPCache.make_key("GET", _OFFLINE_URL, None), '{"ok": true}')

    result = runner.invoke(app, ["--offline", "lookup", "CVE-2021-44228", "--no-banner"])
    assert result.exit_code == ExitCode.OK, result.stdout
    assert "CVE-2021-44228" in result.stdout
    # Proof the flag flipped the process-wide setting that http.py reads.
    assert settings.offline is True


def test_offline_cold_cache_clean_error_not_traceback(offline_env: HTTPCache) -> None:
    """``--offline`` + a cold cache -> a clean CLI error, never an uncaught trace."""
    result = runner.invoke(app, ["--offline", "lookup", "CVE-2021-44228", "--no-banner"])

    assert result.exit_code == ExitCode.UPSTREAM_ERROR  # 5, a clean categorized exit
    assert "offline" in result.stdout.lower()
    # The OfflineError was handled (turned into typer.Exit), not left uncaught.
    assert not isinstance(result.exception, http_mod.OfflineError)


def test_offline_cold_cache_json_clean_error(offline_env: HTTPCache) -> None:
    """The JSON path emits a categorized offline error object (no traceback)."""
    result = runner.invoke(
        app, ["--offline", "--format", "json", "lookup", "CVE-2021-44228"]
    )
    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    payload = json.loads(result.stdout)
    assert payload["category"] == "offline"
    assert not isinstance(result.exception, http_mod.OfflineError)


# ---------------------------------------------------------------------------
# UPSTREAM-ERROR: an ONLINE RateLimitError is a clean exit 5, never a false
# NOT_FOUND / uncaught traceback. RateLimitError subclasses HTTPError, so the
# generic HTTPError handler on each read command catches it after OfflineError.
# ---------------------------------------------------------------------------


def _throttle(*_args: Any, **_kwargs: Any) -> Any:
    """A stand-in service method that always signals upstream throttling."""
    raise RateLimitError("rate limited", status_code=429)


def test_lookup_table_rate_limited_exits_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``lookup`` (table) turns an online RateLimitError into a clean exit 5."""
    monkeypatch.setattr(CVEService, "get_cve_info", _throttle)
    result = runner.invoke(app, ["lookup", "CVE-2021-44228", "--no-banner"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    # Handled cleanly into a typer.Exit (SystemExit), not an uncaught RateLimitError.
    assert not isinstance(result.exception, RateLimitError)
    assert "upstream" in result.stdout.lower()


def test_lookup_json_rate_limited_exits_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``lookup --format json`` emits a categorized upstream-error object, exit 5."""
    monkeypatch.setattr(CVEService, "get_cve_info", _throttle)
    result = runner.invoke(app, ["lookup", "CVE-2021-44228", "--format", "json"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    # Handled cleanly into a typer.Exit (SystemExit), not an uncaught RateLimitError.
    assert not isinstance(result.exception, RateLimitError)
    payload = json.loads(result.stdout)
    assert payload["category"] == "upstream_error"


def test_labs_rate_limited_exits_upstream_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        LabService,
        "find_labs",
        lambda *_args: pytest.fail("CLI used the legacy silent-empty lab API"),
    )
    monkeypatch.setattr(
        LabService,
        "find_labs_with_status",
        lambda *_args: LabFindResult(
            labs=[],
            sources=[
                SourceStatus(
                    name="vulhub",
                    status=FetchStatus.RATE_LIMITED,
                    category="rate_limited",
                    retryable=True,
                )
            ],
        ),
    )
    result = runner.invoke(app, ["labs", "CVE-2021-44228"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert "No labs found" not in result.stdout
    assert "incomplete" in result.stdout.lower()


def test_bugbounty_rate_limited_exits_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        BugBountyService,
        "find_reports",
        lambda *_args: pytest.fail("CLI used the legacy silent-empty report API"),
    )
    monkeypatch.setattr(
        BugBountyService,
        "find_reports_with_status",
        lambda *_args: BugBountyFindResult(
            reports=[],
            sources=[
                SourceStatus(
                    name="hackerone",
                    status=FetchStatus.RATE_LIMITED,
                    category="rate_limited",
                    retryable=True,
                )
            ],
        ),
    )
    result = runner.invoke(app, ["bugbounty", "CVE-2021-44228"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert "No bug bounty reports" not in result.stdout
    assert "incomplete" in result.stdout.lower()


def test_lookup_json_exposes_degraded_discovery_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(CVEService, "get_cve_info", lambda *_args: _cve("CVE-2021-44228"))
    monkeypatch.setattr(
        ExploitService,
        "find_github_pocs",
        lambda *_args, **_kwargs: pytest.fail("CLI used the legacy GitHub API"),
    )
    monkeypatch.setattr(
        ExploitService,
        "find_github_pocs_with_status",
        lambda *_args, **_kwargs: ExploitFindResult(
            exploits=[],
            sources=[
                SourceStatus(
                    name="github",
                    status=FetchStatus.RATE_LIMITED,
                    category="rate_limited",
                    retryable=True,
                )
            ],
        ),
    )
    monkeypatch.setattr(
        ExploitService,
        "find_db_exploits_with_status",
        lambda *_args: ExploitFindResult(
            exploits=[],
            sources=[SourceStatus(name="exploitdb", status=FetchStatus.EMPTY)],
        ),
    )
    monkeypatch.setattr(
        LabService,
        "find_labs_with_status",
        lambda *_args: LabFindResult(
            labs=[],
            sources=[SourceStatus(name="vulhub", status=FetchStatus.EMPTY)],
        ),
    )

    result = runner.invoke(app, ["lookup", "CVE-2021-44228", "--format", "json"])

    assert result.exit_code == ExitCode.OK, result.stdout
    payload = json.loads(result.stdout)
    assert payload["complete"] is False
    assert payload["github_pocs"] == []
    github_source = next(s for s in payload["sources"] if s["source"] == "github")
    assert github_source["status"] == "rate_limited"


def test_lookup_json_includes_unknown_optional_sources_in_overall_completeness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cve = _cve("CVE-2021-44228").model_copy(
        update={
            "epss": None,
            "epss_source": SourceHealth(
                status=SourceHealthStatus.ERROR,
                category="offline",
                retryable=False,
            ),
            "kev_status": None,
            "kev_source": SourceHealth(
                status=SourceHealthStatus.ERROR,
                category="rate_limited",
                retryable=True,
            ),
        }
    )
    monkeypatch.setattr(CVEService, "get_cve_info", lambda *_args: cve)
    monkeypatch.setattr(
        ExploitService,
        "find_github_pocs_with_status",
        lambda *_args, **_kwargs: ExploitFindResult(
            exploits=[],
            sources=[SourceStatus(name="github", status=FetchStatus.EMPTY)],
        ),
    )
    monkeypatch.setattr(
        ExploitService,
        "find_db_exploits_with_status",
        lambda *_args: ExploitFindResult(
            exploits=[],
            sources=[SourceStatus(name="exploitdb", status=FetchStatus.EMPTY)],
        ),
    )
    monkeypatch.setattr(
        LabService,
        "find_labs_with_status",
        lambda *_args: LabFindResult(
            labs=[],
            sources=[SourceStatus(name="vulhub", status=FetchStatus.EMPTY)],
        ),
    )

    result = runner.invoke(app, ["lookup", "CVE-2021-44228", "--format", "json"])

    assert result.exit_code == ExitCode.OK, result.stdout
    payload = json.loads(result.stdout)
    epss_source = next(s for s in payload["sources"] if s["source"] == "epss")
    kev_source = next(s for s in payload["sources"] if s["source"] == "cisa_kev")
    assert payload["complete"] is False
    assert epss_source["status"] == "error"
    assert epss_source["category"] == "offline"
    assert kev_source["status"] == "rate_limited"
    assert kev_source["category"] == "rate_limited"


def test_cpes_rate_limited_exits_upstream_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CVEService, "get_cpes", _throttle)
    result = runner.invoke(app, ["cpes", "CVE-2021-44228"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    # Handled cleanly into a typer.Exit (SystemExit), not an uncaught RateLimitError.
    assert not isinstance(result.exception, RateLimitError)


def test_cpe2cve_rate_limited_exits_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(CVEService, "cpe_to_cves", _throttle)
    result = runner.invoke(app, ["cpe2cve", "cpe:2.3:a:apache:log4j:2.0"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    # Handled cleanly into a typer.Exit (SystemExit), not an uncaught RateLimitError.
    assert not isinstance(result.exception, RateLimitError)


class _ThrottledHTTP:
    """Minimal fake HTTP client whose GETs always signal rate limiting."""

    def get_json(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RateLimitError("rate limited", status_code=429)

    def close(self) -> None:
        pass


def test_cveorg_get_cve_record_propagates_rate_limit() -> None:
    """A throttled CVE.org fetch must surface as RateLimitError, not a false 404.

    The generic ``except HTTPError`` in ``get_cve_record`` returns ``None`` (a
    genuine 404 = NOT_FOUND); a RateLimitError must instead propagate so the
    caller reports UPSTREAM_ERROR rather than silently swallowing throttling.
    """
    client = CVEOrgClient(http_client=_ThrottledHTTP())  # type: ignore[arg-type]
    with pytest.raises(RateLimitError):
        client.get_cve_record("CVE-2021-44228")
    # And it is emphatically not degraded into a not-found (None) result.
    assert not issubclass(RateLimitError, NotFoundError)


# ---------------------------------------------------------------------------
# README: a throttled GitHub fetch is UPSTREAM_ERROR (5), while a genuinely
# absent README stays NO_RESULTS (2). RateLimitError subclasses HTTPError, so
# ``readme`` must catch it after OfflineError and exit 5 rather than letting
# ``get_readme`` swallow it into '' (which would look like a missing README).
# ---------------------------------------------------------------------------

_README_URL = "https://github.com/example/poc"


def test_readme_throttled_exits_upstream(monkeypatch: pytest.MonkeyPatch) -> None:
    """A rate-limited README fetch is a clean exit 5, not a false NO_RESULTS."""
    monkeypatch.setattr(ExploitService, "get_readme", _throttle)
    result = runner.invoke(app, ["readme", _README_URL])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    # Handled cleanly into a typer.Exit (SystemExit), not an uncaught RateLimitError.
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_readme_http_5xx_exits_upstream_not_no_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(self: ExploitService, repo: str) -> str:
        raise http_mod.HTTPError("raw GitHub unavailable", status_code=503)

    monkeypatch.setattr(ExploitService, "get_readme", unavailable)

    result = runner.invoke(app, ["readme", _README_URL])

    assert result.exit_code == ExitCode.UPSTREAM_ERROR
    assert "raw GitHub unavailable" in result.stdout


def test_readme_missing_exits_no_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """A genuinely absent README still exits NO_RESULTS (2)."""
    monkeypatch.setattr(ExploitService, "get_readme", lambda self, repo: "")
    result = runner.invoke(app, ["readme", _README_URL])
    assert result.exit_code == ExitCode.NO_RESULTS, result.stdout
    assert "README.md not found" in result.output


# ---------------------------------------------------------------------------
# UPSTREAM-ERROR (end-to-end, BELOW the swallow): a throttled NVD must surface
# through the FULL real service stack. These inject the throttle at the HTTP
# layer (``HTTPClient.get_json`` / the module-level ``fetch_json``), *below* the
# broad ``except HTTPError`` sites in nvd_client / cve_service / recent_service /
# product_service. If any of those four re-raises regresses (degrading a
# RateLimitError to an empty result), cpes/cpe2cve would fall to NO_RESULTS (2)
# and latest/discover to an empty run — so these tests FAIL on such a regression,
# unlike the service-patched tests above which sit ABOVE the swallow.
# ---------------------------------------------------------------------------


def _install_http_throttle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every low-level NVD HTTP GET signal rate limiting (429)."""

    def _raise_get_json(self: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise RateLimitError("rate limited", status_code=429)

    def _raise_fetch_json(*_args: Any, **_kwargs: Any) -> Any:
        raise RateLimitError("rate limited", status_code=429)

    monkeypatch.setattr(http_mod.HTTPClient, "get_json", _raise_get_json)
    monkeypatch.setattr(http_mod, "fetch_json", _raise_fetch_json)


def test_cpes_http_throttle_below_swallow_exits_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``cpes`` throttled at the HTTP layer exits 5 (nvd_client.get_cve re-raise)."""
    _install_http_throttle(monkeypatch)
    result = runner.invoke(app, ["cpes", "CVE-2021-44228"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert not isinstance(result.exception, RateLimitError)


def test_cpe2cve_http_throttle_below_swallow_exits_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``cpe2cve`` throttled at the HTTP layer exits 5 (cve_service.cpe_to_cves re-raise)."""
    _install_http_throttle(monkeypatch)
    result = runner.invoke(app, ["cpe2cve", "cpe:2.3:a:apache:log4j:2.0"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert not isinstance(result.exception, RateLimitError)


def test_latest_http_throttle_below_swallow_exits_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``latest`` throttled on the first NVD page exits 5 (recent_service re-raise)."""
    _install_http_throttle(monkeypatch)
    result = runner.invoke(app, ["latest"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert not isinstance(result.exception, RateLimitError)


def test_discover_http_throttle_below_swallow_exits_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``discover`` throttled on the first keyword page exits 5 (product_service re-raise)."""
    _install_http_throttle(monkeypatch)
    result = runner.invoke(app, ["discover", "nginx"])
    assert result.exit_code == ExitCode.UPSTREAM_ERROR, result.stdout
    assert not isinstance(result.exception, RateLimitError)


# The empty path must DIVERGE from the throttle path: a genuine empty upstream
# (not a 429) still exits NO_RESULTS (2), proving the fix narrows only throttling.


def test_cpes_genuine_empty_exits_no_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty NVD result (totalResults 0) still exits NO_RESULTS (2), not 5."""

    def _empty_get_json(self: Any, *_args: Any, **_kwargs: Any) -> Any:
        return {"totalResults": 0, "vulnerabilities": []}

    monkeypatch.setattr(http_mod.HTTPClient, "get_json", _empty_get_json)
    result = runner.invoke(app, ["cpes", "CVE-2021-44228"])
    assert result.exit_code == ExitCode.NO_RESULTS, result.stdout


def test_cpe2cve_genuine_empty_exits_no_results(monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty NVD result (no vulnerabilities) still exits NO_RESULTS (2), not 5."""

    def _empty_get_json(self: Any, *_args: Any, **_kwargs: Any) -> Any:
        return {"totalResults": 0, "vulnerabilities": []}

    monkeypatch.setattr(http_mod.HTTPClient, "get_json", _empty_get_json)
    result = runner.invoke(app, ["cpe2cve", "cpe:2.3:a:apache:log4j:2.0"])
    assert result.exit_code == ExitCode.NO_RESULTS, result.stdout
