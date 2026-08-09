# Transactional Snapshots and PocMap 2.9.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serialize same-query snapshot diff updates across processes and publish the completed reliability work as PocMap 2.9.0.

**Architecture:** `SnapshotStore` owns a dependency-free per-query OS advisory lock and exposes one atomic update-and-diff operation. Release metadata is then cut consistently to 2.9.0 and the exact reviewed commit is promoted through GitHub CI, an annotated tag, Trusted Publishing, and a public-install smoke.

**Tech Stack:** Python 3.10+, `fcntl` on POSIX, `msvcrt` on Windows, pytest, Ruff, mypy, setuptools, GitHub Actions, PyPI Trusted Publishing.

## Global Constraints

- Do not add a runtime dependency for file locking.
- Preserve the existing snapshot JSON schema and standalone load/save APIs.
- Lock only identical query keys; unrelated queries must not block each other.
- Do not stage `AGENTS.md`, `_out.txt`, `_recent.txt`, or `report_tested_myself/`.
- Publish only artifacts built from the merged and annotated `v2.9.0` commit.

---

### Task 1: Prove and fix the snapshot race

**Files:**
- Modify: `tests/test_snapshot.py`
- Modify: `src/pocmap/services/snapshot.py`
- Modify: `src/pocmap/cli.py`

**Interfaces:**
- Consumes: `SnapshotStore.load`, `SnapshotStore.save`, and `diff_snapshots`.
- Produces: `SnapshotStore.update_and_diff(query_key, cves, *, cvss_delta, epss_delta) -> SnapshotDiff` and `update_snapshot_and_diff(...) -> SnapshotDiff`.

- [ ] **Step 1: Write the failing two-process regression**

  Add a spawn-safe worker to `tests/test_snapshot.py`. The first process pauses
  inside `SnapshotStore.save`; the second performs the same query transaction.
  Assert the second diff contains its current CVE as added and the first
  process's CVE as removed. Removing the lock must make this assertion fail.

- [ ] **Step 2: Run the regression to verify RED**

  Run: `python -m pytest tests/test_snapshot.py::test_same_query_updates_are_serialized_across_processes -q`

  Expected: failure because `SnapshotStore.update_and_diff` does not exist.

- [ ] **Step 3: Implement the minimal transaction**

  Add a private context manager that opens `<query_key>.lock`, acquires a
  one-byte blocking advisory lock with `msvcrt.locking` on Windows or
  `fcntl.flock` on POSIX, and always unlocks on exit. Implement
  `SnapshotStore.update_and_diff` as lock → load → save → load →
  `diff_snapshots`. Add a module-level convenience wrapper and change CLI
  `_compute_diff` to call it.

- [ ] **Step 4: Verify GREEN and adjacent behavior**

  Run: `python -m pytest tests/test_snapshot.py tests/test_cli_features.py tests/test_notify.py -q`

  Expected: all selected tests pass.

### Task 2: Cut consistent 2.9.0 metadata

**Files:**
- Modify: `src/pocmap/__init__.py`
- Modify: `CHANGELOG.md`
- Modify: `README.md`
- Modify: `mcp_config.json`
- Modify: `examples/ci-github-actions.yml`
- Regenerate: `docs/reference/mcp-tools.md`
- Regenerate: `docs/reference/schemas.md`

**Interfaces:**
- Consumes: literal `pocmap.__version__` and the release/public validators.
- Produces: one consistent PEP 440 version, changelog release section, manifest, examples, and artifacts.

- [ ] **Step 1: Move Unreleased notes to 2.9.0**

  Leave an empty `## [Unreleased]`, add `## [2.9.0] - 2026-08-10`, and update
  compare links to `v2.8.2...v2.9.0` and `v2.9.0...HEAD`.

- [ ] **Step 2: Update runtime and consumer-visible versions**

  Replace current release identifiers in the package initializer, README badge,
  MCP manifest, and pinned GitHub Actions consumer example with `2.9.0`.

- [ ] **Step 3: Regenerate and validate contracts**

  Run: `python scripts/generate_mcp_docs.py`

  Run: `python scripts/validate_release.py --tag v2.9.0`

  Run: `python scripts/validate_public_contracts.py`

  Expected: all commands exit zero and every runtime/public version agrees.

### Task 3: Verify the exact release candidate

**Files:**
- No production edits expected.

**Interfaces:**
- Consumes: the complete working tree.
- Produces: fresh evidence for source, docs, package, CLI, and MCP behavior.

- [ ] **Step 1: Run static and full regression gates**

  Run Ruff over `src tests scripts`, strict mypy over `src`, the full offline
  pytest suite, generated-doc check, public-contract validator, strict MkDocs,
  workflow YAML/JSON parsing, and `git diff --check`.

- [ ] **Step 2: Build and smoke exact artifacts**

  Build the sdist, derive the wheel from that sdist without dependency cache,
  run Twine and artifact metadata validation, install `pocmap[server]` from the
  exact wheel in a clean environment, run `pip check`, and execute
  `scripts/smoke_wheel.py` plus installed-wheel public-contract checks.

- [ ] **Step 3: Run live boundary evidence**

  Execute the bounded upstream URL checks and installed-product live smoke. The
  smoke must retain known Log4Shell GitHub PoCs and complete a real MCP STDIO
  initialize/list/tool flow.

### Task 4: Review, merge, tag, publish, and verify

**Files:**
- Stage only the release scope documented above; preserve unrelated user files.

**Interfaces:**
- Consumes: green release candidate and authenticated GitHub/PyPI workflows.
- Produces: merged GitHub commit, annotated `v2.9.0` tag, GitHub Release, and public PyPI package.

- [ ] **Step 1: Commit and push the release branch**

  Review the staged diff, commit with `Release 2.9.0: truthful source health and artifact proof`, and push `z/release-2.9.0`.

- [ ] **Step 2: Open a ready PR and wait for CI**

  Create a PR to `main` describing behavior, root causes, user impact, and fresh
  verification. Do not merge until required checks succeed.

- [ ] **Step 3: Merge and tag the exact main commit**

  Merge without force, update local `main`, confirm the merged tree/version, create
  annotated tag `v2.9.0`, and push that tag.

- [ ] **Step 4: Wait for publishing and verify consumers**

  Wait for the release workflow and GitHub Release. Confirm PyPI exposes 2.9.0,
  install it in a clean environment, and run CLI version plus MCP/artifact smoke.

