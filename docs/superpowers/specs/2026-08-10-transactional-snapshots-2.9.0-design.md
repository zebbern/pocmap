# Transactional snapshots and PocMap 2.9.0 design

## Goal

Release the completed source-health and boundary-correctness work as PocMap 2.9.0,
while closing the remaining race in same-query `latest --diff` and `discover --diff`
snapshot updates.

## Snapshot transaction

Each normalized query key owns an advisory lock file beside its snapshot. The
snapshot store acquires that lock before loading the previous baseline and holds
it through saving and reloading the current baseline and computing the diff. Two
processes using the same query therefore observe a strict sequence; different
query keys remain independent. The lock uses the operating system's standard
advisory-lock API so a crashed process cannot leave a permanently stale lock and
no runtime dependency is added.

The transaction belongs in `SnapshotStore`, not the CLI. This keeps all callers
on one persistence contract and makes the race testable through the store's real
filesystem behavior. Existing `load_snapshot` and `save_snapshot` APIs remain
available for callers that do not need a compare-and-replace transaction.

## Failure behavior

Lock acquisition or snapshot persistence failures remain explicit local I/O
errors; they are not converted into an empty diff. Existing corruption handling
is unchanged: a corrupt previous snapshot is treated as no baseline. Atomic file
replacement remains the durability mechanism inside the lock.

## Release contract

The release version is 2.9.0 because public CLI/MCP payloads gain additive
source-health fields and unknown upstream states no longer behave as definitive
negative results. The changelog moves all current Unreleased entries into a
dated 2.9.0 section and leaves Unreleased empty. The package version, README
badge, MCP manifest, pinned consumer example, generated references, tag, wheel,
and sdist must all agree on 2.9.0.

The reviewed branch is merged through GitHub only after local release gates and
required CI checks pass. The annotated `v2.9.0` tag is created from the merged
default-branch commit. The tag-triggered workflow publishes the exact CI-built
artifacts through PyPI Trusted Publishing. Post-release verification installs
the public package in a clean environment and exercises CLI plus MCP paths.

## Verification

- A real two-process regression proves the second same-query transaction diffs
  against the first transaction's committed baseline.
- Focused snapshot/CLI tests pass before the broad suite.
- Ruff, strict mypy, all offline tests, generated/public contracts, strict docs,
  tag metadata, and exact sdist-to-wheel smoke pass before publication.
- GitHub CI and the tag release workflow complete successfully.
- PyPI reports 2.9.0 and a clean public install passes CLI/MCP smoke.

