#!/usr/bin/env python3
"""Validate package, changelog, and optional release-tag version agreement."""

from __future__ import annotations

import argparse
import ast
import re
import tarfile
import zipfile
from email.parser import BytesParser
from email.policy import default
from pathlib import Path, PurePosixPath

from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
_PUBLIC_VERSION_RE = re.compile(
    r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:(?:a|b|rc)(?:0|[1-9]\d*))?"
    r"(?:\.post(?:0|[1-9]\d*))?"
    r"(?:\.dev(?:0|[1-9]\d*))?"
)


class ContractError(ValueError):
    """Release metadata disagrees or cannot be read."""


def _package_version(root: Path) -> str:
    init_path = root / "src" / "pocmap" / "__init__.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if (
            any(
                isinstance(target, ast.Name) and target.id == "__version__"
                for target in node.targets
            )
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    raise ContractError(f"Could not find a literal __version__ in {init_path}")


def _validated_version(value: str, *, label: str) -> Version:
    try:
        parsed = Version(value)
    except InvalidVersion as exc:
        raise ContractError(f"{label} {value!r} is not a valid canonical PEP 440 version") from exc
    if _PUBLIC_VERSION_RE.fullmatch(value) is None or str(parsed) != value:
        raise ContractError(f"{label} {value!r} is not a valid canonical PEP 440 version")
    return parsed


def _distribution_metadata(path: Path, *, kind: str) -> tuple[str, str]:
    if kind == "wheel":
        with zipfile.ZipFile(path) as archive:
            metadata_paths = [
                name
                for name in archive.namelist()
                if name.endswith(".dist-info/METADATA")
            ]
            if len(metadata_paths) != 1:
                raise ContractError(
                    f"Wheel {path.name!r} must contain exactly one .dist-info/METADATA"
                )
            payload = archive.read(metadata_paths[0])
    else:
        with tarfile.open(path, mode="r:gz") as archive:
            metadata_members = [
                member
                for member in archive.getmembers()
                if member.isfile()
                and len(PurePosixPath(member.name).parts) == 2
                and PurePosixPath(member.name).name == "PKG-INFO"
            ]
            if len(metadata_members) != 1:
                raise ContractError(
                    f"Sdist {path.name!r} must contain exactly one top-level PKG-INFO"
                )
            extracted = archive.extractfile(metadata_members[0])
            if extracted is None:
                raise ContractError(f"Could not read metadata from sdist {path.name!r}")
            payload = extracted.read()

    message = BytesParser(policy=default).parsebytes(payload)
    name = message.get("Name")
    version = message.get("Version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise ContractError(f"{path.name!r} metadata must declare Name and Version")
    return name, version


def validate_release_artifacts(dist_dir: Path, *, expected_version: str) -> None:
    """Validate the exact wheel and sdist filenames plus embedded metadata."""
    expected = _validated_version(expected_version, label="Package version")
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise ContractError(
            f"Expected exactly one wheel and one sdist in {dist_dir}, "
            f"found {len(wheels)} wheel(s) and {len(sdists)} sdist(s)"
        )

    try:
        wheel_identity = parse_wheel_filename(wheels[0].name)[:2]
        sdist_identity = parse_sdist_filename(sdists[0].name)
    except (InvalidWheelFilename, InvalidSdistFilename) as exc:
        raise ContractError(str(exc)) from exc
    artifacts = (
        ("wheel", wheels[0], wheel_identity),
        ("sdist", sdists[0], sdist_identity),
    )
    for kind, path, (filename_name, filename_version) in artifacts:
        if canonicalize_name(filename_name) != "pocmap":
            raise ContractError(f"{kind} filename declares project {filename_name!r}, not 'pocmap'")
        if filename_version != expected:
            raise ContractError(
                f"{kind} version {filename_version} does not match package version {expected_version}"
            )
        metadata_name, metadata_version = _distribution_metadata(path, kind=kind)
        if canonicalize_name(metadata_name) != "pocmap":
            raise ContractError(f"{kind} metadata declares project {metadata_name!r}, not 'pocmap'")
        parsed_metadata_version = _validated_version(
            metadata_version, label=f"{kind} metadata version"
        )
        if parsed_metadata_version != expected:
            raise ContractError(
                f"{kind} metadata version {metadata_version} does not match package version "
                f"{expected_version}"
            )


def validate_release_metadata(root: Path, *, tag: str | None) -> str:
    """Return the package version after checking changelog and optional tag."""
    version = _package_version(root)
    _validated_version(version, label="Package version")
    changelog_path = root / "CHANGELOG.md"
    changelog = changelog_path.read_text(encoding="utf-8")
    section = re.compile(rf"^## \[{re.escape(version)}\](?:\s+-\s+\d{{4}}-\d{{2}}-\d{{2}})?\s*$", re.MULTILINE)
    if section.search(changelog) is None:
        raise ContractError(f"CHANGELOG.md has no section for package version {version}")

    if tag:
        if not tag.startswith("v") or len(tag) == 1:
            raise ContractError(f"Release tag must be v<semver>, got {tag!r}")
        tag_version = tag[1:]
        _validated_version(tag_version, label="Release tag version")
        if f"v{tag_version}" != tag:
            raise ContractError(f"Release tag must be v<semver>, got {tag!r}")
        if tag_version != version:
            raise ContractError(
                f"Release tag {tag!r} does not match package version {version!r}"
            )
        unreleased = re.search(
            r"^## \[Unreleased\][ \t]*$", changelog, re.MULTILINE
        )
        if unreleased is None:
            raise ContractError("CHANGELOG.md has no [Unreleased] section")
        remainder = changelog[unreleased.end() :]
        next_section = re.search(r"^## \[", remainder, re.MULTILINE)
        unreleased_body = (
            remainder[: next_section.start()] if next_section is not None else remainder
        )
        if unreleased_body.strip():
            raise ContractError(
                "CHANGELOG.md Unreleased section must be empty for a release tag"
            )
    return version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=None, help="Optional Git tag, e.g. v2.9.0")
    parser.add_argument(
        "--dist",
        type=Path,
        default=None,
        help="Optional dist directory containing the one wheel and sdist to validate",
    )
    args = parser.parse_args()
    try:
        version = validate_release_metadata(ROOT, tag=args.tag or None)
        if args.dist is not None:
            validate_release_artifacts(args.dist, expected_version=version)
    except (ContractError, OSError, SyntaxError, tarfile.TarError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
    artifact_note = " and artifacts" if args.dist is not None else ""
    print(f"Release metadata{artifact_note} valid for {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
