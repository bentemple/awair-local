#!/usr/bin/env python3
"""Record the patcher source hash for a new patched firmware version.

Run after intentionally bumping PATCHED_FIRMWARE_VERSION in patch_firmware.py.
An existing version's record is immutable: changing patch behavior requires a
new version key rather than silently replacing its recorded fingerprint.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "firmware_patch_releases.json"
PATCHER = ROOT / "patch_firmware.py"
VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse canonical numeric major.minor.patch versions without dependencies."""
    if not isinstance(version, str) or VERSION_RE.fullmatch(version) is None:
        raise ValueError(f"invalid firmware version {version!r}; expected numeric major.minor.patch")
    return tuple(int(component) for component in version.split("."))


def record_release(manifest_path: Path, patcher_path: Path, version: str) -> str:
    """Add a new monotonically increasing release record, preserving old fingerprints."""
    version_parts = parse_version(version)
    digest = hashlib.sha256(patcher_path.read_bytes()).hexdigest()
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text())
    else:
        manifest = {"schema_version": 1, "releases": {}}
    releases = manifest.setdefault("releases", {})
    previous = releases.get(version)
    if previous is not None:
        if previous["patcher_sha256"] != digest:
            raise ValueError(
                f"release {version} already records patcher SHA-256 "
                f"{previous['patcher_sha256']}; bump PATCHED_FIRMWARE_VERSION "
                "before recording changed patch behavior")
        return f"release {version} already records this patcher source"

    recorded_versions = [parse_version(recorded) for recorded in releases]
    highest = max(recorded_versions, default=None)
    if highest is not None and version_parts <= highest:
        highest_text = ".".join(map(str, highest))
        raise ValueError(
            f"new firmware version {version} must be greater than the highest "
            f"recorded release {highest_text}")

    releases[version] = {"patcher_sha256": digest}
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return f"recorded release {version}: {digest}"


def main() -> int:
    # Import the single source of truth for the running firmware version.
    sys.path.insert(0, str(ROOT))
    import patch_firmware

    try:
        message = record_release(MANIFEST, PATCHER, patch_firmware.PATCHED_FIRMWARE_VERSION)
    except (ValueError, KeyError, json.JSONDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
