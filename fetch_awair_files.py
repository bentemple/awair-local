#!/usr/bin/env python3
"""Fetch the stock Awair Element 1.6.1 firmware and the R2 v3 sound assets."""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

STOCK_161_SHA256 = "22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803"
STOCK_161_URL = (
    "https://github.com/804682D2/awair-firmware-collection/raw/refs/heads/main/"
    "firmware/element/1.6.1/stock.elf"
)
FIRMWARE_REL = Path("captures/firmware/by-version/awair-element-1.6.1.elf")
SOUNDS_REL = Path("server/assets/awair-r2/v3")
USER_AGENT = "awair-local-fetch/1.0"
TIMEOUT_SECONDS = 30
SOUND_HINT = ("Awair may no longer host these; find another copy and check it "
              "against the README hashes")


class FetchError(Exception):
    """A file could not be fetched or failed verification."""


def sha256_file(path):
    """Return the hex sha256 of a file, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _open_source(source):
    """Open an http(s)/file URL via urllib, or a local path, for reading."""
    if urllib.parse.urlparse(source).scheme in ("http", "https", "file"):
        request = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
        return urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS)
    return open(source, "rb")


def fetch_file(source, dest, sha256, label):
    """Download or copy source to dest; verify sha256 before os.replace.

    Existing dest with the right hash -> skipped. Any failure -> temp removed, dest untouched.
    """
    dest = Path(dest)
    if dest.is_file() and sha256_file(dest) == sha256:
        print(f"{label}: ok (already present)")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=dest.name + ".", suffix=".part")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out, _open_source(source) as src:
            shutil.copyfileobj(src, out)
        got = sha256_file(tmp)
        if got != sha256:
            raise FetchError(f"sha256 mismatch: expected {sha256}, got {got}")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    print(f"{label}: ok")


def fetch_firmware(source, root):
    """Fetch the stock 1.6.1 firmware into root and return its path."""
    dest = Path(root) / FIRMWARE_REL
    fetch_file(source, dest, STOCK_161_SHA256, "firmware")
    return dest


def _load_manifest(root):
    """Return the parsed sound manifest under root."""
    with open(Path(root) / SOUNDS_REL / "manifest.json", encoding="utf-8") as f:
        return json.load(f)


def fetch_sounds(root):
    """Fetch every manifest sound into root; return the names that failed."""
    root = Path(root)
    failed = []
    for asset in _load_manifest(root)["assets"]:
        name = asset["name"]
        try:
            if Path(name).name != name:
                raise FetchError(f"unsafe asset name {name!r}")
            fetch_file(asset["url"], root / SOUNDS_REL / name, asset["sha256"], name)
        except Exception as exc:
            print(f"{name}: FAILED: {exc}")
            failed.append(name)
    return failed


def main(argv=None):
    """Run the firmware and sound fetches and return the exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("firmware", nargs="?", default=STOCK_161_URL,
                        help="stock 1.6.1 firmware URL (http/https/file) or local path "
                             "(default: awair-firmware-collection on GitHub)")
    source.add_argument("--sounds-only", action="store_true",
                        help="fetch sounds without fetching firmware")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent,
                        help="repo root (default: directory of this script)")
    args = parser.parse_args(argv)

    ok = True
    if not args.sounds_only:
        try:
            fetch_firmware(args.firmware, args.root)
        except Exception as exc:
            print(f"firmware: FAILED: {exc}")
            ok = False
    else:
        print("firmware: skipped (--sounds-only)")

    failed = fetch_sounds(args.root)
    total = len(_load_manifest(args.root)["assets"])
    print(f"sounds: {total - len(failed)} ok, {len(failed)} failed: "
          f"{', '.join(failed) or 'none'}")
    if failed:
        print(SOUND_HINT)
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
