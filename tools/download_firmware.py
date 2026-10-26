"""Download explicit Element release identifiers using the saved device token.

GET only, fixed Awair OTA host, no redirects, no sensor connections. Firmware
and credentials remain in ignored directories; reports contain no credentials.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl

from probe_ota import probe


def archive_result(result, version, manifest):
    item = {key: result.get(key) for key in
            ("status", "classification", "body_size", "body_sha256", "complete", "partial", "content_type")}
    item.update(version=version, source=result["url"])
    if result.get("status") == 200 and result.get("complete") and not result.get("partial"):
        body = Path(result["archive"]).read_bytes()
        if hashlib.sha256(body).hexdigest() != result["body_sha256"]:
            raise ValueError("Archived response hash mismatch")
        if body[:6] == b"\x7fELF\x01\x01" and body[18:20] == b"\x28\x00":
            target = Path("captures/firmware/by-version") / ("awair-element-" + version + ".elf")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(body)
            target.chmod(0o600)
            item.update(artifact=str(target), format="ELF32 little-endian ARM",
                        entry_point=hex(int.from_bytes(body[24:28], "little")))
    manifest[version] = item
    return item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("versions", nargs="+")
    args = parser.parse_args()
    if any(not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.ota)?", v) for v in args.versions):
        parser.error("Use explicit numeric release identifiers, optionally ending in .ota")
    os.umask(0o077)
    saved = json.loads(Path("state/device-token.json").read_text())
    if not re.fullmatch(r"awair-element_[0-9]+", saved.get("device_uuid", "")):
        raise ValueError("Expected an Awair Element device token")
    context = ssl.create_default_context(cafile="state/ota-legacy-root.pem")
    context.load_verify_locations(cafile="state/ota-intermediate.pem")
    output = Path("captures/provisioning/device-token-ota")
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest_path = Path("captures/firmware/manifest.json")
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    for version in dict.fromkeys(args.versions):
        if manifest.get(version, {}).get("artifact"):
            print(version, "already archived", manifest[version]["body_size"], "bytes", flush=True)
            continue
        entry = {"method": "GET", "url": "https://ota.awair.is/v2/firmwares/awair-element/" + version,
                 "reason": "User-requested explicit release download with authorized device provisioning token"}
        result = probe(entry, output, context, authorization="Bearer " + saved["device_token"])
        (output / ("release-" + version + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        item = archive_result(result, version, manifest)
        manifest_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        print(version, item["status"], item["classification"], item["body_size"], "bytes",
              "ELF saved" if item.get("artifact") else "no ARM ELF", flush=True)


if __name__ == "__main__":
    main()
