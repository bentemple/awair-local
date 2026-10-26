"""Locate a locally blocked device registration; never send network requests."""

import argparse
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit


def find_registration(root, expected_device_id):
    for line in reversed((root / "responses.jsonl").read_text().splitlines()):
        row = json.loads(line)
        target = urlsplit(row.get("url", ""))
        if (row.get("method") != "POST" or target.hostname != "internal.awair.is"
                or not re.fullmatch(r"/v1(?:\.2)?/users/[0-9]+/register-device", target.path)):
            continue
        info = row.get("request_body")
        if not info:
            continue
        try:
            body = json.loads((root / info["file"]).read_bytes())
        except (ValueError, OSError):
            continue
        if not isinstance(body, dict):
            continue
        if (str(body.get("device_id", body.get("deviceId"))) != str(expected_device_id)
                or body.get("device_type", body.get("deviceType")) != "awair-element"
                or not body.get("secure_code", body.get("secureCode"))):
            continue
        return {"url": row["url"], "body": body, "capture_time": row["time"],
                "locally_blocked": row.get("locally_blocked", False)}
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=40)
    parser.add_argument("--device-id", required=True, help="Element device ID to match")
    args = parser.parse_args()
    os.umask(0o077)
    output = Path("captures/provisioning")
    output.mkdir(mode=0o700, exist_ok=True)
    for _ in range(max(1, args.seconds)):
        if record := find_registration(Path("captures/phone"), args.device_id):
            (output / "registration.json").write_text(json.dumps(record, indent=2) + "\n")
            print("Captured device secure code privately; locally blocked:", record["locally_blocked"], flush=True)
            return
        time.sleep(1)
    print("No device registration secureCode captured yet")


if __name__ == "__main__":
    main()
