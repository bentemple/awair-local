"""Temporarily replace the known sensor proxy with a handshake-only relay.

The original proxy command is saved privately and exec'd again on timeout,
relay failure, SIGINT, or SIGTERM. No firewall or routing rules are changed.
"""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def command(pid):
    return Path(f"/proc/{pid}/cmdline").read_bytes().decode().rstrip("\0").split("\0")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-pid", type=int, required=True)
    parser.add_argument("--old-relay-pid", type=int)
    parser.add_argument("--duration", type=int, choices=range(1, 301), default=300)
    parser.add_argument("--listen", required=True, help="Proxy host LAN address")
    parser.add_argument("--sensor", action="append", required=True, help="Sensor IP to relay; repeat as needed")
    args = parser.parse_args()
    os.umask(0o077)
    original = command(args.proxy_pid)
    if (not any(Path(item).name == "quarantine.py" for item in original) or "8080" not in original
            or not any("mitmdump" in item for item in original)):
        raise SystemExit("Refusing to replace an unrecognized proxy process")
    cwd = Path(f"/proc/{args.proxy_pid}/cwd").resolve()
    (cwd / "state/8080-before-relay.json").write_text(json.dumps({"args": original, "cwd": str(cwd)}, indent=2))
    if args.old_relay_pid:
        try:
            previous = command(args.old_relay_pid)
        except FileNotFoundError:
            previous = []
        if previous:
            if "handshake_baseline.py" not in previous or "8083" not in previous:
                raise SystemExit("Refusing to stop an unrecognized auxiliary process")
            os.kill(args.old_relay_pid, signal.SIGTERM)

    relay = None

    def stop_window(signum, frame):
        raise SystemExit(0)

    signal.signal(signal.SIGINT, stop_window)
    signal.signal(signal.SIGTERM, stop_window)
    try:
        os.kill(args.proxy_pid, signal.SIGTERM)
        for _ in range(50):
            if not Path(f"/proc/{args.proxy_pid}").exists():
                break
            time.sleep(0.1)
        output = cwd / "captures/provisioning/handshake-8080"
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        relay_args = [sys.executable, "handshake_baseline.py", "--listen", args.listen,
                      "--port", "8080", "--upstream", "ota.awair.is", "--duration", str(args.duration),
                      "--output", str(output)]
        for sensor in args.sensor:
            relay_args.extend(["--sensor", sensor])
        with (output / "relay.log").open("a") as log:
            relay = subprocess.Popen(relay_args, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
            time.sleep(0.3)
            if relay.poll() is not None:
                raise RuntimeError("Handshake relay failed to start; see private relay.log")
            print("Port 8080: handshake-only relay active; automatic proxy restoration after window", flush=True)
            relay.wait()
    finally:
        if relay and relay.poll() is None:
            relay.terminate()
            try:
                relay.wait(timeout=5)
            except subprocess.TimeoutExpired:
                relay.kill()
                relay.wait()
        print("Restoring original port 8080 mitmproxy command", flush=True)
        os.chdir(cwd)
        os.execv(original[0], original)


if __name__ == "__main__":
    main()
