#!/usr/bin/env python3
"""Start a device-restricted, quarantining capture using the project install."""

import argparse
import ipaddress
import os
from pathlib import Path
from datetime import datetime, timezone
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sensor", action="append", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--listen", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--chain", choices=["emudhra", "emudhra-old"], default="emudhra-old")
    parser.add_argument("--cert", type=Path, help="Optional device-compatible PEM leaf key/certificate/chain.")
    parser.add_argument("--client-ciphers", help="Explicit client-side OpenSSL cipher list for compatibility tests.")
    parser.add_argument("--tls12", action="store_true", help="Use TLS 1.2 only on the sensor-facing listener.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--upstream", help="Confirmed upstream hostname for DNAT/reverse mode; otherwise transparent mode.")
    modes.add_argument("--sni-dnat", action="store_true", help="Recover original HTTPS hostname from TLS SNI after UniFi DNAT.")
    modes.add_argument("--http-dnat", action="store_true", help="Quarantine plain HTTP after DNAT, routing by Host.")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.upstream and (not all(c.isalnum() or c in ".-" for c in args.upstream)
                          or args.upstream.startswith("-")):
        parser.error("upstream must be a hostname without scheme, path, or port")
    root = Path(__file__).resolve().parent
    os.umask(0o077)
    capture = root / "captures" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    capture.mkdir(parents=True, mode=0o700)
    state = root / "state"
    state.mkdir(mode=0o700, exist_ok=True)
    mode = f"reverse:https://{args.upstream}:443" if args.upstream else "transparent"
    if args.sni_dnat:
        mode = "reverse:https://missing-sni.invalid:443"
    if args.http_dnat:
        mode = "reverse:http://missing-host.invalid:80"
    command = [str(root / ".venv/bin/mitmdump"), "--mode", mode,
               "--listen-host", str(args.listen), "--listen-port", str(args.port),
               f"--{args.chain}", "--set", f"confdir={state}",
               "--set", "body_size_limit=256m", "--set", "stream_large_bodies",
               "--set", "rawtcp=false", "--set", "http2=false",
               "--set", "connection_strategy=lazy", "--set", "upstream_cert=false",
               "--set", "keep_host_header=true", "--set", f"dnat_sni={str(args.sni_dnat).lower()}",
               "--set", f"dnat_http={str(args.http_dnat).lower()}",
               "--set", f"sensor_ips={','.join(map(str, args.sensor))}",
               "--set", f"archive_dir={capture}", "-s", str(root / "quarantine.py"),
               "-s", str(root / "tls_diagnostics.py"), "--set", f"tls_diag_dir={capture / 'tls'}"]
    if args.cert:
        command.extend(["--certs", str(args.cert.resolve()),
                        "--set", "tls_ecdh_curve_client=secp256r1"])
    if args.client_ciphers:
        command.extend(["--set", f"ciphers_client={args.client_ciphers}"])
    if args.tls12:
        command.extend(["--set", "tls_version_client_min=TLS1_2",
                        "--set", "tls_version_client_max=TLS1_2"])
    print(f"Archiving to {capture}; all upstream HTTP responses withheld.", flush=True)
    print("Before triggering an update: block direct sensor Internet egress, including IPv6.", flush=True)
    environment = os.environ.copy()
    environment["PYTHONUNBUFFERED"] = "1"
    raise SystemExit(subprocess.call(command, cwd=root, env=environment))


if __name__ == "__main__":
    main()
