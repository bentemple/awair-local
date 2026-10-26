"""Opt-in live TLS test: connects only to example.com via a loopback listener."""

import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest


@unittest.skipUnless(os.environ.get("AWAIR_LIVE_TEST") == "1", "set AWAIR_LIVE_TEST=1 for network test")
class LiveProxyTest(unittest.TestCase):
    def test_dnat_sni_and_quarantine_over_tls(self):
        self.check_capture("example.com")

    def test_no_sni_host_recovery_and_quarantine_over_tls(self):
        self.check_capture(None)

    def check_capture(self, sni):
        root = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            command = [str(root / ".venv/bin/mitmdump"),
                       "--mode", "reverse:https://missing-sni.invalid:443",
                       "--listen-host", "127.0.0.1", "--listen-port", str(port),
                       "--emudhra-old", "--set", f"confdir={base / 'state'}",
                       "--set", "connection_strategy=lazy", "--set", "upstream_cert=false",
                       "--set", "keep_host_header=true", "--set", "dnat_sni=true",
                       "--set", "rawtcp=false", "--set", "http2=false",
                       "--set", "body_size_limit=256m", "--set", "stream_large_bodies",
                       "--set", "sensor_ips=127.0.0.1",
                       "--set", f"archive_dir={base / 'archive'}", "-s", str(root / "quarantine.py")]
            if cert := os.environ.get("AWAIR_TEST_CERT"):
                command.extend(["--certs", str(Path(cert).resolve()),
                                "--set", "tls_ecdh_curve_client=secp256r1"])
            with (base / "proxy.log").open("w+") as log:
                proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
                try:
                    for _ in range(100):
                        if proc.poll() is not None:
                            log.seek(0)
                            self.fail(log.read())
                        try:
                            connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                            break
                        except OSError:
                            time.sleep(0.05)
                    else:
                        self.fail("proxy did not start")
                    # Simulate a device trusting the interception chain; this does
                    # not assert that an actual Awair trusts the chain. Upstream
                    # validation in mitmproxy remains enabled throughout this test.
                    context = ssl._create_unverified_context()
                    if cert:
                        context.maximum_version = ssl.TLSVersion.TLSv1_2
                        context.set_ecdh_curve("prime256v1")
                        context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
                    with context.wrap_socket(connection, server_hostname=sni) as tls:
                        tls.settimeout(20)
                        tls.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                        response = b""
                        while chunk := tls.recv(65536):
                            response += chunk
                    self.assertIn(b"503", response.split(b"\r\n")[0])
                    self.assertIn(b"upstream response withheld", response)
                    records = [json.loads(line) for line in (base / "archive/responses.jsonl").read_text().splitlines()]
                    self.assertEqual(len(records), 1)
                    record = records[0]
                    self.assertEqual(record["status"], 200)
                    self.assertEqual(record["url"], "https://example.com/")
                    body = (base / "archive" / record["raw_body"]["file"]).read_bytes()
                    self.assertIn(b"Example Domain", body)
                    self.assertNotIn(b"Example Domain", response)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    unittest.main()
