import gzip
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mitmproxy import ctx, exceptions, http
from mitmproxy.test import tflow

from quarantine import Quarantine


class QuarantineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.options = SimpleNamespace(archive_dir=str(self.root), sensor_ips="192.0.2.33,192.0.2.25",
                                       stream_large_bodies=None, dnat_sni=False, dnat_http=False)
        self.patch = patch.object(ctx, "options", self.options, create=True)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addon = Quarantine()

    def test_firmware_saved_but_not_forwarded(self):
        flow = tflow.tflow(resp=True)
        payload = b"firmware-image\x00" * 1024
        flow.response = http.Response.make(200, payload, {"Content-Type": "application/octet-stream"})
        self.addon.responseheaders(flow)
        self.assertIs(flow.response.stream, False)
        self.addon.response(flow)
        self.assertEqual(flow.response.status_code, 503)
        self.assertNotIn(payload, flow.response.raw_content)
        record = json.loads((self.root / "responses.jsonl").read_text())
        self.assertEqual((self.root / record["raw_body"]["file"]).read_bytes(), payload)

    def test_gzip_and_partial_not_misrepresented_as_complete_image(self):
        flow = tflow.tflow(resp=True)
        payload = b"part-of-firmware"
        wire = gzip.compress(payload)
        flow.response = http.Response.make(206, b"",
            {"Content-Encoding": "gzip", "Content-Range": "bytes 0-15/99999"})
        flow.response.raw_content = wire
        self.addon.response(flow)
        record = json.loads((self.root / "responses.jsonl").read_text())
        self.assertTrue(record["partial"])
        self.assertEqual((self.root / record["raw_body"]["file"]).read_bytes(), wire)
        self.assertEqual((self.root / record["decoded_body"]["file"]).read_bytes(), payload)
        self.assertEqual(flow.response.status_code, 503)

    def test_disk_failure_still_blocks_response(self):
        flow = tflow.tflow(resp=True)
        flow.response = http.Response.make(200, b"firmware")
        with patch.object(self.addon, "save", side_effect=OSError("disk full")):
            with self.assertLogs("quarantine", "ERROR"):
                self.addon.response(flow)
        self.assertEqual(flow.response.status_code, 503)
        self.assertNotIn(b"firmware", flow.response.raw_content)

    def test_other_clients_rejected_and_sensors_allowed(self):
        for addr, blocked in [("192.0.2.33", False), ("192.0.2.25", False), ("192.0.2.10", True)]:
            client = SimpleNamespace(peername=(addr, 1234), error=None)
            self.addon.client_connected(client)
            self.assertEqual(bool(client.error), blocked)

    def test_streaming_configuration_rejected(self):
        self.options.stream_large_bodies = "1m"
        with self.assertRaises(exceptions.OptionsError):
            self.addon.configure({"stream_large_bodies"})

    def test_sni_recovers_destination_after_dnat(self):
        self.options.dnat_sni = True
        server = SimpleNamespace(address=("198.51.100.18", 8080), sni=None)
        data = SimpleNamespace(client_hello=SimpleNamespace(sni="ota.awair.is", cipher_suites=[], extensions=[]),
                               context=SimpleNamespace(server=server, client=SimpleNamespace(peername=("192.0.2.33", 1234))))
        self.addon.tls_clienthello(data)
        self.assertEqual(server.address, ("ota.awair.is", 443))
        self.assertEqual(server.sni, "ota.awair.is")
        data.client_hello.sni = None
        self.addon.tls_clienthello(data)
        self.assertEqual(server.address, ("missing-sni.invalid", 443))

    def test_no_sni_recovers_host_only_after_tls(self):
        self.options.dnat_sni = True
        flow = tflow.tflow()
        flow.client_conn.sni = None
        flow.request.host = "missing-sni.invalid"
        flow.request.host_header = "ota.awair.is"
        self.addon.requestheaders(flow)
        self.assertEqual(flow.request.host, "ota.awair.is")
        self.assertEqual(flow.request.port, 443)
        self.assertIsNone(flow.response)

    def test_plain_http_destination_recovered_and_response_withheld(self):
        self.options.dnat_http = True
        flow = tflow.tflow()
        flow.request.host_header = "example.awair.is"
        self.addon.requestheaders(flow)
        self.assertEqual((flow.request.scheme, flow.request.host, flow.request.port),
                         ("http", "example.awair.is", 80))
        flow.response = http.Response.make(200, b'{"pins":["test"]}')
        self.addon.response(flow)
        self.assertEqual(flow.response.status_code, 503)
        self.assertNotIn(b"pins", flow.response.raw_content)

    def test_raw_protocol_bytes_removed(self):
        message = SimpleNamespace(content=b"firmware")
        flow = SimpleNamespace(messages=[message], kill=lambda: None)
        self.addon.tcp_message(flow)
        self.assertEqual(message.content, b"")


if __name__ == "__main__":
    unittest.main()
