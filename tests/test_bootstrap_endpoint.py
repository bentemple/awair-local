"""Authenticated Docker-image bootstrap endpoint tests."""

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from server import http_tls
from server.http_plain import arm_target_ota
import patch_firmware


class BootstrapEndpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.image_path = root / "custom.bin"
        self.image_bytes = b"\x7fELFpatched image bytes"
        self.image_path.write_bytes(self.image_bytes)
        self.cfg = SimpleNamespace(
            AWAIR_IMAGE_PATH=str(self.image_path),
            AWAIR_STATE_PATH=str(self.state),
            AWAIR_SERVER_IP="192.0.2.10",
            AWAIR_TLS_PORT=8443,
            AWAIR_MQTT_PORT=1883,
            AWAIR_ADMIN_KEY="test-admin-secret",
        )
        self.write_metadata()
        self.handler_type = http_tls._make_handler(self.cfg)

    def write_metadata(self, **changes):
        meta = {
            "firmware_version": patch_firmware.PATCHED_FIRMWARE_VERSION,
            "sha256": hashlib.sha256(self.image_bytes).hexdigest(),
            "md5": hashlib.md5(self.image_bytes).hexdigest(),
            "size": len(self.image_bytes),
            "server_ip": self.cfg.AWAIR_SERVER_IP,
            "https_port": self.cfg.AWAIR_TLS_PORT,
            "mqtt_port": self.cfg.AWAIR_MQTT_PORT,
        }
        meta.update(changes)
        (self.state / "served.json").write_text(json.dumps(meta), encoding="utf-8")

    def request(self, path="/bootstrap/firmware", authorization=None, peer_ip="192.0.2.50"):
        class InProcessHandler(self.handler_type):
            def __init__(inner_self):
                inner_self.path = path
                inner_self.client_address = (peer_ip, 12345)
                inner_self.headers = {}
                if authorization is not None:
                    inner_self.headers["Authorization"] = authorization
                inner_self.response = None

            def _send(inner_self, status, body=b"", headers=()):
                response_headers = dict(headers)
                if status != 204:
                    response_headers["Content-Length"] = str(len(body))
                inner_self.response = (status, body, response_headers)

        handler = object.__new__(InProcessHandler)
        handler.__init__()
        self.handler_type.do_GET(handler)
        return handler.response

    def test_public_get_returns_exact_image_and_matching_metadata(self):
        status, body, headers = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(body, self.image_bytes)
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(headers["Content-Length"], str(len(self.image_bytes)))
        self.assertEqual(headers["Content-MD5"], base64.b64encode(hashlib.md5(body).digest()).decode("ascii"))
        self.assertEqual(headers["X-Awair-Firmware-Version"], patch_firmware.PATCHED_FIRMWARE_VERSION)
        self.assertEqual(headers["X-Awair-Server-Host"], "192.0.2.10")
        self.assertEqual(headers["X-Awair-HTTPS-Port"], "8443")
        self.assertEqual(headers["X-Awair-MQTT-Port"], "1883")
        self.assertEqual(headers["X-Awair-Image-SHA256"], hashlib.sha256(body).hexdigest())

    def test_endpoint_is_public_when_key_is_unset_or_wrong(self):
        self.cfg.AWAIR_ADMIN_KEY = ""
        self.assertEqual(self.request()[0], 200)
        self.cfg.AWAIR_ADMIN_KEY = "expected-secret"
        self.assertEqual(self.request(authorization="Bearer wrong-secret")[0], 200)

    def test_missing_or_mismatched_image_is_an_error(self):
        self.image_path.unlink()
        self.assertEqual(self.request()[0], 503)
        self.image_path.write_bytes(self.image_bytes + b"changed")
        self.assertEqual(self.request()[0], 503)

    def test_bad_metadata_is_rejected(self):
        self.write_metadata(server_ip="192.0.2.11")
        self.assertEqual(self.request()[0], 503)

    def test_read_only_bootstrap_get_does_not_consume_device_ota_permit(self):
        permit_md5 = base64.b64encode(hashlib.md5(self.image_bytes).digest()).decode("ascii")
        arm_target_ota(self.cfg, "device-1", "192.0.2.50", permit_md5)

        bootstrap = self.request(peer_ip="192.0.2.50")
        self.assertEqual(bootstrap[0], 200)

        tls_handler = self.handler_type

        class InProcessOtaHandler(tls_handler):
            def __init__(inner_self):
                inner_self.path = "/firmwares/default"
                inner_self.client_address = ("192.0.2.50", 12345)
                inner_self.response = None

            def _send(inner_self, status, body=b"", headers=()):
                inner_self.response = (status, body, dict(headers))

        ota = object.__new__(InProcessOtaHandler)
        ota.__init__()
        tls_handler.do_GET(ota)
        self.assertEqual(ota.response[0], 200)
        self.assertEqual(ota.response[1], self.image_bytes)


if __name__ == "__main__":
    unittest.main()
