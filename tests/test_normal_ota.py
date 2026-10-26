"""Normal Binary Ninja OTA upgrade endpoint tests."""

import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from server.http_plain import _make_handler
import patch_firmware


class NormalOtaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.state = root / "state"
        self.state.mkdir()
        self.image_path = root / "custom.bin"
        self.image = b"\x7fELF custom patched firmware\x00\xff"
        self.image_path.write_bytes(self.image)
        self.md5 = base64.b64encode(hashlib.md5(self.image).digest()).decode("ascii")
        self.sha256 = hashlib.sha256(self.image).hexdigest()
        self.cfg = SimpleNamespace(
            AWAIR_IMAGE_PATH=str(self.image_path),
            AWAIR_STATE_PATH=str(self.state),
        )
        (self.state / "served.json").write_text(json.dumps({
            "firmware_version": patch_firmware.PATCHED_FIRMWARE_VERSION,
            "sha256": self.sha256,
            "md5": hashlib.md5(self.image).hexdigest(),
            "size": len(self.image),
        }), encoding="utf-8")
        self.handler_type = _make_handler(self.cfg)

    def request(self, device_id="12345", version="force", peer_ip="192.0.2.40", model="awair-element"):
        path = f"/v2/devices/{model}/{device_id}/upgrade?type=awair-element&version={version}"

        class InProcessHandler(self.handler_type):
            def __init__(inner_self):
                inner_self.path = path
                inner_self.client_address = (peer_ip, 12345)
                inner_self.response = None

            def _send(inner_self, status, body=b"", headers=()):
                response_headers = dict(headers)
                if status != 204:
                    response_headers["Content-Length"] = str(len(body))
                inner_self.response = (status, body, response_headers)
                return status

        handler = object.__new__(InProcessHandler)
        handler.__init__()
        self.handler_type.do_GET(handler)
        return handler.response

    def test_normal_path_serves_exact_image_with_local_build_version(self):
        status, body, headers = self.request()

        self.assertEqual(status, 200)
        self.assertEqual(body, self.image)
        self.assertEqual(headers["Content-Length"], str(len(self.image)))
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(headers["Content-MD5"], self.md5)
        self.assertEqual(headers["X-CURR-VER"], f"{patch_firmware.PATCHED_FIRMWARE_VERSION}+local.{self.sha256[:8]}")
        self.assertNotEqual(headers["X-CURR-VER"], patch_firmware.PATCHED_FIRMWARE_VERSION)
        self.assertFalse((self.state / "ota_targets.json").exists())

    def test_normal_download_is_public_and_repeatable(self):
        first = self.request(device_id="999", peer_ip="198.51.100.9")
        second = self.request(device_id="999", peer_ip="198.51.100.9")
        self.assertEqual(first[0], 200)
        self.assertEqual(second, first)

    def test_equal_local_or_base_version_is_no_update(self):
        local_version = f"{patch_firmware.PATCHED_FIRMWARE_VERSION}+local.{self.sha256[:8]}"

        self.assertEqual(self.request(version=local_version)[0], 204)
        self.assertEqual(self.request(version=patch_firmware.PATCHED_FIRMWARE_VERSION)[0], 204)

    def test_force_version_can_download_repeatably(self):
        self.assertEqual(self.request()[0], 200)
        self.assertEqual(self.request()[0], 200)


if __name__ == "__main__":
    unittest.main()
