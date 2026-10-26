"""Pinned legacy sound asset routes used by the Awair R2 firmware URLs."""

import hashlib
import json
import unittest
from types import SimpleNamespace

import patch_firmware
from server import http_tls
from server.asset_files import ASSET_CONTENT_TYPES, ASSET_DIR, ASSET_PREFIX


class SoundAssetTests(unittest.TestCase):
    def setUp(self):
        self.handler_type = http_tls._make_handler(SimpleNamespace())

    def request(self, path):
        class InProcessHandler(self.handler_type):
            def __init__(inner_self):
                inner_self.path = path
                inner_self.client_address = ("192.0.2.50", 12345)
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

    def skip_unless_media_present(self):
        if any(not (ASSET_DIR / name).is_file() for name in ASSET_CONTENT_TYPES):
            self.skipTest("Awair sound files not present; see README 'Files you supply'")

    def test_manifest_lists_the_served_assets(self):
        manifest = json.loads((ASSET_DIR / "manifest.json").read_text(encoding="utf-8"))
        entries = manifest["assets"]
        self.assertEqual(manifest["retrieval"]["authorization"], "none")
        self.assertEqual(manifest["retrieval"]["successful_response_count"], 20)
        self.assertEqual(set(ASSET_CONTENT_TYPES), {item["name"] for item in entries})
        self.assertEqual(set(ASSET_CONTENT_TYPES), set(patch_firmware.SOUND_ASSET_FILENAMES))
        self.assertEqual(len(entries), 20)

    def test_original_url_serves_all_manifest_assets_publicly_with_correct_type(self):
        self.skip_unless_media_present()
        manifest = json.loads((ASSET_DIR / "manifest.json").read_text(encoding="utf-8"))
        entries = manifest["assets"]

        for entry in entries:
            with self.subTest(asset=entry["name"]):
                response = self.request(ASSET_PREFIX + entry["name"])
                status, body, headers = response
                self.assertEqual(status, 200)
                self.assertEqual(headers["Content-Type"], ASSET_CONTENT_TYPES[entry["name"]])
                self.assertEqual(headers["Content-Length"], str(len(body)))
                self.assertGreater(len(body), 0)
                self.assertEqual(len(body), entry["size"])
                self.assertEqual(hashlib.sha256(body).hexdigest(), entry["sha256"])

    def test_short_alias_serves_same_bytes(self):
        self.skip_unless_media_present()
        original = self.request(ASSET_PREFIX + "Attention.mp3")
        short = self.request("/s/Attention.mp3")
        self.assertEqual(short, original)

    def test_missing_unknown_and_traversal_paths_are_not_served(self):
        for path in (
            ASSET_PREFIX + "missing.mp3",
            ASSET_PREFIX + "../manifest.json",
            ASSET_PREFIX + "%2e%2e/manifest.json",
            "/s/Attention.mp3/extra",
            "/s/%2e%2e/manifest.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.request(path)[0], 404)

if __name__ == "__main__":
    unittest.main()
