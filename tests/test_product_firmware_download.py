import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import download_product_firmware as downloader


def catalog():
    products = []
    for index, (name, version) in enumerate(downloader.OFFICIAL_RELEASES.items()):
        if version == "55.70":
            components = [{"component": kind, "version": component_version,
                           "slug": "verified-" + kind, "mapping_evidence": "test evidence",
                           "mapping_verified": True}
                          for kind, component_version in (("wifi", "55"), ("main", "70"))]
            products.append({"product": name, "version": version, "components": components})
        else:
            products.append({"product": name, "version": version, "slug": "verified-" + str(index),
                             "mapping_evidence": "confirmed test mapping", "mapping_verified": True})
    return {"support_listing_url": downloader.SUPPORT_LISTING_URL, "products": products}


def elf_image():
    image = bytearray(24)
    image[:4] = b"\x7fELF"
    image[4:6] = b"\x01\x01"
    image[18:20] = b"\x28\x00"
    return bytes(image)


class ProductFirmwareDownloadTests(unittest.TestCase):
    def test_catalog_requires_exact_supported_releases_and_safe_verified_slugs(self):
        rows = catalog()
        entries = downloader.validate_catalog(rows)
        self.assertEqual(len(entries), 10)
        rows["products"][5]["version"] = "1.1.4"
        with self.assertRaises(ValueError):
            downloader.validate_catalog(rows)

        rows = catalog()
        rows["products"][0]["slug"] = "../other"
        with self.assertRaises(ValueError):
            downloader.validate_catalog(rows)

        rows = catalog()
        rows["products"][0]["mapping_evidence"] = "route returned HTTP 204"
        rows["products"][0]["mapping_verified"] = False
        normal = downloader.validate_catalog(rows)[0]["components"][0]
        self.assertEqual(normal["mapping_evidence"], "route returned HTTP 204")
        self.assertFalse(normal["mapping_verified"])

    def test_release_versions_allow_hf_suffix_and_two_components(self):
        rows = catalog()
        entries = downloader.validate_catalog(rows)
        self.assertEqual(entries[5]["version"], "1.1.4.hf6")
        self.assertEqual(entries[8]["version"], "55.70")
        self.assertEqual({c["version"] for c in entries[8]["components"]}, {"55", "70"})
        for component in rows["products"][8]["components"]:
            component["version"] = "70" if component["version"] == "55" else "55"
        reversed_entries = downloader.validate_catalog(rows)
        self.assertEqual({c["component"]: c["version"] for c in reversed_entries[8]["components"]},
                         {"wifi": "70", "main": "55"})
        rows["products"][8]["components"][0]["version"] = "77"
        with self.assertRaises(ValueError):
            downloader.validate_catalog(rows)

    def test_download_saves_products_and_scoped_manifest_with_hashes(self):
        body = elf_image()

        def fake_probe(entry, output, context, authorization=None):
            path = output / "response.body"
            path.write_bytes(body)
            return {"url": entry["url"], "method": "GET", "reason": entry["reason"],
                    "status": 200, "content_type": "application/octet-stream", "complete": True,
                    "body_size": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
                    "classification": "possible_binary_image", "archive": str(path),
                    "authentication": "Bearer" if authorization else "none"}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(downloader, "probe", side_effect=fake_probe), \
                    mock.patch.object(downloader.tempfile, "mkdtemp", wraps=downloader.tempfile.mkdtemp) as mkdtemp:
                manifest = downloader.download_catalog(catalog(), tmp, authorization="Bearer test")
            self.assertEqual(Path(mkdtemp.call_args.kwargs["dir"]), Path(tmp))
            self.assertTrue(manifest["complete"])
            self.assertEqual(manifest["successful"], 10)
            self.assertEqual(manifest["products"][0]["url"],
                             "https://ota.awair.is/v2/firmwares/verified-0/1.4.1")
            self.assertEqual(manifest["products"][0]["body_sha256"], hashlib.sha256(body).hexdigest())
            artifact = Path(tmp) / "by-product/verified-0/1.4.1.elf"
            self.assertEqual(artifact.read_bytes(), body)
            scoped = Path(tmp) / "support-releases/manifest.json"
            self.assertEqual(json.loads(scoped.read_text())["requested"], 10)
            self.assertEqual(Path(tmp, "by-product/verified-wifi/55.elf").read_bytes(), body)

    def test_http_204_is_not_reported_as_a_success(self):
        def fake_probe(entry, output, context, authorization=None):
            path = output / "response.body"
            path.write_bytes(b"")
            return {"url": entry["url"], "method": "GET", "reason": entry["reason"],
                    "status": 204, "content_type": "", "complete": True,
                    "body_size": 0, "body_sha256": hashlib.sha256(b"").hexdigest(),
                    "classification": "no_content", "archive": str(path)}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(downloader, "probe", side_effect=fake_probe):
                manifest = downloader.download_catalog(catalog(), tmp)
            self.assertFalse(manifest["complete"])
            self.assertEqual(manifest["successful"], 0)
            self.assertTrue(all(not row["success"] for row in manifest["products"]))
            self.assertEqual(manifest["products"][0]["status"], 204)
            self.assertEqual(manifest["products"][0]["classification"], "no_content")

    def test_html_success_response_is_rejected_as_firmware(self):
        def fake_probe(entry, output, context, authorization=None):
            path = output / "response.body"
            path.write_bytes(b"<html>login</html>")
            return {"url": entry["url"], "method": "GET", "reason": entry["reason"],
                    "status": 200, "content_type": "text/html", "complete": True,
                    "body_size": 18, "body_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "classification": "text_response", "archive": str(path)}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(downloader, "probe", side_effect=fake_probe):
                manifest = downloader.download_catalog(catalog(), tmp)
            self.assertEqual(manifest["successful"], 0)
            for row in manifest["products"]:
                if row["product"] in ("Baby", "Awair Original"):
                    self.assertEqual(row["classification"], "firmware_components_incomplete")
                    self.assertEqual({child["classification"] for child in row["components"]},
                                     {"not_a_firmware_image"})
                    self.assertFalse(row["success"])
                else:
                    self.assertEqual(row["classification"], "not_a_firmware_image")

    def test_device_credential_file_uses_validated_device_token_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "device.json"
            token = "eyJhbGciOiJub25lIn0.payload.signature"
            path.write_text(json.dumps({"device_token": "  " + token + "  "}))
            self.assertEqual(downloader.authorization_from_token_json(path),
                             "Bearer " + token)
            path.write_text(json.dumps({"device_token": "bad\r\ntoken"}))
            with self.assertRaises(ValueError):
                downloader.authorization_from_token_json(path)


if __name__ == "__main__":
    unittest.main()
