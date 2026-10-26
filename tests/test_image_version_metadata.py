"""Served firmware metadata distinguishes patched release from stock source."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import patch_firmware
from server import image


ROOT = Path(__file__).resolve().parents[1]


class ServedVersionMetadataTests(unittest.TestCase):
    def test_metadata_reports_patched_version_and_stock_provenance(self):
        stock = ROOT / "captures/firmware/by-version/awair-element-1.6.1.elf"
        if not stock.exists():
            self.skipTest("stock 1.6.1 capture is unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg = SimpleNamespace(
                AWAIR_SERVER_IP="192.0.2.10",
                AWAIR_STOCK_PATH=str(stock),
                AWAIR_IMAGE_PATH=str(root / "served" / "firmware.elf"),
                AWAIR_STATE_PATH=str(root / "state"),
            )

            metadata = image.ensure_image(cfg)

        self.assertEqual(metadata["firmware_version"], patch_firmware.PATCHED_FIRMWARE_VERSION)
        self.assertEqual(metadata["stock_firmware_version"], "1.6.1")


if __name__ == "__main__":
    unittest.main()
