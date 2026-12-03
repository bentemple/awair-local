"""Regression tests for the local-API hardening patch (release 2.3.0).

Guards the byte-level contract of harden_local_api: the three retargeted
instructions, the cave blob, and the collapsed index page. Branch encodings
are decoded and checked against their intended cave targets so a regression
in the linker-resolved displacements fails here, not on hardware.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(ROOT.parent))

import patch_firmware

STOCK = ROOT.parent / "captures" / "firmware" / "by-version" / "awair-element-1.6.1.elf"


def _off(vaddr: int) -> int:
    return vaddr - patch_firmware.APP_BASE_VADDR + 0x4190


def _decode_b32(data: bytes, vaddr: int) -> int:
    """Decode a 32-bit Thumb B/BL at vaddr and return its target vaddr."""
    hw1, hw2 = struct.unpack("<HH", data[_off(vaddr):_off(vaddr) + 4])
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j2 = (hw2 >> 13) & 1
    j1 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    imm = (s << 24) | ((1 - j1) << 23) | ((1 - j2) << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        imm -= 1 << 25
    return vaddr + 4 + imm


@unittest.skipUnless(STOCK.exists(), "stock 1.6.1 capture missing")
class LocalApiHardeningTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fd, cls.out_path = tempfile.mkstemp(suffix=".bin")
        os.close(cls.fd)
        patch_firmware.patch(str(STOCK), cls.out_path, "example.invalid")
        cls.patched = Path(cls.out_path).read_bytes()
        cls.stock = STOCK.read_bytes()

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.out_path)

    def test_branches_land_in_caves(self):
        self.assertEqual(
            _decode_b32(self.patched, patch_firmware.LOCAL_API_AIRDATA_BRANCH_VADDR),
            patch_firmware.LOCAL_API_PAGE_VADDR + patch_firmware.LOCAL_API_PAGE_COLLAPSED_LEN)
        self.assertEqual(
            _decode_b32(self.patched, patch_firmware.LOCAL_API_LEAK_BRANCH_VADDR),
            patch_firmware.LOCAL_API_PAGE_VADDR + patch_firmware.LOCAL_API_PAGE_COLLAPSED_LEN + 0x48)

    def test_index_page_len_immediate(self):
        off = _off(patch_firmware.LOCAL_API_PAGE_LEN_VADDR)
        self.assertEqual(self.patched[off:off + 4], patch_firmware.LOCAL_API_PAGE_LEN_NEW)

    def test_cave_blob_and_collapsed_page(self):
        page_off = _off(patch_firmware.LOCAL_API_PAGE_VADDR)
        blob_off = page_off + patch_firmware.LOCAL_API_PAGE_COLLAPSED_LEN
        self.assertEqual(self.patched[blob_off:blob_off + len(patch_firmware.LOCAL_API_CAVE_BLOB)],
                         patch_firmware.LOCAL_API_CAVE_BLOB)
        self.assertEqual(len(patch_firmware.LOCAL_API_CAVE_BLOB), 92)
        collapsed = self.patched[page_off:page_off + patch_firmware.LOCAL_API_PAGE_COLLAPSED_LEN]
        self.assertTrue(collapsed.endswith(b"</html>"))
        stock_page = self.stock[page_off:page_off + patch_firmware.LOCAL_API_PAGE_LEN]
        self.assertEqual(hashlib.sha256(stock_page).hexdigest(),
                         patch_firmware.LOCAL_API_PAGE_STOCK_SHA256)
        self.assertNotEqual(stock_page, collapsed)

    def test_heap_format_string_present(self):
        self.assertIn(b'"heap":%u}', self.patched)

    def test_stock_page_guard_refuses_tampered_image(self):
        tampered_path = self.out_path + ".tampered"
        tampered = bytearray(self.stock)
        page_off = _off(patch_firmware.LOCAL_API_PAGE_VADDR)
        tampered[page_off + 10] ^= 0xFF
        Path(tampered_path).write_bytes(bytes(tampered))
        try:
            with self.assertRaises(patch_firmware.PatchError):
                patch_firmware.patch(tampered_path, self.out_path + ".out", "example.invalid")
        finally:
            os.unlink(tampered_path)
            Path(self.out_path + ".out").unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
