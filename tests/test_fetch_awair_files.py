"""Offline tests for fetch_awair_files.py using file:// URLs and temp roots."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fetch_awair_files as faf  # noqa: E402


def _sha(data):
    return hashlib.sha256(data).hexdigest()


class FetchAwairFilesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "root"
        self.src = self.tmp / "src"
        self.src.mkdir()
        self.root.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _quiet(self, fn, *args, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = fn(*args, **kwargs)
        return result, out.getvalue()

    def _write_manifest(self, assets):
        manifest = self.root / faf.SOUNDS_REL / "manifest.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps({"assets": assets}), encoding="utf-8")

    def _sound_asset(self, name, data, sha=None):
        src = self.src / name
        src.write_bytes(data)
        return {"name": name, "url": src.as_uri(), "sha256": sha or _sha(data),
                "size": len(data)}

    def test_firmware_ok_from_local_path(self):
        data = b"fake firmware image"
        src = self.src / "fw.elf"
        src.write_bytes(data)
        with mock.patch.object(faf, "STOCK_161_SHA256", _sha(data)):
            dest, out = self._quiet(faf.fetch_firmware, str(src), self.root)
        self.assertEqual(dest, self.root / faf.FIRMWARE_REL)
        self.assertEqual(dest.read_bytes(), data)
        self.assertIn("firmware: ok", out)
        self.assertEqual(os.stat(dest).st_mode & 0o777, 0o644)

    def test_firmware_hash_mismatch_leaves_no_file(self):
        src = self.src / "fw.elf"
        src.write_bytes(b"wrong bytes")
        with mock.patch.object(faf, "STOCK_161_SHA256", _sha(b"expected bytes")):
            with self.assertRaises(faf.FetchError) as ctx:
                self._quiet(faf.fetch_firmware, str(src), self.root)
        msg = str(ctx.exception)
        self.assertIn("expected " + _sha(b"expected bytes"), msg)
        self.assertIn("got " + _sha(b"wrong bytes"), msg)
        dest_dir = (self.root / faf.FIRMWARE_REL).parent
        self.assertFalse((self.root / faf.FIRMWARE_REL).exists())
        self.assertEqual([p for p in dest_dir.iterdir() if p.suffix == ".part"], [])

    def test_already_present_firmware_is_skipped(self):
        data = b"stock firmware"
        dest = self.root / faf.FIRMWARE_REL
        dest.parent.mkdir(parents=True)
        dest.write_bytes(data)
        missing = self.src / "does-not-exist.elf"
        with mock.patch.object(faf, "STOCK_161_SHA256", _sha(data)):
            _, out = self._quiet(faf.fetch_firmware, missing.as_uri(), self.root)
        self.assertIn("firmware: ok (already present)", out)
        self.assertEqual(dest.read_bytes(), data)

    def test_missing_sound_is_reported_and_others_succeed(self):
        good = [self._sound_asset("A.mp3", b"aaa"), self._sound_asset("B.mp3", b"bbb")]
        missing = {"name": "Gone.mp3", "url": (self.src / "nope.mp3").as_uri(),
                   "sha256": _sha(b"x"), "size": 1}
        self._write_manifest(good + [missing])
        failed, out = self._quiet(faf.fetch_sounds, self.root)
        self.assertEqual(failed, ["Gone.mp3"])
        sounds = self.root / faf.SOUNDS_REL
        self.assertEqual((sounds / "A.mp3").read_bytes(), b"aaa")
        self.assertEqual((sounds / "B.mp3").read_bytes(), b"bbb")
        self.assertIn("Gone.mp3: FAILED", out)

    def test_wrong_hash_existing_sound_is_replaced(self):
        asset = self._sound_asset("Tap.mp3", b"correct audio")
        self._write_manifest([asset])
        dest = self.root / faf.SOUNDS_REL / "Tap.mp3"
        dest.write_bytes(b"corrupt")
        failed, out = self._quiet(faf.fetch_sounds, self.root)
        self.assertEqual(failed, [])
        self.assertEqual(dest.read_bytes(), b"correct audio")
        self.assertIn("Tap.mp3: ok\n", out)

    def test_stock_hash_constant_matches_patch_firmware(self):
        text = (ROOT / "patch_firmware.py").read_text(encoding="utf-8")
        self.assertIn(faf.STOCK_161_SHA256, text)

    def test_main_downloads_default_firmware_and_sounds(self):
        self._write_manifest([])
        data = b"stock firmware"
        with mock.patch.object(faf, "STOCK_161_SHA256", _sha(data)), \
             mock.patch.object(faf.urllib.request, "urlopen",
                               return_value=io.BytesIO(data)) as urlopen:
            code, _ = self._quiet(faf.main, ["--root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertEqual((self.root / faf.FIRMWARE_REL).read_bytes(), data)
        self.assertEqual(urlopen.call_args.args[0].full_url, faf.STOCK_161_URL)

    def test_main_accepts_custom_firmware_path(self):
        self._write_manifest([])
        data = b"custom source of stock firmware"
        src = self.src / "fw.elf"
        src.write_bytes(data)
        with mock.patch.object(faf, "STOCK_161_SHA256", _sha(data)):
            code, _ = self._quiet(faf.main, [str(src), "--root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertEqual((self.root / faf.FIRMWARE_REL).read_bytes(), data)

    def test_main_default_firmware_hash_mismatch_fails_but_fetches_sounds(self):
        asset = self._sound_asset("Tap.mp3", b"audio")
        self._write_manifest([asset])
        open_source = faf._open_source

        def source(value):
            return io.BytesIO(b"wrong firmware") if value == faf.STOCK_161_URL else open_source(value)

        with mock.patch.object(faf, "_open_source", side_effect=source):
            code, out = self._quiet(faf.main, ["--root", str(self.root)])
        self.assertEqual(code, 1)
        self.assertIn("sha256 mismatch", out)
        self.assertFalse((self.root / faf.FIRMWARE_REL).exists())
        self.assertEqual((self.root / faf.SOUNDS_REL / "Tap.mp3").read_bytes(), b"audio")

    def test_main_sounds_only_skips_firmware(self):
        asset = self._sound_asset("Tap.mp3", b"audio")
        self._write_manifest([asset])
        with mock.patch.object(faf, "fetch_firmware") as fetch:
            code, _ = self._quiet(faf.main, ["--sounds-only", "--root", str(self.root)])
        self.assertEqual(code, 0)
        fetch.assert_not_called()
        self.assertEqual((self.root / faf.SOUNDS_REL / "Tap.mp3").read_bytes(), b"audio")


if __name__ == "__main__":
    unittest.main()
