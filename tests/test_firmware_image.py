"""Tests for versioned firmware patching and the startup image cache."""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import patch_firmware
from server import image


ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_DIR = ROOT / "captures" / "firmware" / "by-version"
FIRMWARES = {
    "1.6.1": {
        "path": FIRMWARE_DIR / "awair-element-1.6.1.elf",
        "tls": 0x19B4C,
        "sensor": 0x9716,
        "ota": 0x151A0,
        "mqtt": 0x12030,
        "dns_google_call": 0x195F2,
        "dns_dhcp_call": 0x195D4,
    },
}
SERVER_IP = "192.0.2.50"
OTA_LONG_HOST_TARGETS = {
    "1.6.1": {
        "pointer_offset": 0x15714,
        "pointer_value": bytes.fromhex("c4e20708"),
        "cloud_slot": 0x643F5,
        "long_host": 0x762C4,
    },
}
PORT_PATCH_TARGETS = {
    "1.6.1": {
        "https": ((0x54D7C, bytes.fromhex("40f2bb12"), 443),
                  (0x1569E, bytes.fromhex("40f2bb17"), 443),
                  (0x17A30, bytes.fromhex("40f2bb13"), 443),
                  (0x16416, bytes.fromhex("40f2bb11"), 443),
                  (0x16430, bytes.fromhex("40f2bb11"), 443)),
        "mqtt": ((0x4FE90, bytes.fromhex("42f2b325"), 8883),
                 (0x4FE94, bytes.fromhex("40f25b71"), 1883),
                 (0x163FC, bytes.fromhex("42f2b321"), 8883)),
    },
}
FACTORY_OTA_STOCK_TARGETS = {
    "1.6.1": ((0x1568E, bytes.fromhex("41f69077")),
              (0x15692, bytes.fromhex("0026"))),
}
DIAGNOSTIC_IP_TARGETS = {
    "1.6.1": {
        "ble": ((0x16470, bytes.fromhex("2752c523")),
                (0x16478, bytes.fromhex("fb86cb23")),
                (0x16480, bytes.fromhex("fd4c5222"))),
        "time_fallback": ((0x54B3C, bytes.fromhex("fd4c5222")),),
    },
}
FACTORY_FALLBACK_IP_TARGETS = {
    "1.6.1": ((0x151A0, bytes.fromhex("fb86cb23")),
              (0x12030, bytes.fromhex("2752c523"))),
}
DEVICE_TOKEN_PATCH_TARGETS = {
    "1.6.1": (0xF5F8, bytes.fromhex("421efd2a"), bytes.fromhex("fe2800bf")),
}
DISCONNECT_REBOOT_PATCH_TARGETS = {
    "1.6.1": (0x14C06, bytes.fromhex("11dd"), bytes.fromhex("11e0")),
}
COMMAND_SUBSCRIBE_QOS_PATCH_TARGETS = {
    "1.6.1": (0x12390, bytes.fromhex("2a46"), bytes.fromhex("0122")),
}


def read(path):
    return Path(path).read_bytes()


def elf_offset_for_vaddr(elf, vaddr):
    """Resolve a virtual address through the ELF load segments independently."""
    for segment in elf.iter_segments():
        if (segment["p_type"] == "PT_LOAD"
                and segment["p_vaddr"] <= vaddr < segment["p_vaddr"] + segment["p_filesz"]):
            return segment["p_offset"] + (vaddr - segment["p_vaddr"])
    raise AssertionError(f"vaddr 0x{vaddr:x} is not backed by a PT_LOAD segment")


def decode_thumb_movw_immediate(instruction):
    """Decode the split Thumb-2 MOVW immediate without using the patcher."""
    if len(instruction) != 4:
        raise AssertionError(f"expected four-byte MOVW, got {instruction.hex(' ')}")
    first = int.from_bytes(instruction[:2], "little")
    second = int.from_bytes(instruction[2:], "little")
    if first & 0xFBF0 != 0xF240 or second & 0x8000:
        raise AssertionError(f"not a Thumb-2 MOVW: {instruction.hex(' ')}")
    immediate = ((first & 0x000F) << 12)
    immediate |= ((first & 0x0400) << 1)
    immediate |= ((second & 0x7000) >> 4)
    immediate |= second & 0x00FF
    return immediate


def assert_movw_rewrite(testcase, original, patched, expected_value):
    """Check the MOVW opcode and destination register survived an immediate rewrite."""
    old_first = int.from_bytes(original[:2], "little")
    old_second = int.from_bytes(original[2:], "little")
    new_first = int.from_bytes(patched[:2], "little")
    new_second = int.from_bytes(patched[2:], "little")
    testcase.assertEqual(old_first & ~0x040F, new_first & ~0x040F)
    testcase.assertEqual(old_second & ~0x70FF, new_second & ~0x70FF)
    testcase.assertEqual((old_second >> 8) & 0xF, (new_second >> 8) & 0xF)
    testcase.assertEqual(decode_thumb_movw_immediate(patched), expected_value)


class FirmwarePatchTests(unittest.TestCase):
    def _assert_changes_are_reported(self, original, output, report):
        changed = {index for index, (old, new) in enumerate(zip(original, output))
                   if old != new}
        reported = set()
        for entry in report.changes:
            offset = entry["offset"]
            old, new = entry["old"], entry["new"]
            self.assertEqual(original[offset:offset + len(old)], old)
            self.assertEqual(output[offset:offset + len(new)], new)
            reported.update(range(offset, offset + len(new)))
        self.assertTrue(changed)
        self.assertLessEqual(changed, reported)

    def test_patched_firmware_version_is_written_to_runtime_version_slot(self):
        from elftools.elf.elffile import ELFFile

        for version, details in FIRMWARES.items():
            stock_path = details["path"]
            if not stock_path.exists():
                self.skipTest(f"stock capture missing: {stock_path}")
            with self.subTest(stock_version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "patched.bin"
                original = read(stock_path)
                report = patch_firmware.patch(str(stock_path), str(output_path), SERVER_IP)
                output = read(output_path)
                profile = patch_firmware.FIRMWARE_PROFILES[hashlib.sha256(original).hexdigest()]
                offset = elf_offset_for_vaddr(ELFFile(io.BytesIO(original)),
                                              profile.reported_version_vaddr)

            self.assertEqual(report.firmware_version, patch_firmware.PATCHED_FIRMWARE_VERSION)
            self.assertEqual(report.stock_firmware_version, version)
            self.assertEqual(original[offset:offset + len(version) + 1],
                             version.encode("ascii") + b"\x00")
            self.assertEqual(output[offset:offset + len(version) + 1],
                             patch_firmware.PATCHED_FIRMWARE_VERSION.encode("ascii") + b"\x00")
            entry = next(change for change in report.changes
                         if change["field"].startswith("firmware_version:"))
            self.assertEqual((entry["offset"], entry["old"], entry["new"]),
                             (offset, version.encode("ascii"),
                              patch_firmware.PATCHED_FIRMWARE_VERSION.encode("ascii")))

    def test_longer_version_fails_closed_when_it_does_not_fit_stock_slot(self):
        stock_path = FIRMWARES["1.6.1"]["path"]
        if not stock_path.exists():
            self.skipTest(f"stock capture missing: {stock_path}")
        with tempfile.TemporaryDirectory() as temp:
            output_path = Path(temp) / "patched.bin"
            with mock.patch.object(patch_firmware, "PATCHED_FIRMWARE_VERSION", "2.0.10"):
                with self.assertRaisesRegex(patch_firmware.PatchError,
                                            "must fit the 5-byte stock version slot"):
                    patch_firmware.patch(str(stock_path), str(output_path), SERVER_IP)
            self.assertFalse(output_path.exists())

    def test_patch_behavior_changes_require_a_new_release_version(self):
        from tools.record_firmware_release import parse_version

        manifest = json.loads((ROOT / "firmware_patch_releases.json").read_text())
        version = patch_firmware.PATCHED_FIRMWARE_VERSION
        parse_version(version)
        release = manifest["releases"].get(version)
        self.assertIsNotNone(
            release,
            f"record release {version} with python3 tools/record_firmware_release.py")
        actual = hashlib.sha256(Path(patch_firmware.__file__).read_bytes()).hexdigest()
        self.assertEqual(
            release["patcher_sha256"], actual,
            f"patch_firmware.py changed without a version bump; increment "
            "PATCHED_FIRMWARE_VERSION and run python3 tools/record_firmware_release.py")

    def test_release_recorder_rejects_invalid_and_nonincreasing_versions(self):
        from tools.record_firmware_release import parse_version, record_release

        for version in ("2.0", "2.0.x", "02.0.0", "2.0.0+local"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                parse_version(version)

        with tempfile.TemporaryDirectory() as temp:
            manifest_path = Path(temp) / "releases.json"
            patcher_path = Path(temp) / "patcher.py"
            patcher_path.write_bytes(b"first patcher source")
            record_release(manifest_path, patcher_path, "2.0.0")
            original_manifest = manifest_path.read_text()

            patcher_path.write_bytes(b"changed patcher source")
            with self.assertRaisesRegex(ValueError, "already records patcher SHA-256"):
                record_release(manifest_path, patcher_path, "2.0.0")
            with self.assertRaisesRegex(ValueError, "must be greater than the highest"):
                record_release(manifest_path, patcher_path, "1.9.9")
            self.assertEqual(manifest_path.read_text(), original_manifest)

            self.assertIn("recorded release 2.0.1",
                          record_release(manifest_path, patcher_path, "2.0.1"))
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(set(manifest["releases"]), {"2.0.0", "2.0.1"})

    def test_supported_stock_images_patch_versioned_targets_in_place(self):
        for version, details in FIRMWARES.items():
            with self.subTest(version=version):
                stock_path = details["path"]
                if not stock_path.exists():
                    self.skipTest(f"stock capture missing: {stock_path}")
                with tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    original = read(stock_path)
                    report = patch_firmware.patch(str(stock_path), str(output_path), SERVER_IP)
                    output = read(output_path)

                self.assertEqual(report.firmware_version,
                                 patch_firmware.PATCHED_FIRMWARE_VERSION)
                self.assertEqual(report.stock_firmware_version, version)
                self.assertEqual(report.size_before, len(original))
                self.assertEqual(report.size_after, len(original))
                self.assertEqual(len(output), len(original))
                self.assertEqual(hashlib.sha256(original).hexdigest(), report.stock_sha256)

                self._assert_changes_are_reported(original, output, report)

                # Version-specific instruction locations from the binary review.
                self.assertEqual(output[details["tls"]:details["tls"] + 2], b"\x00\x22")
                self.assertEqual(output[details["sensor"]:details["sensor"] + 2], b"\x00\xbf")
                if details["ota"] is not None:
                    self.assertEqual(output[details["ota"]:details["ota"] + 4],
                                     bytes.fromhex("32 02 00 c0"))
                    self.assertEqual(output[details["mqtt"]:details["mqtt"] + 4],
                                     bytes.fromhex("32 02 00 c0"))
                for offset, stock_bytes in FACTORY_OTA_STOCK_TARGETS[version]:
                    self.assertEqual(original[offset:offset + len(stock_bytes)], stock_bytes)
                    self.assertEqual(output[offset:offset + len(stock_bytes)], stock_bytes)
                expected_port = {"https": 443, "mqtt": 1883}
                for service, targets in PORT_PATCH_TARGETS[version].items():
                    for offset, stock_bytes, _stock_port in targets:
                        self.assertEqual(original[offset:offset + 4], stock_bytes)
                        self.assertEqual(decode_thumb_movw_immediate(output[offset:offset + 4]),
                                         expected_port[service])

    def test_default_token_and_disconnect_patches_match_reviewed_instructions(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "patched.bin"
                original = read(details["path"])
                report = patch_firmware.patch(str(details["path"]), str(output_path), SERVER_IP)
                output = read(output_path)

            token_offset, token_old, token_new = DEVICE_TOKEN_PATCH_TARGETS[version]
            reboot_offset, reboot_old, reboot_new = DISCONNECT_REBOOT_PATCH_TARGETS[version]
            self.assertEqual(original[token_offset:token_offset + len(token_old)], token_old)
            self.assertEqual(output[token_offset:token_offset + len(token_new)], token_new)
            self.assertEqual(original[reboot_offset:reboot_offset + len(reboot_old)], reboot_old)
            self.assertEqual(output[reboot_offset:reboot_offset + len(reboot_new)], reboot_new)
            changed_by_offset = {change["offset"]: change for change in report.changes}
            self.assertEqual(changed_by_offset[token_offset]["old"], token_old)
            self.assertEqual(changed_by_offset[token_offset]["new"], token_new)
            self.assertEqual(changed_by_offset[reboot_offset]["old"], reboot_old)
            self.assertEqual(changed_by_offset[reboot_offset]["new"], reboot_new)

    def test_command_subscription_requests_qos1_and_is_reported(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "patched.bin"
                repeated_path = Path(temp) / "patched-again.bin"
                original = read(details["path"])
                report = patch_firmware.patch(str(details["path"]), str(output_path), SERVER_IP)
                repeated = patch_firmware.patch(str(details["path"]), str(repeated_path), SERVER_IP)
                output = read(output_path)
                repeated_output = read(repeated_path)

            offset, expected, requested_qos1 = COMMAND_SUBSCRIBE_QOS_PATCH_TARGETS[version]
            self.assertEqual(original[offset:offset + len(expected)], expected)
            self.assertEqual(output[offset:offset + len(requested_qos1)], requested_qos1)
            self.assertEqual(len(output), len(original))
            self.assertEqual(report.size_before, report.size_after)
            self.assertEqual(output, repeated_output)
            entry = next(change for change in report.changes
                         if change["field"].startswith("mqtt_command_subscribe_qos1"))
            self.assertEqual((entry["offset"], entry["old"], entry["new"]),
                             (offset, expected, requested_qos1))

    def test_command_subscription_qos_patch_rejects_unexpected_instruction(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            from elftools.elf.elffile import ELFFile
            raw = read(details["path"])
            profile = patch_firmware.FIRMWARE_PROFILES[hashlib.sha256(raw).hexdigest()]
            offset, expected, _requested = COMMAND_SUBSCRIBE_QOS_PATCH_TARGETS[version]
            data = bytearray(raw)
            data[offset] ^= 1
            ctx = patch_firmware.PatchContext(
                data, SERVER_IP.encode(), ELFFile(io.BytesIO(raw)), 0, False,
                patch_firmware.PatchReport(), profile)
            with self.subTest(version=version), self.assertRaisesRegex(
                    patch_firmware.PatchError,
                    f"expected {expected.hex(' ')}"):
                patch_firmware.request_command_subscribe_qos1(ctx)

    def test_explicit_default_ports_preserve_default_image_bytes(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                omitted = Path(temp) / "omitted.bin"
                explicit = Path(temp) / "explicit.bin"
                patch_firmware.patch(str(details["path"]), str(omitted), SERVER_IP)
                patch_firmware.patch(str(details["path"]), str(explicit), SERVER_IP,
                                     https_port=443, mqtt_port=1883)
                self.assertEqual(read(explicit), read(omitted))

    def test_custom_ports_rewrite_only_verified_movw_sites(self):
        requested_services = {"https": 8443, "mqtt": 11883}
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            sites = PORT_PATCH_TARGETS[version]
            original = read(details["path"])
            for https_port in (8443, 9443):
                requested = {**requested_services, "https": https_port}
                with self.subTest(version=version, https_port=https_port), tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    report = patch_firmware.patch(
                        str(details["path"]), str(output_path), SERVER_IP,
                        https_port=https_port, mqtt_port=requested["mqtt"])
                    output = read(output_path)

                    self.assertEqual(len(output), len(original))
                    self.assertEqual(report.size_before, len(original))
                    self.assertEqual(report.size_after, len(original))
                    self._assert_changes_are_reported(original, output, report)
                    for offset, stock_bytes in FACTORY_OTA_STOCK_TARGETS[version]:
                        self.assertEqual(output[offset:offset + len(stock_bytes)], stock_bytes)
                    reported_by_offset = {change["offset"]: change for change in report.changes}
                    expected_offsets = set()
                    for service, targets in sites.items():
                        for offset, expected_instruction, stock_port in targets:
                            expected_offsets.add(offset)
                            requested_port = requested[service]
                            with self.subTest(service=service, offset=hex(offset)):
                                old = original[offset:offset + 4]
                                new = output[offset:offset + 4]
                                self.assertEqual(old, expected_instruction)
                                self.assertEqual(decode_thumb_movw_immediate(old), stock_port)
                                assert_movw_rewrite(self, old, new, requested_port)
                                self.assertIn(offset, reported_by_offset)
                                change = reported_by_offset[offset]
                                self.assertEqual(change["old"], old)
                                self.assertEqual(change["new"], new)
                                self.assertLessEqual(set(range(offset, offset + 4)),
                                                     set(range(change["offset"],
                                                              change["offset"] + len(change["new"]))))
                    port_changes = {change["offset"] for change in report.changes
                                    if change["field"].startswith("ports:")}
                    self.assertEqual(port_changes, expected_offsets)

    def test_cli_applies_custom_ports_to_the_firmware(self):
        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        with tempfile.TemporaryDirectory() as temp:
            output_path = Path(temp) / "cli-patched.bin"
            argv = ["--in", str(details["path"]), "--out", str(output_path),
                    "--server", SERVER_IP, "--https-port", "8443",
                    "--mqtt-port", "11883"]
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(patch_firmware.main(argv), 0)
            output = read(output_path)
        for offset, _expected, _stock_port in PORT_PATCH_TARGETS["1.6.1"]["https"]:
            self.assertEqual(decode_thumb_movw_immediate(output[offset:offset + 4]), 8443)
        for offset, _expected, _stock_port in PORT_PATCH_TARGETS["1.6.1"]["mqtt"]:
            self.assertEqual(decode_thumb_movw_immediate(output[offset:offset + 4]), 11883)

    def test_invalid_port_values_reject_without_overwriting_output(self):
        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        invalid_values = (0, 65536, True, False, "8443", 1.5, None)
        for name in ("https_port", "mqtt_port"):
            for value in invalid_values:
                with self.subTest(name=name, value=value), tempfile.TemporaryDirectory() as temp:
                    output = Path(temp) / "existing.bin"
                    output.write_bytes(b"preserve me")
                    with self.assertRaises(patch_firmware.PatchError):
                        patch_firmware.patch(str(details["path"]), str(output), SERVER_IP,
                                             **{name: value})
                    self.assertEqual(output.read_bytes(), b"preserve me")

    def test_cli_rejects_invalid_ports_without_overwriting_output(self):
        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        for flag, value in (("--https-port", "0"), ("--mqtt-port", "65536")):
            with self.subTest(flag=flag, value=value), tempfile.TemporaryDirectory() as temp:
                output = Path(temp) / "existing.bin"
                output.write_bytes(b"preserve me")
                argv = ["--in", str(details["path"]), "--out", str(output),
                        "--server", SERVER_IP, flag, value]
                with redirect_stderr(io.StringIO()):
                    self.assertEqual(patch_firmware.main(argv), 1)
                self.assertEqual(output.read_bytes(), b"preserve me")

    def test_raw_app_always_fails_closed_without_overwriting_output(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp) / "app.bin"
            output = Path(temp) / "existing.bin"
            app.write_bytes(b"raw app fixture")
            output.write_bytes(b"preserve me")
            with self.assertRaisesRegex(patch_firmware.PatchError,
                                        "--app-only raw images are unsupported"):
                patch_firmware.patch(str(app), str(output), SERVER_IP, app_only=True)
            self.assertEqual(output.read_bytes(), b"preserve me")

    def test_long_ota_hosts_retarget_code_literals_to_full_server_slot(self):
        for version, details in FIRMWARES.items():
            targets = OTA_LONG_HOST_TARGETS[version]
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            for server in ("192.168.254.254", "203.0.113.218"):
                with self.subTest(version=version, server=server):
                    self.assertIn(len(server), (13, 15))
                    with tempfile.TemporaryDirectory() as temp:
                        output_path = Path(temp) / "patched.bin"
                        original = read(details["path"])
                        report = patch_firmware.patch(str(details["path"]),
                                                      str(output_path), server)
                        output = read(output_path)

                    self.assertEqual(report.firmware_version,
                                     patch_firmware.PATCHED_FIRMWARE_VERSION)
                    self.assertEqual(report.stock_firmware_version, version)
                    self.assertEqual(len(output), len(original))
                    self.assertEqual(report.size_before, len(original))
                    self.assertEqual(report.size_after, len(original))
                    self._assert_changes_are_reported(original, output, report)

                    pointer_offset = targets["pointer_offset"]
                    self.assertEqual(original[pointer_offset:pointer_offset + 4],
                                     bytes.fromhex("f5c30608") if version == "1.6.1"
                                     else bytes.fromhex("f5b20608"))
                    self.assertEqual(output[pointer_offset:pointer_offset + 4],
                                     targets["pointer_value"])

                    # Resolve the patched pointer through the ELF's PT_LOAD map.
                    # Flash file offsets do not necessarily equal vaddr - 0x08000000.
                    from elftools.elf.elffile import ELFFile
                    import io
                    elf = ELFFile(io.BytesIO(original))
                    target_vaddr = int.from_bytes(
                        output[pointer_offset:pointer_offset + 4], "little")
                    long_host_offset = elf_offset_for_vaddr(elf, target_vaddr)

                    # Keep the old short slot harmless after moving the actual OTA
                    # reference to the longer, now locally rewritten timeserver slot.
                    cloud_slot = targets["cloud_slot"]
                    self.assertEqual(output[cloud_slot:cloud_slot + len("ota.awair.is")],
                                     b"127.0.0.1\x00\x00\x00")
                    expected_host = server.encode().ljust(len("timeserver.awair.is"), b"\x00")
                    self.assertEqual(output[long_host_offset:long_host_offset + len(expected_host)],
                                     expected_host)

    def test_short_ota_hosts_keep_original_pointer_and_slot(self):
        for version, details in FIRMWARES.items():
            targets = OTA_LONG_HOST_TARGETS[version]
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version):
                with tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    original = read(details["path"])
                    report = patch_firmware.patch(str(details["path"]),
                                                  str(output_path), SERVER_IP)
                    output = read(output_path)

                self.assertEqual(len(output), len(original))
                self._assert_changes_are_reported(original, output, report)
                pointer_offset = targets["pointer_offset"]
                self.assertEqual(output[pointer_offset:pointer_offset + 4],
                                 original[pointer_offset:pointer_offset + 4])
                cloud_slot = targets["cloud_slot"]
                expected_host = SERVER_IP.encode().ljust(len("ota.awair.is"), b"\x00")
                self.assertEqual(output[cloud_slot:cloud_slot + len(expected_host)], expected_host)

    def test_sound_asset_urls_are_repointed_to_local_short_routes(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version):
                with tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    original = read(details["path"])
                    report = patch_firmware.patch(str(details["path"]),
                                                  str(output_path), "203.0.113.218")
                    output = read(output_path)

                self.assertEqual(len(output), len(original))
                self.assertEqual(report.size_before, report.size_after)
                self.assertNotIn(b"awair.is", output.lower())
                self.assertFalse(any("iot.awair.is" in warning for warning in report.warnings))
                self._assert_changes_are_reported(original, output, report)
                for filename in patch_firmware.SOUND_ASSET_FILENAMES:
                    old_url = (patch_firmware.SOUND_ASSET_URL_PREFIX +
                               filename.encode("ascii") + b"\x00")
                    new_url = f"https://203.0.113.218/s/{filename}".encode("ascii") + b"\x00"
                    offset = original.index(old_url)
                    self.assertNotIn(old_url, output)
                    self.assertEqual(output[offset:offset + len(old_url)],
                                     new_url.ljust(len(old_url), b"\x00"))

    def test_time_and_internal_host_headers_use_local_host_with_valid_line_endings(self):
        server = b"203.0.113.218"
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version):
                with tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    original = read(details["path"])
                    report = patch_firmware.patch(str(details["path"]),
                                                  str(output_path), server.decode("ascii"))
                    output = read(output_path)

                for prefix, host in ((b"Host:", b"timeserver.awair.is"),
                                     (b"Host: ", b"internal.awair.is")):
                    marker = prefix + host + b"\r\n"
                    new_marker = prefix + server.ljust(len(host), b" ") + b"\r\n"
                    self.assertIn(marker, original)
                    self.assertNotIn(marker, output)
                    self.assertIn(new_marker, output)
                self.assertEqual(len(output), len(original))
                self._assert_changes_are_reported(original, output, report)

    def test_google_dns_registration_is_removed_and_dhcp_dns_call_is_preserved(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version):
                with tempfile.TemporaryDirectory() as temp:
                    output_path = Path(temp) / "patched.bin"
                    original = read(details["path"])
                    report = patch_firmware.patch(str(details["path"]),
                                                  str(output_path), SERVER_IP)
                    output = read(output_path)

                google_call = details["dns_google_call"]
                dhcp_call = details["dns_dhcp_call"]
                self.assertEqual(original[google_call:google_call + 4],
                                 bytes.fromhex("05 f0 13 fe"))
                self.assertEqual(output[google_call:google_call + 4],
                                 bytes.fromhex("00 20 00 bf"))
                self.assertEqual(output[dhcp_call:dhcp_call + 4],
                                 original[dhcp_call:dhcp_call + 4])
                self._assert_changes_are_reported(original, output, report)

    def test_verified_diagnostic_public_ips_are_repointed(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"stock capture missing: {details['path']}")
            targets = DIAGNOSTIC_IP_TARGETS[version]
            original = read(details["path"])
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "diagnostic-ip-patched.bin"
                report = patch_firmware.patch(str(details["path"]), str(output_path), SERVER_IP)
                output = read(output_path)

            expected_server_ip = bytes.fromhex("32 02 00 c0")
            for offset, stock_ip in targets["ble"]:
                self.assertEqual(original[offset:offset + 4], stock_ip)
                self.assertEqual(output[offset:offset + 4], expected_server_ip)
            for offset, stock_ip in targets.get("time_fallback", ()):
                self.assertEqual(original[offset:offset + 4], stock_ip)
                self.assertEqual(output[offset:offset + 4], expected_server_ip)
            for offset, stock_ip in FACTORY_FALLBACK_IP_TARGETS[version]:
                self.assertEqual(original[offset:offset + 4], stock_ip)
                self.assertEqual(output[offset:offset + 4], expected_server_ip)
            for public_ip in patch_firmware.BLE_DIAGNOSTIC_IPS:
                self.assertNotIn(public_ip, output, f"{version} retained {public_ip.hex()}")

            changed = {item["offset"]: item for item in report.changes}
            for offset, _stock_ip in (targets["ble"]
                                      + targets.get("time_fallback", ())
                                      + FACTORY_FALLBACK_IP_TARGETS[version]):
                self.assertIn(offset, changed)
                self.assertEqual(changed[offset]["old"], original[offset:offset + 4])
                self.assertEqual(changed[offset]["new"], output[offset:offset + 4])
            self._assert_changes_are_reported(original, output, report)

    def test_diagnostic_public_ips_use_loopback_when_server_is_a_hostname(self):
        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"stock capture missing: {details['path']}")
            targets = DIAGNOSTIC_IP_TARGETS[version]
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "diagnostic-ip-loopback.bin"
                patch_firmware.patch(str(details["path"]), str(output_path), "awair.test")
                output = read(output_path)
            expected_loopback = patch_firmware.LOOPBACK_IP_BYTES
            for offset, _stock_ip in targets["ble"]:
                self.assertEqual(output[offset:offset + 4], expected_loopback)
            for offset, _stock_ip in targets.get("time_fallback", ()):
                self.assertEqual(output[offset:offset + 4], expected_loopback)
            # Factory fallback IPs also have numeric-only storage and must not
            # retain their public cloud values when --server is a hostname.
            for offset, stock_ip in FACTORY_FALLBACK_IP_TARGETS[version]:
                self.assertEqual(read(details["path"])[offset:offset + 4], stock_ip)
                self.assertEqual(output[offset:offset + 4], expected_loopback)
            for public_ip in patch_firmware.BLE_DIAGNOSTIC_IPS:
                self.assertNotIn(public_ip, output, f"{version} retained {public_ip.hex()}")

    def test_keep_cert_preserves_verify_mode(self):
        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        with tempfile.TemporaryDirectory() as temp:
            output_path = Path(temp) / "patched.bin"
            original = read(details["path"])
            report = patch_firmware.patch(str(details["path"]), str(output_path), SERVER_IP,
                                          keep_cert=True)
            output = read(output_path)
        self.assertEqual(output[details["tls"]:details["tls"] + 2], b"\x02\x22")
        self.assertFalse(any(change["field"].startswith("tls_verify_mode:")
                             for change in report.changes))
        self.assertEqual(len(original), len(output))

    def test_wildcard_tls_peer_name_pointers_follow_local_timeserver_host_slot(self):
        from elftools.elf.elffile import ELFFile

        for version, details in FIRMWARES.items():
            if not details["path"].exists():
                self.skipTest(f"{version} stock capture missing: {details['path']}")
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temp:
                output_path = Path(temp) / "patched.bin"
                original = read(details["path"])
                profile = patch_firmware.FIRMWARE_PROFILES[hashlib.sha256(original).hexdigest()]
                report = patch_firmware.patch(str(details["path"]), str(output_path),
                                              "203.0.113.218")
                output = read(output_path)
                elf = ELFFile(io.BytesIO(original))
                wildcard_offset = elf_offset_for_vaddr(elf, profile.wildcard_tls_vaddr)
                target = profile.ota_long_hostname_vaddr.to_bytes(4, "little")
                self.assertEqual(original[wildcard_offset:wildcard_offset + len(b"*.awair.is\x00")],
                                 b"*.awair.is\x00")
                self.assertEqual(output[wildcard_offset:wildcard_offset + len(b"*.awair.is\x00")],
                                 b"\x00" * len(b"*.awair.is\x00"))
                self.assertEqual(len(profile.wildcard_tls_pointer_vaddrs), 5)
                for pointer_vaddr in profile.wildcard_tls_pointer_vaddrs:
                    pointer_offset = elf_offset_for_vaddr(elf, pointer_vaddr)
                    self.assertEqual(output[pointer_offset:pointer_offset + 4], target)
                host_offset = elf_offset_for_vaddr(elf, profile.ota_long_hostname_vaddr)
                self.assertEqual(output[host_offset:host_offset + len("203.0.113.218")],
                                 b"203.0.113.218")
                self.assertEqual(len(output), len(original))
                self._assert_changes_are_reported(original, output, report)

    def test_wildcard_peer_name_rejects_unexpected_pointer_inventory_before_writing(self):
        from elftools.elf.elffile import ELFFile

        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        original = read(details["path"])
        profile = patch_firmware.FIRMWARE_PROFILES[hashlib.sha256(original).hexdigest()]
        elf = ELFFile(io.BytesIO(original))
        corrupted = bytearray(original)
        pointer_offset = elf_offset_for_vaddr(elf, profile.wildcard_tls_pointer_vaddrs[0])
        corrupted[pointer_offset] ^= 1
        before = bytes(corrupted)
        ctx = patch_firmware.PatchContext(
            corrupted, SERVER_IP.encode("ascii"), elf, 0x4190, False,
            patch_firmware.PatchReport(), profile)
        with self.assertRaisesRegex(patch_firmware.PatchError,
                                    "wildcard pointer references differ"):
            patch_firmware.repoint_wildcard_tls_peer_names(ctx)
        self.assertEqual(bytes(ctx.data), before)

    def test_stock_1_4_1_input_is_rejected_without_overwriting_output(self):
        stock_path = FIRMWARE_DIR / "awair-element-1.4.1.elf"
        if not stock_path.exists():
            self.skipTest(f"stock capture missing: {stock_path}")
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "existing.bin"
            output.write_bytes(b"preserve me")
            with self.assertRaises(patch_firmware.PatchError):
                patch_firmware.patch(str(stock_path), str(output), SERVER_IP)
            self.assertEqual(output.read_bytes(), b"preserve me")

    def test_unknown_stock_is_rejected_without_overwriting_output(self):
        with tempfile.TemporaryDirectory() as temp:
            stock = Path(temp) / "unknown.elf"
            output = Path(temp) / "existing.bin"
            stock.write_bytes(b"\x7fELF" + b"unrecognized firmware")
            output.write_bytes(b"preserve me")
            with self.assertRaises(patch_firmware.PatchError):
                patch_firmware.patch(str(stock), str(output), SERVER_IP)
            self.assertEqual(output.read_bytes(), b"preserve me")

    def test_raw_app_rejects_long_ota_host_without_overwriting_output(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Path(temp) / "app.bin"
            output = Path(temp) / "existing.bin"
            app.write_bytes(b"prefix ota.awair.is\x00 timeserver.awair.is\x00 suffix")
            output.write_bytes(b"preserve me")
            with self.assertRaisesRegex(patch_firmware.PatchError,
                                        "--app-only raw images are unsupported"):
                patch_firmware.patch(str(app), str(output), "198.51.100.18", app_only=True)
            self.assertEqual(output.read_bytes(), b"preserve me")

    def test_host_too_long_for_a_required_slot_is_rejected_without_overwriting_output(self):
        details = FIRMWARES["1.6.1"]
        if not details["path"].exists():
            self.skipTest("1.6.1 stock capture missing")
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "existing.bin"
            output.write_bytes(b"preserve me")
            with self.assertRaisesRegex(patch_firmware.PatchError,
                                        "does not fit"):
                patch_firmware.patch(str(details["path"]), str(output), "12345678901234567890")
            self.assertEqual(output.read_bytes(), b"preserve me")


class SetNetworkEnableTests(unittest.TestCase):
    """The 1.6.1 dispatch slot at file 0x61ba0 (table 0x61b9c, 16 bytes) gates set-network."""
    SLOT = 0x61BA0
    TABLE = 0x61B9C

    def _stock(self, version="1.6.1"):
        path = FIRMWARES[version]["path"]
        if not path.exists():
            self.skipTest(f"{version} stock capture missing: {path}")
        return path, read(path)

    def _ctx(self, data):
        from elftools.elf.elffile import ELFFile
        raw = read(FIRMWARES["1.6.1"]["path"])
        profile = patch_firmware.FIRMWARE_PROFILES[hashlib.sha256(raw).hexdigest()]
        return patch_firmware.PatchContext(
            bytearray(data), SERVER_IP.encode(), ELFFile(io.BytesIO(raw)), 0, False,
            patch_firmware.PatchReport(), profile)

    def test_1_6_1_flips_only_the_dispatch_slot_byte(self):
        path, original = self._stock()
        with tempfile.TemporaryDirectory() as temp:
            output_path = Path(temp) / "patched.bin"
            report = patch_firmware.patch(str(path), str(output_path), SERVER_IP)
            output = read(output_path)

        self.assertEqual(output[self.SLOT], 0x14)
        self.assertEqual(len(output), len(original))
        self.assertEqual(report.size_before, report.size_after)
        expected_table = bytearray(original[self.TABLE:self.TABLE + 16])
        expected_table[4] = 0x14
        self.assertEqual(output[self.TABLE:self.TABLE + 16], bytes(expected_table))
        changes = [c for c in report.changes if c["field"].startswith("enable_set_network")]
        self.assertEqual([(c["offset"], c["old"], c["new"]) for c in changes],
                         [(self.SLOT, b"\x12", b"\x14")])

    def test_wrong_slot_byte_aborts(self):
        _, original = self._stock()
        data = bytearray(original)
        data[self.SLOT] = 0x13
        with self.assertRaisesRegex(patch_firmware.PatchError, "expected 12"):
            patch_firmware.enable_set_network(self._ctx(data))

    def test_0x14_already_in_table_aborts(self):
        _, original = self._stock()
        data = bytearray(original)
        data[self.TABLE] = 0x14
        with self.assertRaisesRegex(patch_firmware.PatchError, "already in dispatch table"):
            patch_firmware.enable_set_network(self._ctx(data))

    def test_second_run_on_patched_image_aborts(self):
        path, _ = self._stock()
        with tempfile.TemporaryDirectory() as temp:
            output_path = Path(temp) / "patched.bin"
            patch_firmware.patch(str(path), str(output_path), SERVER_IP)
            patched = read(output_path)
        with self.assertRaisesRegex(patch_firmware.PatchError, "expected 12"):
            patch_firmware.enable_set_network(self._ctx(patched))


class EnsureImageCacheTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock_paths = {version: details["path"] for version, details in FIRMWARES.items()
                           if details["path"].exists()}
        if not cls.stock_paths:
            raise unittest.SkipTest("no supported stock firmware captures are available")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.state = base / "state"
        self.state.mkdir()
        self.output = base / "served" / "custom.bin"
        self.stock = self.stock_paths["1.6.1"] if "1.6.1" in self.stock_paths else next(iter(self.stock_paths.values()))
        self.cfg = SimpleNamespace(
            AWAIR_SERVER_IP=SERVER_IP,
            AWAIR_STOCK_PATH=str(self.stock),
            AWAIR_IMAGE_PATH=str(self.output),
            AWAIR_STATE_PATH=str(self.state),
        )

    def _metadata_path(self):
        return self.state / "served.json"

    def test_legacy_ip_only_metadata_is_rebuilt(self):
        self.output.parent.mkdir(parents=True)
        self.output.write_bytes(b"old unverified output")
        self._metadata_path().write_text(json.dumps({"server_ip": SERVER_IP}))
        with mock.patch.object(patch_firmware, "patch", wraps=patch_firmware.patch) as patch_mock:
            meta = image.ensure_image(self.cfg)
        patch_mock.assert_called_once()
        self.assertIn("stock_sha256", meta)
        self.assertIn("patcher_sha256", meta)
        # Older embedding callers/configs have no port attributes; preserve the
        # patcher's standalone HTTPS 443 and stock MQTT/factory OTA defaults.
        self.assertEqual((meta["https_port"], meta["mqtt_port"]), (443, 1883))
        self.assertNotEqual(self.output.read_bytes(), b"old unverified output")

    def test_unchanged_cache_is_reused_without_patching(self):
        first = image.ensure_image(self.cfg)
        original_bytes = self.output.read_bytes()
        with mock.patch.object(patch_firmware, "patch", side_effect=AssertionError("unexpected patch")):
            second = image.ensure_image(self.cfg)
        self.assertEqual(second, first)
        self.assertEqual(self.output.read_bytes(), original_bytes)

    def test_stock_switch_to_unsupported_input_does_not_reuse_cache(self):
        stock_1_6_1 = FIRMWARES["1.6.1"]["path"]
        unsupported = FIRMWARE_DIR / "awair-element-1.4.1.elf"
        if not stock_1_6_1.exists() or not unsupported.exists():
            self.skipTest("1.6.1 and 1.4.1 stock captures are both needed")
        self.cfg.AWAIR_STOCK_PATH = str(stock_1_6_1)
        image.ensure_image(self.cfg)
        built_bytes = self.output.read_bytes()
        built_meta = self._metadata_path().read_text()
        self.cfg.AWAIR_STOCK_PATH = str(unsupported)
        with self.assertRaises(patch_firmware.PatchError):
            image.ensure_image(self.cfg)
        self.assertEqual(self.output.read_bytes(), built_bytes)
        self.assertEqual(self._metadata_path().read_text(), built_meta)

    def test_patcher_fingerprint_change_regenerates_image(self):
        image.ensure_image(self.cfg)
        original_sha = image._sha256
        def changed_patcher_fingerprint(path):
            digest = original_sha(path)
            if os.path.abspath(path) == os.path.abspath(patch_firmware.__file__):
                return "0" * 64 if digest != "0" * 64 else "1" * 64
            return digest
        with mock.patch.object(image, "_sha256", side_effect=changed_patcher_fingerprint):
            with mock.patch.object(patch_firmware, "patch", wraps=patch_firmware.patch) as patch_mock:
                meta = image.ensure_image(self.cfg)
        patch_mock.assert_called_once()
        self.assertEqual(meta["patcher_sha256"], changed_patcher_fingerprint(patch_firmware.__file__))

    def test_corrupt_output_is_rebuilt(self):
        image.ensure_image(self.cfg)
        self.output.write_bytes(b"corrupt")
        with mock.patch.object(patch_firmware, "patch", wraps=patch_firmware.patch) as patch_mock:
            image.ensure_image(self.cfg)
        patch_mock.assert_called_once()
        self.assertNotEqual(self.output.read_bytes(), b"corrupt")

    def test_patch_failure_preserves_existing_image(self):
        image.ensure_image(self.cfg)
        old_image = self.output.read_bytes()
        old_meta = self._metadata_path().read_bytes()
        self.cfg.AWAIR_SERVER_IP = "192.0.2.51"
        with mock.patch.object(patch_firmware, "patch", side_effect=patch_firmware.PatchError("test failure")):
            with self.assertRaises(patch_firmware.PatchError):
                image.ensure_image(self.cfg)
        self.assertEqual(self.output.read_bytes(), old_image)
        self.assertEqual(self._metadata_path().read_bytes(), old_meta)
        self.assertFalse(list(self.output.parent.glob(".firmware-*")))


if __name__ == "__main__":
    unittest.main()
