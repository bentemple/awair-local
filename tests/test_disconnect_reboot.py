"""Regression coverage for disconnect-triggered reboot removal in stock ELFs."""

import hashlib
import io
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

import patch_firmware


ROOT = Path(__file__).resolve().parent
FIRMWARES = {
    "1.4.1": {
        "path": ROOT / "captures/firmware/by-version/awair-element-1.4.1.elf",
        "branch_vaddr": 0x0801C720,
        "retry_vaddr": 0x0801C748,
        "reboot_calls": (0x0801C73E, 0x0801C742),
    },
    "1.6.1": {
        "path": ROOT / "captures/firmware/by-version/awair-element-1.6.1.elf",
        "branch_vaddr": 0x0801CC06,
        "retry_vaddr": 0x0801CC2C,
        "reboot_calls": (0x0801CC22, 0x0801CC26),
    },
}


def vaddr_offset(elf, vaddr):
    for segment in elf.iter_segments():
        if (segment["p_type"] == "PT_LOAD"
                and segment["p_vaddr"] <= vaddr < segment["p_vaddr"] + segment["p_filesz"]):
            return segment["p_offset"] + vaddr - segment["p_vaddr"]
    raise AssertionError(f"unmapped address 0x{vaddr:x}")


def branch_target(address, instruction):
    """Decode Thumb B<cond> and B targets independently of patch_firmware."""
    word = int.from_bytes(instruction, "little")
    pc = address + 4
    if len(instruction) != 2:
        raise AssertionError("expected a 16-bit Thumb branch")
    if word & 0xF800 == 0xE000:
        immediate = word & 0x7FF
        if immediate & 0x400:
            immediate -= 0x800
    elif word & 0xF000 == 0xD000 and (word >> 8) & 0xF < 0xE:
        immediate = word & 0xFF
        if immediate & 0x80:
            immediate -= 0x100
    else:
        raise AssertionError(f"not a supported 16-bit branch: {instruction.hex(' ')}")
    return pc + immediate * 2


class DisconnectRebootTests(unittest.TestCase):
    def test_branch_redirects_threshold_reset_to_existing_retry(self):
        for version, details in FIRMWARES.items():
            with self.subTest(version=version):
                if not details["path"].exists():
                    self.skipTest(f"{version} stock capture missing")
                original = details["path"].read_bytes()
                elf = ELFFile(io.BytesIO(original))
                digest = hashlib.sha256(original).hexdigest()
                profile = patch_firmware.FIRMWARE_PROFILES[digest]
                branch_off = vaddr_offset(elf, details["branch_vaddr"])
                expected = profile.disconnect_reboot_branch_bytes
                replacement = profile.disconnect_retry_branch_bytes

                # The stock BLE reaches the existing 30-second retry delay only when
                # the count is at most two; counts above two fall through into reset.
                # The replacement B uses that same retry destination unconditionally.
                self.assertEqual(expected, bytes.fromhex("12dd" if version == "1.4.1" else "11dd"))
                self.assertEqual(replacement, bytes.fromhex("12e0" if version == "1.4.1" else "11e0"))
                self.assertEqual(branch_target(details["branch_vaddr"], expected),
                                 details["retry_vaddr"])
                self.assertEqual(branch_target(details["branch_vaddr"], replacement),
                                 details["retry_vaddr"])

                report = patch_firmware.PatchReport(size_before=len(original))
                ctx = patch_firmware.PatchContext(
                    bytearray(original), b"192.0.2.50", elf,
                    vaddr_offset(elf, patch_firmware.APP_BASE_VADDR), False,
                    report, profile)
                patch_firmware.prevent_disconnect_reboot(ctx)
                changed = [i for i, (old, new) in enumerate(zip(original, ctx.data)) if old != new]
                self.assertEqual(changed, [branch_off + i for i, (old, new) in
                                           enumerate(zip(expected, replacement)) if old != new])
                self.assertEqual(bytes(ctx.data[branch_off:branch_off + 2]), replacement)
                self.assertEqual(len(ctx.data), len(original))

                # Full patched stock image retains the monitor's deliberate reset calls;
                # only the threshold branch redirects the disconnect path.
                with tempfile.TemporaryDirectory() as temp:
                    out = Path(temp) / "patched.elf"
                    result = patch_firmware.patch(str(details["path"]), str(out), "192.0.2.50")
                    patched = out.read_bytes()
                self.assertEqual(len(patched), len(original))
                self.assertEqual(patched[branch_off:branch_off + 2], replacement)
                self.assertTrue(any(c["field"].startswith("disconnect_reboot_retry:")
                                    for c in result.changes))
                self.assertEqual(result.size_before, result.size_after)
                for call_vaddr in details["reboot_calls"]:
                    call_off = vaddr_offset(elf, call_vaddr)
                    self.assertEqual(patched[call_off:call_off + 4], original[call_off:call_off + 4])


if __name__ == "__main__":
    unittest.main()
