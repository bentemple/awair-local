"""Checks the empty-device-token startup patch against both stock ELFs."""

import hashlib
import io
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

import patch_firmware


ROOT = Path(__file__).resolve().parent
FIRMWARE_DIR = ROOT / "captures" / "firmware" / "by-version"

# The token validator returns a status byte that boot stores and tests. A zero
# status takes the branch to the MQTT enable call. These addresses were traced
# in Binary Ninja in each supported stock image.
IMAGES = {
    "1.4.1": {
        "path": FIRMWARE_DIR / "awair-element-1.4.1.elf",
        "sha256": "5162e356101c2116aed7807f1c9e9e048797715af4a35053a7eeae2df5af165d",
        "predicate_vaddr": 0x08017304,
        "stock_predicate": bytes.fromhex("421efd2a"),
        "patched_predicate": bytes.fromhex("fe2800bf"),
        "predicate_tail": bytes.fromhex("034605d9"),
        "validator_ok_vaddr": 0x08017318,
        "validator_entry_vaddr": 0x080172E0,
        "boot_store_vaddr": 0x080115C2,
        "boot_check_vaddr": 0x08011726,
        "boot_check_bytes": bytes.fromhex("2d78002d4dd0"),
        "boot_enable_target": 0x080117C8,
        "mqtt_enable_call_vaddr": 0x080117DE,
        "mqtt_enable_call_bytes": bytes.fromhex("08f053fd"),
        "mqtt_enable_vaddr": 0x0801A288,
    },
    "1.6.1": {
        "path": FIRMWARE_DIR / "awair-element-1.6.1.elf",
        "sha256": "22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803",
        "predicate_vaddr": 0x080175F8,
        "stock_predicate": bytes.fromhex("421efd2a"),
        "patched_predicate": bytes.fromhex("fe2800bf"),
        "predicate_tail": bytes.fromhex("034605d9"),
        "validator_ok_vaddr": 0x0801760C,
        "validator_entry_vaddr": 0x080175D4,
        "boot_store_vaddr": 0x080115EE,
        "boot_check_vaddr": 0x08011750,
        "boot_check_bytes": bytes.fromhex("2d78002d4ed0"),
        "boot_enable_target": 0x080117F4,
        "mqtt_enable_call_vaddr": 0x0801180A,
        "mqtt_enable_call_bytes": bytes.fromhex("08f03dff"),
        "mqtt_enable_vaddr": 0x0801A688,
    },
}


def elf_offset(elf, vaddr):
    for segment in elf.iter_segments():
        if (segment["p_type"] == "PT_LOAD"
                and segment["p_vaddr"] <= vaddr < segment["p_vaddr"] + segment["p_filesz"]):
            return segment["p_offset"] + vaddr - segment["p_vaddr"]
    raise AssertionError(f"vaddr 0x{vaddr:x} is not backed by a PT_LOAD segment")


def read_vaddr(raw, elf, vaddr, size):
    offset = elf_offset(elf, vaddr)
    return raw[offset:offset + size]


def thumb_cond_branch_target(address, instruction):
    """Resolve a 16-bit Thumb conditional branch target from its real encoding."""
    halfword = int.from_bytes(instruction, "little")
    if halfword & 0xF000 != 0xD000:
        raise AssertionError(f"not a Thumb conditional branch: {instruction.hex(' ')}")
    imm8 = halfword & 0xFF
    if imm8 & 0x80:
        imm8 -= 0x100
    return address + 4 + 2 * imm8


def thumb_bl_target(address, instruction):
    """Resolve a Thumb-2 BL destination so the startup target is checked in-image."""
    if len(instruction) != 4:
        raise AssertionError("Thumb BL must be four bytes")
    first = int.from_bytes(instruction[:2], "little")
    second = int.from_bytes(instruction[2:], "little")
    if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
        raise AssertionError(f"not a Thumb-2 BL: {instruction.hex(' ')}")
    s = (first >> 10) & 1
    j1 = (second >> 13) & 1
    j2 = (second >> 11) & 1
    i1 = 1 ^ (j1 ^ s)
    i2 = 1 ^ (j2 ^ s)
    immediate = ((s << 24) | (i1 << 23) | (i2 << 22)
                 | ((first & 0x03FF) << 12) | ((second & 0x07FF) << 1))
    if immediate & (1 << 24):
        immediate -= 1 << 25
    return address + 4 + immediate


def patched_bls_takes_valid_path(token_length):
    """Evaluate the emitted CMP/BLS using Thumb's unsigned compare flags."""
    # `cmp r0,#254` is the first patched instruction. `bls` takes the valid
    # path when C == 0 or Z == 1, which is the ARM unsigned <= condition.
    carry = token_length >= 254
    zero = token_length == 254
    return not carry or zero


class LocalTokenFirmwareTests(unittest.TestCase):
    def test_empty_token_patch_and_boot_mqtt_enable_path(self):
        for version, image in IMAGES.items():
            with self.subTest(version=version):
                if not image["path"].exists():
                    self.skipTest(f"stock {version} image is not present")

                original = image["path"].read_bytes()
                self.assertEqual(hashlib.sha256(original).hexdigest(), image["sha256"])
                stock_elf = ELFFile(io.BytesIO(original))

                # Guard against an unexpected stock instruction before asking the
                # patcher to rewrite this exact predicate.
                self.assertEqual(
                    read_vaddr(original, stock_elf, image["predicate_vaddr"], 4),
                    image["stock_predicate"],
                )

                with tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / f"{version}-local.bin"
                    patch_firmware.patch(str(image["path"]), str(output), "192.0.2.50")
                    patched = output.read_bytes()

                patched_elf = ELFFile(io.BytesIO(patched))
                self.assertEqual(
                    read_vaddr(patched, patched_elf, image["predicate_vaddr"], 8),
                    image["patched_predicate"] + image["predicate_tail"],
                )

                # The valid branch lands on the existing zero-status return path;
                # the non-valid path still sets r4=1 before returning.
                self.assertEqual(
                    thumb_cond_branch_target(
                        image["predicate_vaddr"] + 6,
                        read_vaddr(patched, patched_elf, image["predicate_vaddr"] + 6, 2),
                    ),
                    image["validator_ok_vaddr"],
                )
                self.assertEqual(
                    read_vaddr(patched, patched_elf, image["validator_entry_vaddr"] + 0x18, 2),
                    bytes.fromhex("0024"),  # r4 = 0 before validation
                )
                self.assertEqual(
                    read_vaddr(patched, patched_elf, image["predicate_vaddr"] + 0x12, 2),
                    bytes.fromhex("0124"),  # error path still sets r4 = 1
                )
                for length, accepted in ((0, True), (1, True), (254, True),
                                         (255, False), (256, False)):
                    self.assertEqual(patched_bls_takes_valid_path(length), accepted)

                # Same-image boot stores the validator's r0 result, tests it with
                # CBZ, and branches to a block that passes 1 to the MQTT enable
                # callback. The callback is sub_801a288 / sub_801a688 by version.
                self.assertEqual(
                    read_vaddr(patched, patched_elf, image["boot_store_vaddr"], 2),
                    bytes.fromhex("2870" if version == "1.4.1" else "2870"),
                )
                check = read_vaddr(patched, patched_elf, image["boot_check_vaddr"], 6)
                self.assertEqual(check, image["boot_check_bytes"])
                beq_target = thumb_cond_branch_target(image["boot_check_vaddr"] + 4, check[4:6])
                self.assertEqual(beq_target, image["boot_enable_target"])
                self.assertEqual(
                    read_vaddr(patched, patched_elf, beq_target + 0x14, 2),
                    bytes.fromhex("0120"),  # pass status zero into MQTT enable
                )
                enable_call = read_vaddr(
                    patched, patched_elf, image["mqtt_enable_call_vaddr"], 4)
                self.assertEqual(enable_call, image["mqtt_enable_call_bytes"])
                self.assertEqual(
                    thumb_bl_target(image["mqtt_enable_call_vaddr"], enable_call),
                    image["mqtt_enable_vaddr"],
                )


if __name__ == "__main__":
    unittest.main()
