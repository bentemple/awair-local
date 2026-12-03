#!/usr/bin/env python3
"""Rewrite a verified stock Awair Element 1.6.1 image for a local server.

Patches are applied in place: the output has the same size and every changed
byte lies inside a located target.

  - host strings: NUL-terminated *.awair.is / pool.ntp.org -> --server,
    zero-filled to the original length (see HOSTS)
  - TLS certificate verification: version-specific mode 2 -> 0 (ELF only)

  python3 patch_firmware.py --in captures/firmware/by-version/awair-element-1.6.1.elf \
      --out custom.bin --server 192.168.1.50

Adding a target: write `def target(ctx: PatchContext) -> None` and append it to TARGETS.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import re
import sys
from dataclasses import dataclass, field
from typing import Callable

PATCHED_FIRMWARE_VERSION = "2.3.0"

APP_BASE_VADDR = 0x0800C190   # app image start; bytes below it (bootloader) are never written
# The shared TLS connect helper passes a hardcoded verify-mode of 2 (REQUIRED). Flip 2->0 (NONE)
# so TLS accepts our self-signed server cert and skips the hostname check, for every TLS connect
# through this helper. Explicitly set the mode instead of relying on an empty global CA.
VERIFY_MODE_VADDR = 0x08021784
VERIFY_MODE_BYTES = bytes.fromhex("0222")   # movs r2, #2  (verify REQUIRED)
VERIFY_NONE_BYTES = bytes.fromhex("0022")   # movs r2, #0  (verify NONE)
SENSOR_BNE_VADDR = 0x080116EC
SENSOR_BNE_BYTES = bytes.fromhex("05d1")    # Thumb bne skipping the register callback
SENSOR_NOP_BYTES = bytes.fromhex("00bf")    # one Thumb NOP
# DNS-failure fallback IPs in the factory path, stored as little-endian u32.
# Repointed to --server so a factory-reset device (empty host DCT) reaches us.
OTA_FALLBACK_VADDR = 0x0801CCBC
OTA_FALLBACK_BYTES = bytes.fromhex("fb86cb23")   # 35.203.134.251 LE
MQTT_FALLBACK_VADDR = 0x08019BC8
MQTT_FALLBACK_BYTES = bytes.fromhex("2752c523")  # 35.197.82.39 LE
BLE_DIAGNOSTIC_IPS = (
    bytes.fromhex("2752c523"),  # 35.197.82.39, MQTTS diagnostic
    bytes.fromhex("fb86cb23"),  # 35.203.134.251, HTTPS diagnostic
    bytes.fromhex("fd4c5222"),  # 34.82.76.253, HTTPS diagnostic
)
LOOPBACK_IP_BYTES = bytes.fromhex("0100007f")  # 127.0.0.1, little-endian
TIME_FALLBACK_IP_161_BYTES = bytes.fromhex("fd4c5222")  # 34.82.76.253 LE
# The DHCP setup path registers a DNS address from option 6, then unconditionally
# registers 8.8.8.8 as a second address. Replace only that second helper call with
# a success-valued return and a NOP; keep the option-6 registration intact.
DHCP_GOOGLE_DNS_CALL_BYTES = bytes.fromhex("05f013fe")  # Thumb BL to DNS registration helper
SKIP_DHCP_GOOGLE_DNS_BYTES = bytes.fromhex("002000bf")  # movs r0, #0; nop

# Local API hardening (traced in Binary Ninja / objdump on stock 1.6.1):
#  1. /settings/config/data leaks its 512-byte response buffer when the settings
#     read fails: the branch at 0x080140F6 jumps to the return-500 path, skipping
#     the free() on the normal exit. Home Assistant polls this endpoint, so a
#     persistently failing read drains the heap 512 bytes at a time.
#  2. /air-data/latest gains a `"heap":<free-bytes>` field so the local server can
#     watch for leaks. The free-bytes source is 0x080609b8(out[40]) with
#     out[32] = free heap bytes — the same mutex-protected call the production
#     telemetry task already makes at 0x08020a58.
# Both fixes jump to caves placed in space freed by whitespace-collapsing the
# `/` index page (rendering-identical); the page's Content-Length immediate is
# retargeted to the collapsed size. The displaced instructions (strlen call /
# ldr r7) are replayed by the caves.
LOCAL_API_AIRDATA_BRANCH_VADDR = 0x08014032   # mov r0,r5 + first half of bl strlen
LOCAL_API_AIRDATA_BRANCH_STOCK = bytes.fromhex("28464df0")
LOCAL_API_AIRDATA_BRANCH_NEW = bytes.fromhex("54f009be")   # b.w 0x08068C48 (caveH)
LOCAL_API_LEAK_BRANCH_VADDR = 0x080140F6      # bne.n + displaced ldr r7,[pc,#140]
LOCAL_API_LEAK_BRANCH_STOCK = bytes.fromhex("41d1234f")
LOCAL_API_LEAK_BRANCH_NEW = bytes.fromhex("54f0cbbd")      # b.w 0x08068C90 (caveL)
LOCAL_API_PAGE_LEN_VADDR = 0x080143AC         # mov.w r2,#1088: index page length
LOCAL_API_PAGE_LEN_STOCK = bytes.fromhex("4ff48862")
LOCAL_API_PAGE_LEN_NEW = bytes.fromhex("4ff45c72")         # mov.w r2,#880
LOCAL_API_PAGE_VADDR = 0x080688D8
LOCAL_API_PAGE_LEN = 1088
LOCAL_API_PAGE_COLLAPSED_LEN = 880
LOCAL_API_PAGE_STOCK_SHA256 = "18afbbc407bb45d2f955da250ad42d439b6de9ce33d61bfa538afbe4906f883a"
# 92-byte cave blob at page_vaddr + 880: caveH (heap append, 0x48 B) + caveL
# (free-then-500 leak fix, 0x20 B) + literals/fmt. Branch displacements were
# linker-resolved at these addresses; do not relocate without re-encoding.
LOCAL_API_CAVE_BLOB = bytes.fromhex(
    "f0b50fa8f7f7b4fe179f2846f8f780fa04462c21601e295428194ff40071091b"
    "3b46054af7f7c0ff2846f8f771fabde8f040abf7ddb9c046848c060822686561"
    "70223a25757d000010b9034fabf731ba4ff4fa74abf769bae81f0020")


@dataclass(frozen=True)
class FirmwareProfile:
    version: str
    verify_mode_vaddr: int
    sensor_vaddr: int
    ota_fallback_vaddr: int
    mqtt_fallback_vaddr: int
    ota_hostname_ptr_vaddr: int
    ota_hostname_vaddr: int
    ota_long_hostname_vaddr: int
    dhcp_google_dns_call_vaddr: int
    device_token_length_check_vaddr: int
    device_token_length_check_bytes: bytes
    device_token_allow_empty_bytes: bytes
    disconnect_reboot_branch_vaddr: int
    disconnect_reboot_branch_bytes: bytes
    disconnect_retry_branch_bytes: bytes
    port_sites: tuple["PortPatchSite", ...] = ()
    set_network_enable_vaddr: int | None = None   # dispatch slot holding the dead 0x12 id; None -> unpatchable
    command_subscribe_qos_vaddr: int | None = None
    command_subscribe_qos_bytes: bytes = b""
    reported_version_vaddr: int | None = None
    wildcard_tls_vaddr: int | None = None
    wildcard_tls_pointer_vaddrs: tuple[int, ...] = ()
    ble_diagnostic_ip_vaddrs: tuple[int, ...] = ()
    time_fallback_ip_vaddr: int | None = None


@dataclass(frozen=True)
class PortPatchSite:
    """Verified MOVW immediate that loads one firmware port."""
    service: str
    endpoint: str
    vaddr: int
    expected: bytes
    stock_port: int


# Exact stock hashes prevent patching an unknown build with coincidentally
# matching instructions. The 1.6.1 targets were traced in Binary Ninja.
# `port_sites` covers normal time, OTA, iot, normal MQTTS and factory plain MQTT.
# Factory-reset OTA always uses stock HTTP port 8080 and is intentionally left
# untouched. The verified BLE diagnostic endpoints are covered below with the
# configured MQTT/HTTPS service ports.
FIRMWARE_PROFILES = {
    "22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803":
        FirmwareProfile("1.6.1", 0x08021B4C, 0x08011716,
                        0x0801D1A0, 0x0801A030,
                        0x0801D714, 0x0806C3F5, 0x0807E2C4,
                        0x080215F2, 0x080175F8,
                        bytes.fromhex("421efd2a"), bytes.fromhex("fe2800bf"),
                        0x0801CC06,
                        bytes.fromhex("11dd"), bytes.fromhex("11e0"), (
                            PortPatchSite("https", "time", 0x0805CD7C,
                                          bytes.fromhex("40f2bb12"), 443),
                            PortPatchSite("https", "normal_ota", 0x0801D69E,
                                          bytes.fromhex("40f2bb17"), 443),
                            PortPatchSite("https", "iot", 0x0801FA30,
                                          bytes.fromhex("40f2bb13"), 443),
                            PortPatchSite("mqtt", "normal_mqtt_tls", 0x08057E90,
                                          bytes.fromhex("42f2b325"), 8883),
                            PortPatchSite("mqtt", "factory_mqtt", 0x08057E94,
                                          bytes.fromhex("40f25b71"), 1883),
                            PortPatchSite("mqtt", "ble_diagnostic_mqtts", 0x0801E3FC,
                                          bytes.fromhex("42f2b321"), 8883),
                            PortPatchSite("https", "ble_diagnostic_https_1", 0x0801E416,
                                          bytes.fromhex("40f2bb11"), 443),
                            PortPatchSite("https", "ble_diagnostic_https_2", 0x0801E430,
                                          bytes.fromhex("40f2bb11"), 443),
                        ), 0x08069BA0,
                        0x0801A390, bytes.fromhex("2a46"),
                        reported_version_vaddr=0x0806CF74,
                        wildcard_tls_vaddr=0x0806A170,
                        wildcard_tls_pointer_vaddrs=(
                            0x0801A03C, 0x0801D1AC, 0x0801E2E0,
                            0x0801FDDC, 0x0805CB4C),
                        ble_diagnostic_ip_vaddrs=(0x0801E470, 0x0801E478, 0x0801E480),
                        time_fallback_ip_vaddr=0x0805CB3C),
}

# (host, critical). A critical host aborts the run when --server does not fit.
HOSTS = [
    ("messaging.awair.is", True),
    ("timeserver.awair.is", True),
    ("internal.awair.is", True),
    ("pool.ntp.org", False),
]

# The 1.6.1 firmware image has this static R2 sound catalog.
# Repoint its HTTPS URLs to a short local path while preserving each original
# NUL-terminated URL slot, including its trailing padding.
SOUND_ASSET_FILENAMES = (
    "Attention.mp3", "Bamboo.mp3", "Click.mp3", "Confirm.mp3", "Fade.mp3",
    "Horn.mp3", "Marimba.mp3", "Notice.mp3", "Open.mp3", "Question.mp3",
    "Ready.mp3", "Rise.mp3", "Stanby.mp3", "Tap.mp3", "Twinkle.mp3",
    "Woodstick.mp3", "anthem_usa.mid", "daisyvoice.mid", "kr_sound_test.mp3",
    "mario1.mid",
)
SOUND_ASSET_URL_PREFIX = b"https://iot.awair.is/v1beta1/assets/awair-r2/v3/"


class PatchError(Exception):
    pass


@dataclass
class PatchReport:
    changes: list[dict] = field(default_factory=list)  # {offset, field, old, new}
    warnings: list[str] = field(default_factory=list)
    size_before: int = 0
    size_after: int = 0
    md5_hex: str = ""
    firmware_version: str = "raw/unknown"
    stock_firmware_version: str = "raw/unknown"
    stock_sha256: str = ""


@dataclass
class PatchContext:
    data: bytearray
    server: bytes
    elf: object | None   # pyelftools ELFFile, None for a raw app .bin
    app_start: int       # lowest file offset a target may write
    keep_cert: bool
    report: PatchReport
    profile: FirmwareProfile | None = None
    https_port: int = 443
    mqtt_port: int = 1883
    mqtt_reboot_timeout: int | None = None  # None -> never reboot on MQTT loss; seconds -> reboot after that long


Target = Callable[[PatchContext], None]


def _write(ctx: PatchContext, offset: int, name: str, new: bytes) -> None:
    # Records the change; refuses writes into the bootloader region.
    if offset < ctx.app_start:
        raise PatchError(f"{name}: offset 0x{offset:x} is below app base")
    old = bytes(ctx.data[offset:offset + len(new)])
    if old == new:
        return
    ctx.data[offset:offset + len(new)] = new
    ctx.report.changes.append({"offset": offset, "field": name, "old": old, "new": new})


def _find_all(data: bytearray, needle: bytes) -> list[int]:
    hits, i = [], data.find(needle)
    while i >= 0:
        hits.append(i)
        i = data.find(needle, i + 1)
    return hits


def _vaddr_to_offset(elf, vaddr: int) -> int:
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= vaddr < seg["p_vaddr"] + seg["p_filesz"]:
            return seg["p_offset"] + (vaddr - seg["p_vaddr"])
    raise PatchError(f"vaddr 0x{vaddr:x} is not in any PT_LOAD segment")


def repoint_hosts(ctx: PatchContext) -> None:
    # Each NUL-terminated copy -> server, zero-filled; the original terminator is kept.
    for host, critical in HOSTS:
        name = f"host:{host}"
        needle = host.encode() + b"\x00"
        hits = _find_all(ctx.data, needle)
        problem = None
        if not hits:
            embedded = ctx.data.count(host.encode())
            problem = f"no NUL-terminated copy ({embedded} embedded occurrences left as-is)"
        elif len(ctx.server) > len(host):
            problem = f"{len(ctx.server)}-byte server does not fit {len(host)} bytes"
        if problem:
            if critical:
                raise PatchError(f"{name}: {problem}")
            ctx.report.warnings.append(f"{name}: {problem}; not patched")
            continue
        new = ctx.server.ljust(len(host), b"\x00")
        for off in hits:
            _write(ctx, off, name, new)


def repoint_sound_asset_urls(ctx: PatchContext) -> None:
    """Rewrite the fixed R2 sound URLs to the local server's short alias."""
    server = ctx.server.decode("ascii")
    for filename in SOUND_ASSET_FILENAMES:
        original = SOUND_ASSET_URL_PREFIX + filename.encode("ascii") + b"\x00"
        hits = _find_all(ctx.data, original)
        if len(hits) != 1:
            raise PatchError(
                f"sound_asset_url:{filename}: found {len(hits)} exact source slots; expected one")
        off = hits[0]
        slot_size = len(original)
        replacement = f"https://{server}/s/{filename}".encode("ascii") + b"\x00"
        if len(replacement) > slot_size:
            raise PatchError(
                f"sound_asset_url:{filename}: local URL needs {len(replacement) - 1} bytes, "
                f"but the original slot holds {slot_size - 1}")
        _write(ctx, off, f"sound_asset_url:{filename}", replacement.ljust(slot_size, b"\x00"))


def repoint_http_header_hosts(ctx: PatchContext) -> None:
    """Replace cloud Host header values without changing request line endings."""
    for prefix, host in ((b"Host:", b"timeserver.awair.is"),
                         (b"Host: ", b"internal.awair.is")):
        marker = prefix + host + b"\r\n"
        hits = _find_all(ctx.data, marker)
        if len(hits) != 1:
            raise PatchError(
                f"host_header:{host.decode()}: found {len(hits)} exact templates; expected one")
        value_off = hits[0] + len(prefix)
        value = ctx.server.ljust(len(host), b" ") + b"\r\n"
        _write(ctx, value_off, f"host_header:{host.decode()}", value)


def repoint_wildcard_tls_peer_names(ctx: PatchContext) -> None:
    """Retarget the verified wildcard peer-name pointers in supported profiles."""
    wildcard = b"*.awair.is\x00"
    if ctx.elf is None or ctx.profile is None or ctx.profile.wildcard_tls_vaddr is None:
        raise PatchError("tls_peer_name: verified ELF profile required")
    wildcard_off = _vaddr_to_offset(ctx.elf, ctx.profile.wildcard_tls_vaddr)
    if bytes(ctx.data[wildcard_off:wildcard_off + len(wildcard)]) != wildcard:
        raise PatchError("tls_peer_name: wildcard source string differs from verified profile")

    old_ptr = ctx.profile.wildcard_tls_vaddr.to_bytes(4, "little")
    expected_offsets = [_vaddr_to_offset(ctx.elf, vaddr)
                        for vaddr in ctx.profile.wildcard_tls_pointer_vaddrs]
    pointer_hits = _find_all(ctx.data, old_ptr)
    if sorted(pointer_hits) != sorted(expected_offsets):
        raise PatchError(
            "tls_peer_name: wildcard pointer references differ from verified profile; refusing relocation")

    # The timeserver slot is already rewritten to --server by repoint_hosts.
    # It is the verified TLS peer-name input for these connection paths.
    new_ptr = ctx.profile.ota_long_hostname_vaddr.to_bytes(4, "little")
    for off, vaddr in zip(expected_offsets, ctx.profile.wildcard_tls_pointer_vaddrs):
        _write(ctx, off, f"tls_peer_name_pointer@0x{vaddr:08x}", new_ptr)
    _write(ctx, wildcard_off, "tls_peer_name_wildcard_literal", b"\x00" * len(wildcard))


def repoint_ota_hostname(ctx: PatchContext) -> None:
    """Repoint non-factory OTA, whose hostname buffer is only 12 bytes long.

    For a longer server address, redirect the verified pointer used by the OTA
    client to the existing, longer timeserver hostname buffer. That same pointer
    supplies the OTA request Host header. Leave loopback in the old short slot as
    a guard against any overlooked reference to the original literal.
    """
    short_host = b"ota.awair.is"
    ota_needle = short_host + b"\x00"
    ota_hits = _find_all(ctx.data, ota_needle)
    if not ota_hits:
        raise PatchError("host:ota.awair.is: no NUL-terminated copy")

    if len(ctx.server) <= len(short_host):
        new = ctx.server.ljust(len(short_host), b"\x00")
        for off in ota_hits:
            _write(ctx, off, "host:ota.awair.is", new)
        return

    if ctx.elf is None or ctx.profile is None:
        raise PatchError("host:ota.awair.is: server exceeds 12 bytes; pointer relocation requires a supported ELF")
    long_host = b"timeserver.awair.is"
    ptr_off = _vaddr_to_offset(ctx.elf, ctx.profile.ota_hostname_ptr_vaddr)
    ota_off = _vaddr_to_offset(ctx.elf, ctx.profile.ota_hostname_vaddr)
    long_off = _vaddr_to_offset(ctx.elf, ctx.profile.ota_long_hostname_vaddr)
    expected_ptr = ctx.profile.ota_hostname_vaddr.to_bytes(4, "little")
    if bytes(ctx.data[ptr_off:ptr_off + 4]) != expected_ptr:
        raise PatchError(
            f"host:ota.awair.is: unexpected pointer at 0x{ptr_off:x}; refusing relocation")
    if bytes(ctx.data[ota_off:ota_off + len(ota_needle)]) != ota_needle:
        raise PatchError(
            f"host:ota.awair.is: unexpected source string at 0x{ota_off:x}; refusing relocation")
    if bytes(ctx.data[long_off:long_off + len(long_host) + 1]) != long_host + b"\x00":
        raise PatchError(
            f"host:ota.awair.is: unexpected target string at 0x{long_off:x}; refusing relocation")
    if len(ctx.server) > len(long_host):
        raise PatchError(
            f"host:ota.awair.is: {len(ctx.server)}-byte server does not fit {len(long_host)}-byte relocation target")

    _write(ctx, ptr_off, "ota_hostname_pointer", ctx.profile.ota_long_hostname_vaddr.to_bytes(4, "little"))
    _write(ctx, ota_off, "ota_hostname_cloud_guard", b"127.0.0.1".ljust(len(short_host), b"\x00"))


def disable_cert_verify(ctx: PatchContext) -> None:
    # Flip the TLS verify-mode immediate 2 (REQUIRED) -> 0 (NONE). Needs the ELF to map the vaddr.
    if ctx.keep_cert:
        return
    if ctx.elf is None:
        ctx.report.warnings.append(
            "cert: verify-mode patch aborted under --app-only (needs ELF vaddr mapping); "
            "device will still verify TLS certs")
        return
    off = _vaddr_to_offset(ctx.elf, ctx.profile.verify_mode_vaddr)
    old = bytes(ctx.data[off:off + 2])
    if old != VERIFY_MODE_BYTES:
        raise PatchError(f"cert: bytes at 0x{off:x} are {old.hex(' ')}, expected 02 22 (movs r2,#2)")
    _write(ctx, off, f"tls_verify_mode:movs@0x{ctx.profile.verify_mode_vaddr:08x}", VERIFY_NONE_BYTES)


def enable_sensor_server(ctx: PatchContext) -> None:
    # Verifies 05 d1 (bne), then NOPs it so the register-callback path always runs.
    if ctx.elf is None:
        ctx.report.warnings.append(
            "sensor_server_enable: branch NOP skipped under --app-only "
            "(needs ELF vaddr mapping); local HTTP API stays gated")
        return
    off = _vaddr_to_offset(ctx.elf, ctx.profile.sensor_vaddr)
    old = bytes(ctx.data[off:off + 2])
    if old != SENSOR_BNE_BYTES:
        raise PatchError(f"sensor_server_enable: bytes at 0x{off:x} are {old.hex(' ')}, expected 05 d1")
    _write(ctx, off, f"sensor_server_enable:bne@0x{ctx.profile.sensor_vaddr:08x}", SENSOR_NOP_BYTES)


def repoint_fallback_ips(ctx: PatchContext) -> None:
    # Factory path with an empty host DCT -> DNS fails -> connects to a hardcoded IP.
    # Repoint those IPs to --server; when it is a hostname, loopback prevents
    # these numeric-only fallbacks from escaping to the stock cloud endpoints.
    import socket
    try:
        le = socket.inet_aton(ctx.server.decode("ascii"))[::-1]   # stored little-endian
    except (OSError, UnicodeDecodeError):
        le = LOOPBACK_IP_BYTES
        ctx.report.warnings.append(
            "fallback-ip: --server is not an IPv4; numeric factory fallbacks use 127.0.0.1")
    if ctx.elf is None:
        ctx.report.warnings.append("fallback-ip: needs the ELF; skipped under --app-only")
        return
    for name, vaddr, old in (
        ("fallback-ip:ota", ctx.profile.ota_fallback_vaddr, OTA_FALLBACK_BYTES),
        ("fallback-ip:mqtt", ctx.profile.mqtt_fallback_vaddr, MQTT_FALLBACK_BYTES),
    ):
        off = _vaddr_to_offset(ctx.elf, vaddr)
        if bytes(ctx.data[off:off + 4]) != old:
            raise PatchError(f"{name}: unexpected bytes at 0x{off:x}; refusing partial patch")
        _write(ctx, off, name, le)


def repoint_diagnostic_ips(ctx: PatchContext) -> None:
    """Keep the verified BLE probes and fixed-IP time fallback on local routes.

    BLE diagnostics use the configured local server. If --server is a
    hostname, fixed-IP sites use loopback because their firmware fields accept
    only numeric IPv4 addresses.
    """
    if ctx.elf is None:
        ctx.report.warnings.append(
            "diagnostic-ip: needs the ELF; verified hardcoded diagnostics skipped under --app-only")
        return

    import socket
    try:
        server_ip = socket.inet_aton(ctx.server.decode("ascii"))[::-1]
    except (OSError, UnicodeDecodeError):
        server_ip = LOOPBACK_IP_BYTES
        ctx.report.warnings.append(
            "diagnostic-ip: --server is not an IPv4; BLE and time fixed-IP destinations use 127.0.0.1")

    if len(ctx.profile.ble_diagnostic_ip_vaddrs) != 3:
        raise PatchError("diagnostic-ip: profile is missing the three audited BLE targets")
    for index, (vaddr, expected) in enumerate(
            zip(ctx.profile.ble_diagnostic_ip_vaddrs, BLE_DIAGNOSTIC_IPS), start=1):
        off = _vaddr_to_offset(ctx.elf, vaddr)
        if bytes(ctx.data[off:off + 4]) != expected:
            raise PatchError(
                f"diagnostic-ip: BLE site {index} at 0x{off:x} is "
                f"{bytes(ctx.data[off:off + 4]).hex(' ')}, expected {expected.hex(' ')}")
        _write(ctx, off, f"diagnostic_ip:ble_{index}", server_ip)

    if ctx.profile.time_fallback_ip_vaddr is not None:
        off = _vaddr_to_offset(ctx.elf, ctx.profile.time_fallback_ip_vaddr)
        if bytes(ctx.data[off:off + 4]) != TIME_FALLBACK_IP_161_BYTES:
            raise PatchError(
                f"diagnostic-ip: time fallback at 0x{off:x} is "
                f"{bytes(ctx.data[off:off + 4]).hex(' ')}, expected "
                f"{TIME_FALLBACK_IP_161_BYTES.hex(' ')}")
        _write(ctx, off, "diagnostic_ip:time_dns_fallback", server_ip)


def respect_dhcp_dns(ctx: PatchContext) -> None:
    """Skip the DHCP path's unconditional 8.8.8.8 secondary DNS registration.

    The preceding option-6 lookup and registration stay intact. The replacement
    sets r0 to success before the caller continues, and occupies the same four
    bytes as the original Thumb BL.
    """
    if ctx.elf is None:
        ctx.report.warnings.append(
            "dhcp-dns: hardcoded 8.8.8.8 call skipped under --app-only "
            "(needs ELF vaddr mapping); DHCP DNS behavior is unchanged")
        return
    off = _vaddr_to_offset(ctx.elf, ctx.profile.dhcp_google_dns_call_vaddr)
    old = bytes(ctx.data[off:off + len(DHCP_GOOGLE_DNS_CALL_BYTES)])
    if old != DHCP_GOOGLE_DNS_CALL_BYTES:
        raise PatchError(
            f"dhcp-dns: bytes at 0x{off:x} are {old.hex(' ')}, "
            f"expected {DHCP_GOOGLE_DNS_CALL_BYTES.hex(' ')} (DNS helper BL)")
    _write(ctx, off,
           f"dhcp_dns_skip_google:bl@0x{ctx.profile.dhcp_google_dns_call_vaddr:08x}",
           SKIP_DHCP_GOOGLE_DNS_BYTES)


REBOOT_CYCLE_SECONDS = 40  # approx monitor failure cycle (~10s probe wait + 30s sleep); HW-confirm


def _reboot_threshold_imm8(seconds: int) -> int:
    """Timeout seconds -> cmp immediate; the monitor reboots when its counter exceeds this."""
    cycles = max(1, round(seconds / REBOOT_CYCLE_SECONDS))
    return max(0, min(255, cycles - 1))


def prevent_disconnect_reboot(ctx: PatchContext) -> None:
    """Set the connection monitor's action after repeated MQTT failures.

    Monitor shape: ldr counter; cmp counter,#2; ble retry; else reset/reboot.
      - mqtt_reboot_timeout None -> replace the conditional BLE with an unconditional
        branch to the 30s retry path: never reboot on MQTT loss.
      - mqtt_reboot_timeout set -> keep the conditional BLE and raise the compare
        immediate so the reboot fires only after ~timeout seconds of failure. A
        reboot re-inits the WICED MQTT object, the only recovery from a stuck
        socket (7014); see docs/handoff.
    """
    if ctx.elf is None or ctx.profile is None:
        raise PatchError("disconnect-reboot: a supported ELF profile is required")
    site = ctx.profile
    off = _vaddr_to_offset(ctx.elf, site.disconnect_reboot_branch_vaddr)
    old = bytes(ctx.data[off:off + len(site.disconnect_reboot_branch_bytes)])
    if old != site.disconnect_reboot_branch_bytes:
        raise PatchError(
            f"disconnect-reboot: bytes at 0x{off:x} are {old.hex(' ')}, "
            f"expected {site.disconnect_reboot_branch_bytes.hex(' ')} (BLE to reset path)")
    if ctx.mqtt_reboot_timeout is None:
        _write(ctx, off,
               f"disconnect_reboot_retry:b@0x{site.disconnect_reboot_branch_vaddr:08x}",
               site.disconnect_retry_branch_bytes)
        return
    cmp_off = off - 2  # `cmp counter,#imm8` (bytes `imm8 2b`) precedes the BLE
    cmp_old = bytes(ctx.data[cmp_off:cmp_off + 2])
    if len(cmp_old) != 2 or cmp_old[1] != 0x2B:
        raise PatchError(
            f"disconnect-reboot: expected cmp (xx 2b) at 0x{cmp_off:x}, found {cmp_old.hex(' ')}")
    imm8 = _reboot_threshold_imm8(ctx.mqtt_reboot_timeout)
    _write(ctx, cmp_off,
           f"disconnect_reboot_threshold:cmp@0x{site.disconnect_reboot_branch_vaddr - 2:08x}",
           bytes([imm8, 0x2B]))


def allow_empty_device_token(ctx: PatchContext) -> None:
    """Allow a missing local factory token through the existing MQTT startup gate.

    The stock unsigned comparison rejects lengths 0 and >=255. Compare the length
    directly with 254 instead, retaining the existing BLS and accepting 0..254.
    This preserves the upper bound while allowing the configured empty token.
    """
    if ctx.elf is None or ctx.profile is None:
        raise PatchError("device-token: a supported ELF profile is required")
    site = ctx.profile
    off = _vaddr_to_offset(ctx.elf, site.device_token_length_check_vaddr)
    old = bytes(ctx.data[off:off + len(site.device_token_length_check_bytes)])
    if old != site.device_token_length_check_bytes:
        raise PatchError(
            f"device-token: bytes at 0x{off:x} are {old.hex(' ')}, "
            f"expected {site.device_token_length_check_bytes.hex(' ')} "
            "(token length validation)")
    _write(ctx, off,
           f"device_token_allow_empty:cmp@0x{site.device_token_length_check_vaddr:08x}",
           site.device_token_allow_empty_bytes)


def set_reported_firmware_version(ctx: PatchContext) -> None:
    """Set the firmware's runtime-reported version while preserving its NUL slot."""
    if ctx.elf is None or ctx.profile is None:
        raise PatchError("firmware-version: a supported ELF profile is required")
    vaddr = ctx.profile.reported_version_vaddr
    if vaddr is None:
        raise PatchError(f"firmware-version: no verified site for {ctx.profile.version}")
    old = ctx.profile.version.encode("ascii")
    new = PATCHED_FIRMWARE_VERSION.encode("ascii")
    if len(new) != len(old):
        raise PatchError(
            f"firmware-version: {PATCHED_FIRMWARE_VERSION!r} must fit the "
            f"{len(old)}-byte stock version slot for {ctx.profile.version}")
    off = _vaddr_to_offset(ctx.elf, vaddr)
    actual = bytes(ctx.data[off:off + len(old) + 1])
    expected = old + b"\x00"
    if actual != expected:
        raise PatchError(
            f"firmware-version: bytes at 0x{off:x} are {actual.hex(' ')}, "
            f"expected {expected.hex(' ')} (runtime version string)")
    _write(ctx, off, f"firmware_version:{ctx.profile.version}->{PATCHED_FIRMWARE_VERSION}", new)


SET_NETWORK_ID = 0x14             # command id routed to the set-network handler
SET_NETWORK_DEAD_ID = 0x12        # unused "sound" id that occupies the slot
SET_NETWORK_DISPATCH_LEN = 16     # command dispatch table entries, one byte each
SET_NETWORK_SLOT_INDEX = 4        # slot of the enable byte within the table


def enable_set_network(ctx: PatchContext) -> None:
    """Route the set-network command id to its existing handler by one table byte.

    Aborts unless the slot holds 0x12 and 0x14 is absent from the table.
    """
    if ctx.elf is None:
        ctx.report.warnings.append(
            "set-network: enable skipped under --app-only (needs ELF vaddr mapping)")
        return
    vaddr = ctx.profile.set_network_enable_vaddr
    if vaddr is None:
        ctx.report.warnings.append(
            f"set-network: enable unavailable for firmware {ctx.profile.version}; "
            "the command stays disabled")
        return
    off = _vaddr_to_offset(ctx.elf, vaddr)
    old = bytes(ctx.data[off:off + 1])
    if old != bytes([SET_NETWORK_DEAD_ID]):
        raise PatchError(f"set-network: byte at 0x{off:x} is {old.hex(' ')}, "
                         f"expected {SET_NETWORK_DEAD_ID:02x} (dead dispatch slot)")
    table = off - SET_NETWORK_SLOT_INDEX
    dispatch = bytes(ctx.data[table:table + SET_NETWORK_DISPATCH_LEN])
    if bytes([SET_NETWORK_ID]) in dispatch:
        raise PatchError(f"set-network: 0x{SET_NETWORK_ID:02x} already in dispatch table at 0x{table:x}")
    _write(ctx, off, f"enable_set_network:dispatch@0x{vaddr:08x}", bytes([SET_NETWORK_ID]))


def request_command_subscribe_qos1(ctx: PatchContext) -> None:
    """Request QoS 1 for the existing command/# subscription.

    The stock caller moves its zero topic-builder status into r2 (r5 on
    1.6.1). The subscribe wrapper serializes r2 as the QoS byte.
    Replace only that argument load with Thumb ``movs r2, #1``.
    """
    if ctx.elf is None or ctx.profile is None:
        raise PatchError("mqtt-subscribe-qos: a supported ELF profile is required")
    vaddr = ctx.profile.command_subscribe_qos_vaddr
    expected = ctx.profile.command_subscribe_qos_bytes
    if vaddr is None or not expected:
        raise PatchError(
            f"mqtt-subscribe-qos: no verified site for firmware {ctx.profile.version}")
    off = _vaddr_to_offset(ctx.elf, vaddr)
    old = bytes(ctx.data[off:off + len(expected)])
    if old != expected:
        raise PatchError(
            f"mqtt-subscribe-qos: bytes at 0x{off:x} are {old.hex(' ')}, "
            f"expected {expected.hex(' ')} (command subscription QoS argument)")
    _write(ctx, off, f"mqtt_command_subscribe_qos1@0x{vaddr:08x}",
           bytes.fromhex("0122"))


def harden_local_api(ctx: PatchContext) -> None:
    """Fix the settings-handler buffer leak and add free-heap to /air-data/latest.

    All stock bytes are verified before any write; a mismatch aborts the whole
    patch run. See LOCAL_API_* constants for the traced sites and cave design.
    """
    if ctx.elf is None:
        raise PatchError("local-api hardening requires a supported ELF")
    sites = [(LOCAL_API_AIRDATA_BRANCH_VADDR, LOCAL_API_AIRDATA_BRANCH_STOCK,
              LOCAL_API_AIRDATA_BRANCH_NEW, "airdata_heap_branch"),
             (LOCAL_API_LEAK_BRANCH_VADDR, LOCAL_API_LEAK_BRANCH_STOCK,
              LOCAL_API_LEAK_BRANCH_NEW, "settings_leak_branch"),
             (LOCAL_API_PAGE_LEN_VADDR, LOCAL_API_PAGE_LEN_STOCK,
              LOCAL_API_PAGE_LEN_NEW, "index_page_len")]
    offs = {}
    for vaddr, stock, _new, name in sites:
        off = _vaddr_to_offset(ctx.elf, vaddr)
        old = bytes(ctx.data[off:off + 4])
        if old != stock:
            raise PatchError(
                f"local_api:{name}: bytes at 0x{off:x} are {old.hex(' ')}, "
                f"expected {stock.hex(' ')}; refusing partial patch")
        offs[name] = off
    page_off = _vaddr_to_offset(ctx.elf, LOCAL_API_PAGE_VADDR)
    page = bytes(ctx.data[page_off:page_off + LOCAL_API_PAGE_LEN])
    if hashlib.sha256(page).hexdigest() != LOCAL_API_PAGE_STOCK_SHA256:
        raise PatchError(
            f"local_api:index_page: bytes at 0x{page_off:x} do not match the verified "
            "stock index page; refusing partial patch")
    collapsed = re.sub(rb"[ \t\r\n]{2,}", b" ", page)
    if len(collapsed) != LOCAL_API_PAGE_COLLAPSED_LEN or not collapsed.endswith(b"</html>"):
        raise PatchError(
            f"local_api:index_page: collapse produced {len(collapsed)} bytes, "
            f"expected {LOCAL_API_PAGE_COLLAPSED_LEN} ending in </html>")
    for vaddr, _stock, new, name in sites:
        _write(ctx, offs[name], f"local_api:{name}@0x{vaddr:08x}", new)
    _write(ctx, page_off, "local_api:index_page_collapse", collapsed)
    _write(ctx, page_off + LOCAL_API_PAGE_COLLAPSED_LEN, "local_api:caves",
           LOCAL_API_CAVE_BLOB)


DEFAULT_PORTS = {"https": 443, "mqtt": 1883}


def _validate_port(name: str, value: int) -> int:
    # bool is an int subclass, but accepting True as port 1 is surprising.
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise PatchError(f"--{name}-port must be an integer from 1 to 65535")
    return value


def _encode_movw_immediate(instruction: bytes, immediate: int) -> bytes:
    """Replace only the imm16 fields of a Thumb-2 MOVW, retaining opcode/Rd."""
    if len(instruction) != 4:
        raise PatchError("internal error: MOVW instruction must be four bytes")
    hw1 = int.from_bytes(instruction[:2], "little")
    hw2 = int.from_bytes(instruction[2:], "little")
    if (hw1 & 0xFBF0) != 0xF240 or (hw2 & 0x8000):
        raise PatchError(f"expected Thumb-2 MOVW, found {instruction.hex(' ')}")
    i = (immediate >> 11) & 1
    imm4 = (immediate >> 12) & 0xF
    imm3 = (immediate >> 8) & 0x7
    imm8 = immediate & 0xFF
    hw1 = (hw1 & ~0x040F) | (i << 10) | imm4
    hw2 = (hw2 & ~0x70FF) | (imm3 << 12) | imm8
    return hw1.to_bytes(2, "little") + hw2.to_bytes(2, "little")


def repoint_ports(ctx: PatchContext) -> None:
    """Repoint installed firmware endpoints at the local HTTPS/MQTT ports."""
    requested = {
        "https": ctx.https_port,
        "mqtt": ctx.mqtt_port,
    }
    if ctx.elf is None or ctx.profile is None:
        raise PatchError("custom port patching requires a supported ELF")
    available = {site.service for site in ctx.profile.port_sites}
    missing = [name for name, port in requested.items()
               if port != DEFAULT_PORTS[name] and name not in available]
    if missing:
        raise PatchError("no verified firmware patch sites for nondefault port(s): " +
                         ", ".join(missing))
    for site in ctx.profile.port_sites:
        if site.service not in requested:
            raise PatchError(f"unsupported port service in profile: {site.service}")
        port = requested[site.service]
        if port == site.stock_port:
            continue
        off = _vaddr_to_offset(ctx.elf, site.vaddr)
        old = bytes(ctx.data[off:off + 4])
        if old != site.expected:
            raise PatchError(
                f"ports:{site.service}:{site.endpoint}: bytes at 0x{off:x} are "
                f"{old.hex(' ')}, expected {site.expected.hex(' ')}; refusing partial patch")
        new = _encode_movw_immediate(old, port)
        _write(ctx, off, f"ports:{site.service}:{site.endpoint}", new)
    if ctx.https_port != DEFAULT_PORTS["https"]:
        ctx.report.warnings.append(
            "ports:https: registration live-connect port is runtime-derived and has no "
            "verified static patch site; registration may still use its runtime port")


TARGETS: list[Target] = [repoint_ota_hostname, repoint_hosts, repoint_sound_asset_urls,
                         repoint_http_header_hosts,
                         repoint_wildcard_tls_peer_names,
                         disable_cert_verify, enable_sensor_server,
                         repoint_fallback_ips, repoint_diagnostic_ips, respect_dhcp_dns,
                         prevent_disconnect_reboot, allow_empty_device_token, repoint_ports,
                         enable_set_network, request_command_subscribe_qos1,
                         harden_local_api,
                         set_reported_firmware_version]


def _validate_server(server: str) -> bytes:
    try:
        raw = server.encode("ascii")
    except UnicodeEncodeError:
        raise PatchError("--server must be ASCII")
    if not raw or any(c <= 0x20 or c == 0x7F for c in raw):
        raise PatchError("--server must be a non-empty host or IP with no whitespace")
    return raw


def patch(in_path: str, out_path: str, server: str,
          keep_cert: bool = False, app_only: bool = False,
          https_port: int = 443, mqtt_port: int = 1883,
          mqtt_reboot_timeout: int | None = None) -> PatchReport:
    """Write the patched image to out_path and return what changed."""
    https_port = _validate_port("https", https_port)
    mqtt_port = _validate_port("mqtt", mqtt_port)
    if mqtt_reboot_timeout is not None and mqtt_reboot_timeout <= 0:
        raise PatchError("mqtt_reboot_timeout must be a positive number of seconds (None disables reboot)")
    if app_only:
        raise PatchError("--app-only raw images are unsupported; a verified ELF is required")
    with open(in_path, "rb") as f:
        raw = f.read()
    server_bytes = _validate_server(server)
    stock_sha256 = hashlib.sha256(raw).hexdigest()
    report = PatchReport(size_before=len(raw), stock_sha256=stock_sha256)

    elf, app_start, profile = None, 0, None
    if not app_only:
        if raw[:4] != b"\x7fELF":
            raise PatchError("input is not an ELF; raw app images are unsupported")
        profile = FIRMWARE_PROFILES.get(stock_sha256)
        if profile is None:
            raise PatchError(f"unsupported stock firmware SHA-256 {stock_sha256}; "
                             "expected a verified, unmodified 1.6.1 ELF")
        report.firmware_version = PATCHED_FIRMWARE_VERSION
        report.stock_firmware_version = profile.version
        from elftools.elf.elffile import ELFFile  # pyelftools, needed only for ELF input
        elf = ELFFile(io.BytesIO(raw))
        app_start = _vaddr_to_offset(elf, APP_BASE_VADDR)

    ctx = PatchContext(bytearray(raw), server_bytes, elf, app_start, keep_cert, report, profile,
                       https_port, mqtt_port, mqtt_reboot_timeout)
    for target in TARGETS:
        target(ctx)

    out = bytes(ctx.data)
    if len(out) != len(raw):
        raise PatchError("internal error: output size changed")
    with open(out_path, "wb") as f:
        f.write(out)
    report.size_after = len(out)
    report.md5_hex = hashlib.md5(out).hexdigest()
    return report


def _show(b: bytes) -> str:
    if b and all(32 <= c < 127 or c == 0 for c in b):
        return b.decode("ascii").replace("\x00", ".")
    return b.hex(" ")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Repoint an Awair Element image at a local server.")
    ap.add_argument("--in", dest="in_path", required=True, help="stock .elf (or raw app .bin)")
    ap.add_argument("--out", dest="out_path", required=True, help="patched output image")
    ap.add_argument("--server", required=True, help="host or IP that replaces the *.awair.is hosts")
    ap.add_argument("--keep-cert", action="store_true", help="keep TLS certificate verification")
    ap.add_argument("--https-port", type=int, default=443, help="HTTPS port (default: 443)")
    ap.add_argument("--mqtt-port", type=int, default=1883, help="MQTT port (default: 1883)")
    ap.add_argument("--mqtt-reboot-timeout", type=int, default=None, metavar="SECONDS",
                    help="reboot after SECONDS of continuous MQTT disconnect to recover the stuck "
                         "WICED MQTT client; omit to never reboot")
    ap.add_argument("--app-only", action="store_true",
                    help="unsupported: raw app images cannot be safely patched without an ELF")
    args = ap.parse_args(argv)

    try:
        report = patch(args.in_path, args.out_path, args.server,
                       keep_cert=args.keep_cert, app_only=args.app_only,
                       https_port=args.https_port, mqtt_port=args.mqtt_port,
                       mqtt_reboot_timeout=args.mqtt_reboot_timeout,
                       )
    except PatchError as e:
        print(f"ABORT: {e}", file=sys.stderr)
        return 1

    print(f"firmware: {report.firmware_version} (stock: {report.stock_firmware_version}; "
          f"stock sha256: {report.stock_sha256})")
    print(f"{'offset':<10} {'field':<28} {'old':<22} new")
    for c in report.changes:
        print(f"0x{c['offset']:<8x} {c['field']:<28} {_show(c['old']):<22} {_show(c['new'])}")
    for w in report.warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    same = "unchanged" if report.size_after == report.size_before else "CHANGED"
    print(f"size: {report.size_before} -> {report.size_after} ({same})")
    print(f"md5: {report.md5_hex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
