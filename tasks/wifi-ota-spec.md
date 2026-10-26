# Frozen spec v2 — Wi-Fi change via MQTT set-network (code cave SCRAPPED)

The code-cave/boot-hook approach is unnecessary. The firmware already
has a full `set-network` MQTT command (cache -> apply -> poll -> revert); it is only disabled
by one dispatch-table byte. We enable it with a 1-byte patch, then change Wi-Fi over MQTT.

## Device facts (verified from the 1.6.1 ELF)
- Command dispatch table @ file 0x61b9c (16 bytes): `0a 0b 0c 0d 12 13 0e 0f 10 15 16 11 17 18 19 1a`.
  Index 4 (file 0x61ba0) = 0x12 (a dead "sound" slot, no handler). `0x14` ("set-network") is absent,
  so the handler is unreachable. VERIFIED: byte@0x61ba0==0x12, 0x14 count==0, 0x12 count==1.
- The fix: flip file 0x61ba0 from 0x12 to 0x14. This routes topic segment "set-network" to its
  existing handler. One byte, inside .text/LOAD0 (definitely loaded) — no cave, no segment, no hook.
- set-network handler: parses JSON (case-sensitive keys) SSID, password, security, fallback.
  security must be an exact token from the 9 below. fallback=true enables the firmware's own
  revert (caches slot 0, applies, polls ~39x1s on IP-up flag, writes old creds back on timeout).
- Device subscribes to the wildcard `device/awair-element/<id>/command/#`, so set-network is
  delivered the same as ota-upgrade; the table lookup is the only gate.
- Security tokens: None, WEP-PSK, WEP-SHARED, WPA-TKIP-PSK, WPA-AES-PSK, WPA-MIXED-PSK,
  WPA2-AES-PSK, WPA2-TKIP-PSK, WPA2-MIXED-PSK. No WPA3.

## FROZEN command interface (both units build to this)
- Command name (4th topic segment): `set-network`
- Topic: `device/awair-element/<id>/command/set-network` (built by existing _send_command)
- Payload JSON keys EXACTLY: `{"SSID": <str>, "password": <str>, "security": <token>, "fallback": true}`
  - fallback is always boolean true (safety; firmware reverts on failure).
  - For security "None", password may be empty.

## Unit A' — patcher (owns patch_firmware.py + tests/test_firmware_image.py)
- Add a NEW standard target "enable set-network command" (default ON for every image, like the
  other targets; no new patch() kwargs). In-place 1-byte write, size/offsets unchanged.
- 1.6.1 profile: file offset 0x61ba0. Precondition: byte == 0x12; abort if not. Write 0x14.
  Also assert 0x14 not already present in the 16-byte table @0x61b9c before writing.
- 1.4.1 profile: offset NOT confirmed in this analysis. Do NOT patch 1.4.1; emit a warning that
  set-network enable is unavailable for 1.4.1. (1.6.1 is the served/default image.)
- Add the change to PatchReport.changes. Keep ALL existing targets and behavior unchanged;
  size_after must still equal size_before.
- Tests: with the real 1.6.1 ELF (skip if absent), assert the byte flips 0x12->0x14, the rest of
  the table is untouched, size unchanged, and a double-run / wrong-byte aborts. Add pyelftools to
  requirements.txt (currently only in Dockerfile — latent bug).

## Unit B' — server + UI (owns server/admin.py, server/admin.js, server/http_plain.py + their tests)
REMOVE the scrapped one-shot-image machinery:
- Revert server/http_plain.py to its committed state (drop image_path/arm, take_armed_image,
  _armed_upgrade, remove_temp_image). `git checkout HEAD -- server/http_plain.py`.
- In admin.py drop _build_wifi_image and the patch()/arm imports; the wifi path no longer builds
  or serves an image.

ADD the MQTT path:
1. Per-device: on the device manage page keep the Wi-Fi form (SSID, passphrase type=password,
   security <select> of the 9 tokens, default WPA2-AES-PSK). Two-step POST (confirm then send).
   On confirm, publish the set-network command via the existing _send_command / command-send path:
   payload {"SSID":ssid,"password":key,"security":security,"fallback":True}. Reuse the existing
   command blocker (device must be online + subscribed to command/#); surface the block reason.
   Validate: ssid non-empty and <=31 chars; security in the 9 tokens; password <=63; for a WPA/WPA2
   token 8<=len(password)<=63; for None password may be empty. Never log the passphrase.
2. Bulk "Update all device Wi-Fi": an EXPANDABLE section (collapsed by default) on the dashboard
   with one target SSID/passphrase/security. On submit (with a confirm step), publish set-network to
   every currently-online device. FILTER: if per-device current SSID telemetry exists, skip devices
   already on the target SSID (the "connected to a different wifi" case); if current SSID is not
   known, target all online devices and say so in the UI. Report per-device sent/skipped/blocked.
   First check what Wi-Fi telemetry is actually stored per device (devices.json / MQTT status) and
   use it for the filter; if none, note it.
3. Change the dashboard note: Wi-Fi is now changeable remotely (per device on Manage, or bulk here),
   on firmware updated by this stack; UART remains the recovery path.

NOTE for UI copy: set-network only works on devices already running firmware patched by this stack
(the 1-byte enable). On un-updated firmware the command is silently dropped. State this near the form.

## Tests / verification
- Run the project test suite in an environment with pytest and pyelftools installed; keep capture data in ignored local storage.
- B' tests: per-device publish sends the exact topic+payload to the right device; bad input ->400,
  no publish; offline/unsubscribed device -> blocked; bulk sends to all online, skips same-SSID when
  known, and reports results. Remove the ArmedWifiImageTests.
- Hardware validation: use a designated validation device. Expected failure behavior is a revert or unchanged configuration.
