# Frozen interfaces — Awair local stack

These interface contracts keep names and behavior consistent across modules. Items marked
`[FROM P1]` are derived from protocol discovery and remain subject to the notes below.

## 1. patch_firmware.py — CLI contract (FROZEN, build against this now)

```
patch_firmware.py --in <stock.elf|stock.bin> --out <custom.bin>
                  --server <host-or-ip>
                  [--keep-cert]      # skip the cert-verify-disable patch
                  [--app-only]       # input is raw app .bin, not ELF
```
- Library entry: `patch(in_path, out_path, server, keep_cert=False, app_only=False) -> PatchReport`
- `PatchReport`: list of `{offset:int, field:str, old:bytes, new:bytes}` + `size_before`, `size_after` (must be equal), `md5_hex` of output.
- Behavior: in-place byte rewrite only. Host strings null-terminated, length <= original. File size unchanged, all offsets unchanged. NOP the single CA-load `bl` unless `--keep-cert`. Never touch bootloader region (< 0x0800c190 app base; ELF app .text at 0x0800c190).
- CLI prints the PatchReport as a human-readable offset table to stdout.
- CA-load NOP (P1 CONFIRMED): NOP the BL at vaddr 0x80115dc. Bytes `15 f0 54 f9` -> `00 bf 00 bf`
  (two Thumb NOPs). Patcher MUST resolve vaddr->file offset via ELF segment mapping (pyelftools /
  binja), NOT assume 0x115dc. Verify the 4 bytes at that offset are `15 f0 54 f9` before writing; abort if not.
  Effect: TLS verify mode 0, chain+hostname check skipped, self-signed cert w/ matching key accepted
  (both client connect and server accept). Caveat: assumes data_2000f2c4 is BSS-zeroed at boot (standard, low risk).
- Host repoint table (P1 CONFIRMED). Replace each host string in place, null-terminated, zero-fill
  to original length. Lengths: ota.awair.is(12), messaging.awair.is(18), timeserver.awair.is(19),
  internal.awair.is(17), iot.awair.is(12), pool.ntp.org(12).
  FIT RULE: max replacement = original length.
  12-character host slots accept replacement strings no longer than 12 characters.
  - CRITICAL hosts timeserver(19)/messaging(18): always fit an IPv4; ABORT if they don't.
  - Non-critical ota(12)/iot(12)/ntp(12): if server string too long, WARN and skip (ota is also set via
    console set_factory_ota into DCT 0x1b; iot 404s harmlessly; ntp unused). Do not abort on these.
- sensor_server-enable patch (P1 CONFIRMED, bytes PENDING follow-up). The local HTTP API HA reads is
  gated by DCT 0x1d (`sensor_server_enable`, u8 @ DCT off 0x2c8), DEFAULT 0 = API OFF. No console setter.
  Patch the boot check at ~vaddr 0x80116ec (in sub_8011448) so the listener (sub_8013b04) ALWAYS registers
  regardless of DCT. One-branch change; exact bytes being derived now. Without this, HA has no local API.
  Make this a 3rd entry in the patcher's extensible patch-target list.

## 2. Server handlers registry (FROZEN signature)

```python
# registry: maps a trigger to one handler; each handler lives in its own file.
Request  = namedtuple("Request", "transport host port method path headers body query client_addr")
Response = namedtuple("Response", "status headers body")   # HTTP; or protocol-specific dict
# Each handler module exports:  def handle(request: Request) -> Response
# Registration key: (transport, host_or_port, method, path_or_topic)
#   transport in {"http","ntp","mqtt","tcp"}
```
### Transport / port model

Device repoints ALL hosts to our server IP, so one server answers all. Listeners:
- TLS HTTPS :8443 by default — time + normal/non-factory OTA + iot + internal (self-signed cert; device verify is NOPed so any cert passes).
                       Routes: `GET /v1.1/time` (REQUIRED, see §7), public legacy `GET /firmwares/default`,
                       public `GET /v2/devices/<model>/<id>/upgrade`, and `POST /v1/register-device`.
- Factory/bootstrap HTTP :8080 — temporary UART-flasher listener; Docker does not expose :8080.
- MQTT :1883 by default — factory mode uses plain TCP; normal mode uses TLS. The broker handles both on one port.
- NTP: DROPPED. pool.ntp.org has zero code refs; HTTPS /v1.1/time is the only live clock path.

Handler/module files (disjoint ownership — see §11 for who builds what):
- HTTPS handlers: public `/firmwares/default` migration image, public `/v2/devices/<model>/<id>/upgrade` version-check/image, public read-only `/bootstrap/firmware`, `/v1.1/time` (§7), iot 404, internal 200/404
- MQTT broker (§9, §10)
  (connection.py DROPPED — P1: periodic monitor probes NO endpoint; it only checks the MQTT-connected
   RAM byte. connection_test is BLE on-demand with hard-coded IPs, not steady-state. See §10.)

## 3. Config schema (FROZEN env var names)

```
AWAIR_SERVER_IP      # the LAN IP/host the device is repointed to (required)
AWAIR_BIND_ADDR      # server bind address
AWAIR_TLS_PORT       # default 8443 (self-signed; time, normal firmware OTA, iot 404, internal 200/404)
AWAIR_MQTT_PORT      # default 1883 (plain factory MQTT and TLS normal-mode MQTT; one listener)
AWAIR_MQTT_MODE      # bundled (default: minimal dead-end broker) | external (TCP-relay to a real broker)
AWAIR_MQTT_UPSTREAM  # host:port of the configured upstream broker; required iff MODE=external
AWAIR_TLS_CERT       # default /state/server.crt (self-signed CN=*.awair.is, auto-generated at startup)
AWAIR_TLS_KEY        # default /state/server.key
# NTP var REMOVED (responder dropped).
AWAIR_IMAGE_PATH     # served patched image, default /state/custom.bin
AWAIR_STOCK_PATH     # bundled stock 1.6.1, default /app/stock/awair-element-1.6.1.elf
AWAIR_STATE_PATH     # cache dir, default /state
AWAIR_LOG_LEVEL      # default info
AWAIR_ADMIN_PORT     # default 8081 (authenticated admin UI)
AWAIR_ADMIN_KEY      # protects admin UI only; image and bootstrap downloads are public
```
Cache file `/state/served.json`: `{"server_ip": "...", "md5": "...", "patched_at": "..."}`.
Re-patch trigger: `AWAIR_SERVER_IP` != cached `server_ip`.

## 7. Time HTTP response (P1 CONFIRMED)

Body is flat JSON; the `%d;%d` was the failure log, not the body parser. Parser
finds first `{`, first `}` after it, NUL-terminates, does key lookup:
- `utc_in_seconds` (unsigned, base10, unquoted) — the clock; missing -> 0
- `utc_offset_in_seconds` (signed; caller /60 for minutes); missing -> keeps old
- `dst_offset_in_minutes` (signed); missing -> 0
- `dst_on`, `dst_off` (strings, <=32B); DST path runs only if both first bytes nonzero — send `""` to skip

Server MUST: status line starts `HTTP/1.1 200`; TOTAL response (headers+body) < 1024 bytes
(device reads into a 1024B buffer, drops the rest; Content-Length ignored); no `{`/`}` in
headers; no nested braces; `Connection: close`; numbers UNQUOTED (a quoted number parses as 0 -> clock=1970).
Example body:
`{"utc_in_seconds":946684800,"utc_offset_in_seconds":0,"dst_offset_in_minutes":0,"dst_on":"","dst_off":""}`

This is a synthetic example for 2000-01-01 00:00:00 UTC; it does not represent a captured device clock or timezone.

Analysis note: decompiled/ does NOT cover every function; strings.json is a PARTIAL
dump. Use disassembly.txt + literal-pool resolution / binja when a function or string is absent.

## 13. BLE provisioning protocol (P1, static-analysis; NEEDS HW sniff) — Phase 2

Entry: factory reset sets a mode byte (RAM 0x200014b0) -> boot logs "Enter Bluetooth Mode" -> GATT provisioning.
GATT service 2f2dfff0-2e85-649d-3545-3586428f5da3:
- char f5 (handle 0x34, write): JSON command channel.
- char f4 (handle 0x31, notify+write; CCCD 0x32): JSON replies. App enables notify by writing 0x0001 to 0x32.
9-command table (JSON objects written to 0x34):
- WiFi: top-level {"SSID","password","security"} -> joins via 0x8020bb0 (persist unverified). No JSON ack (event bits only).
- set_mqtt_token: {"mqtt_token"} -> DCT 5. Reply {"success":...}
- sensor_server: {"enable":true|false} -> DCT 0x1d (local API). Reply {"success":...}
- set_country: {"country_code"} (reboot). device_register, connection_test, tutorial, get_fw_version, wifi_setup (role unresolved).
CAPABILITY MATRIX over BLE unpatched: wifi YES, token YES, local-API YES, SERVER URL **NO**.
  factory_ota_hostname / factory_mqtt_hostname setters live only in the UART/sysctrl dispatcher 0x80196bc; BLE never reaches them.
=> Phase-2 firmware patch: expose a BLE command that calls the factory-host setters (the one thing BLE can't do).
RISK: a BLE connection-down with a length flag can log "factory reset and reboot" (gated on RAM 0x20004f3e) — confirm on HW
  that an app disconnect won't wipe the device. Also confirm wifi-join persistence + the full GATT table via a live sniff.
Refs: decompiled/0801db08.c (parser), 0801d2e0.c (GATT), 0801e144 (BLE init); ELF tables 0x806bdb8, 0x806b660.

## 12. MQTT device-control command payloads (P1 CONFIRMED) — for admin controls

Envelope/topic: `device/<model>/<id>/command/<name>`; Binary Ninja confirms the format builder and literal `command` segment. The live subscribed value still needs hardware confirmation.
Delivery requires a ROUTING broker (track SUBSCRIBE, forward matching PUBLISH). Inner payloads:
- led: `{"mode":"manual|auto|sleep","brightness":<int 0-100>}` (brightness -> trunc(b*255/100); >100 not clamped)
- display: `{"mode":"score|clock|temp|humid|co2|voc|pm25","temp_unit":"c|f","clock_mode":"12hr|24hr","default_mode":"on|off"}`
    (only 7 modes reach the write path; omit mode to change only settings; text/device_id/etc. likely rejected — confirm on HW)
- setTimezone: `{"timezone":"<=30 chars","utc_offset":<signed int, seconds assumed>}` (DCT 6/7; triggers time sync)
- sysctrl: `{"command":"reboot|voc-cal-reset|factory-reset|time-sync|rsync"}` (reboot/factory-reset have 3s delay)
- ota-upgrade: `{"desired_version":"force"}` to schedule a forced update. A different version string schedules the normal version-check flow; matching the installed version is ignored. The field does not select the image.
- preference: `{"preference":"general|productivity|sleep|allergy|baby"}`
- score-formula: `{"rule":"linear|pollution-emphasized"}`
- connection-monitor: `{"enable":true|false}`
- sensor-server: `{"enable":true|false,"disable_mdns":true|false}`  (enable=local API on; we also patch it on)
Confidence high including OTA command parsing, except display modes / utc_offset unit / mdns polarity. OTA transport and post-reboot state still need on-HW confirmation.

## 11. Device name (P1 CONFIRMED) — server-side map, no firmware change

No on-device name field exists and no console command sets one. The device self-identifies by a DECIMAL
"Device ID" (DCT) that appears in BOTH the OTA URL `GET /v2/devices/awair-element/<id>/upgrade` and the MQTT
topic `device/awair-element/<id>/...` (<identifier redacted>, base-10). Model string from product code (0x66->awair-element).
DECISION: server keeps an id->name map (admin UI manages it). Server reads <id> from the upgrade URL / MQTT
topic and labels the device. No flasher --name step, no firmware patch. Local API JSON has no name key either.

## 10. Connection monitor (P1 CONFIRMED) — why MQTT is MANDATORY

Periodic "Connection Monitor" task (fn 0x801c680) contacts NO server. It reads the MQTT-connected
RAM byte (0x20002868). Stock failure handling increments its bounded counter (0..254), sleeps
30s between retries, then can reset after repeated failures. The current patcher bypasses the
empty-token startup guard and changes this failure threshold to retry every 30s instead of taking
the automatic ~90s reset path. Intentional reboot commands and OTA reboot behavior are unchanged.
MQTT remains needed for telemetry and targeted admin commands; connection retry behavior still
needs hardware confirmation.
Check cadence: 60s (or 2h when a config byte is set; mapping to connection_monitor_enabled unconfirmed).

connection_test (fn 0x801df80) is a BLE on-demand command probing HARD-CODED IPs
(mqtts 192.0.2.2:8883, https-ota 192.0.2.88:443, https-time 192.0.2.244:443) — a TLS
handshake only, no app data. NOT hostname-based, so firmware patching can't redirect it; only
LAN-level IP routing could. Not needed for UART-based steady-state setup. Noted as a limitation.

## 9. MQTT keepalive broker (P1 CONFIRMED)

KEY INSIGHT: factory mode (config item 11 = tmode flag) makes MQTT use the factory MQTT host
(DCT 0x1a, set via set_factory_mqtt) over plain TCP. Normal mode uses TLS. The patcher rewrites
normal-mode MQTTS port 8883 to configured `AWAIR_MQTT_PORT` (default 1883); factory plain MQTT
uses the same configured port. The listener handles both transports on that port.

Minimal broker (all the device needs — HA carries data, not this):
- MQTT protocol level 4 (3.1.1), keepalive 60s.
- Accept CONNECT (username "device/awair-element/<id>/event/network", password literal
  `{"connected":false}`, client id "device-<model>-<id>", will-topic present, no will msg) — do NOT validate.
- Reply CONNACK bytes `20 02 00 00` (accepted).
- Reply to PINGREQ `C0 00` with PINGRESP `D0 00` within keepalive.
- Accept PUBLISH/SUBSCRIBE and ack (SUBACK) but discard payloads.
Server port default -> `AWAIR_MQTT_PORT=1883` (factory plain and normal TLS paths). Factory OTA is plain HTTP :8080; normal OTA uses HTTPS on `AWAIR_TLS_PORT`.

MODES (`AWAIR_MQTT_MODE`):
- `bundled` (default): minimal dead-end broker as above. Keeps device alive; telemetry discarded
  (HA reads the device's local HTTP API instead — see §local-api). Zero user config.
- `external`: run a transparent TCP relay from our 1883 to `AWAIR_MQTT_UPSTREAM` (configured upstream broker,
  e.g. Home Assistant's Mosquitto). Device always points at our docker IP (set once at flash), so the
  user can swap brokers without re-flashing. Device publishes its NATIVE schema (topic `device/<type>/<id>/...`,
  payload example: report_time, firmware_version, mac_address, wifi_rssi, utc_time_sec, voc_fs, ...).
  Not HA-discovery-native; user maps it their side. Factory path is plain MQTT without auth; normal mode uses TLS.
mqtt_broker.serve(bind, port, log, mode="bundled", upstream=None)  # frozen signature; blocking; run in a thread

## 8. set_wlan console syntax (P1 CONFIRMED)

`set_wlan <ssid> <security> <key>` — security token is case-sensitive strcmp, 9-token table.
The guessed token `wpa2_aes` is not accepted and may be silently ignored.
Example: `set_wlan ExampleSSID WPA2-AES-PSK example-passphrase` (quote SSIDs containing spaces).
Accepted tokens: None, WEP-PSK, WEP-SHARED, WPA-TKIP-PSK, WPA-AES-PSK, WPA-MIXED-PSK,
WPA2-AES-PSK, WPA2-TKIP-PSK, WPA2-MIXED-PSK (long forms with spaces also accepted).
Passphrase 8-63 chars. Unconfirmed: whether it persists without reboot. -> flash_over_uart.py must use `WPA2-AES-PSK`.

## 4. Content-MD5 computation (FROZEN)

`Content-MD5` header = base64(md5_digest(image_bytes))  -- confirm device expects
base64 vs hex `[FROM P1 / 0801ca04.c already says MD5 compare]`; default base64 per HTTP spec,
fallback hex if discovery says raw hex. Served bytes == exact patched image bytes.

## 5. Docker layout (FROZEN)

- Image bundles `patch_firmware.py` + `server/` + stock ELF under `/app`.
- Entrypoint: read env -> compare to `/state/served.json` -> (re)patch if changed -> start HTTPS+MQTT listeners.
- `docker-compose.yml`: one service, `AWAIR_SERVER_IP` env, named volume -> `/state`, host networking or explicit TLS/MQTT port maps (`AWAIR_TLS_PORT` 8443/tcp and `AWAIR_MQTT_PORT` 1883/tcp by default), plus admin :8081. Docker does not expose :8080; the UART flasher temporarily binds local HTTP :8080.

## 6. Targeted admin OTA (implemented behavior)

The stock MQTT command table has `ota-upgrade`. Its exact topic shape is built as
`device/<model>/<decimal-id>/command/<name>`; the admin target topic is
`device/awair-element/<id>/command/ota-upgrade`. Payload `{"desired_version":"force"}` schedules
the OTA worker. Factory mode uses plain HTTP :8080; normal mode uses the public HTTPS version-check
route. The value
`force` is a trigger; it does not select a firmware version.

The admin UI requires `AWAIR_ADMIN_KEY` and runs on `AWAIR_ADMIN_PORT` (default 8081). The
read-only `/bootstrap/firmware` artifact fetch is public and requires no key. An update
POST targets one numeric device ID. It requires bundled MQTT mode, an online device, and a matching
command subscription. Firmware downloads themselves are public, repeatable, and do not use
IP/device/MD5 permits. The external MQTT relay mode does not support targeted admin updates.
Publishing the command does not confirm download or installation; post-reboot device state must be
checked on hardware.
