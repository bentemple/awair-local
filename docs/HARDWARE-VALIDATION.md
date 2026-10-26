# Hardware validation checklist (designated validation device)

Everything below is derived from **static analysis** of firmware 1.4.1. It must be
confirmed on the **validation device** before trusting it, and before anything touches the
other devices. Order matters: do Phase 1 first (the device must stay up),
then Phase 2 (BLE provisioning).

## Phase 1 — local stack (the device lives off the Docker server)

1. **MQTT keepalive stops the reboot loop.** Point the device at the server, let it run
   through a full Connection Monitor cycle (~minutes). Confirm it does NOT reset. This is
   the core fix — no broker = reset on the 3rd failed check.
2. **Cert-verify patch.** Device completes TLS to our self-signed cert on :443 (time) with
   no CA. If it fails the handshake, the NOP at 0x95dc didn't take effect as modeled.
3. **Time endpoint.** `GET /v1.1/time` sets the clock. Confirm: total response <1024 B is
   accepted, the `utc_offset_in_seconds` unit is right, and the timezone string format.
4. **OTA pull + loop guard.** Armed → device pulls `/firmwares/default` once and installs;
   next hourly check gets 204 and it does NOT re-flash. Confirm `Content-MD5` is accepted as
   **base64** (vs hex), and that `X-CURR-VER` omitted still downloads.
5. **Device reboots into the new image** after a successful pull (post-install path unread).
6. **Local API on.** `sensor_server_enable` NOP (0x96ec) makes the device serve
   `GET /air-data/latest` etc. on :80 so Home Assistant can read it.
7. **set_wlan token.** `WPA2-AES-PSK` is accepted and the join persists.

## Phase 2 — BLE provisioning (replaces UART)

Run the Android app's **Diagnostics** (GATT dump) first.

8. **Factory reset → BLE advertises.** Confirm the GATT table matches: service
   `2f2dfff0-…`, command char `…fff5` (write), reply char `…fff4` (notify) + CCCD `2902`.
9. **Provisioning writes work.** Send wifi `{"SSID","password","security"}`, watch the
   reply char; confirm the join and that creds persist.
10. **Fallback-IP patch.** With factory-host DCT empty, confirm the device contacts **our
    server IP** (the patched fallback), i.e. DNS of an empty host fails and the fallback
    fires. If it instead hangs or goes elsewhere, the fallback-IP approach needs rework.
11. **BLE gate.** After provisioning + reboot (creds stored) → **no BLE advertising**.
    After a factory reset → BLE advertises again.
12. **Disconnect safety.** Confirm an app disconnect does NOT trigger the
    "factory reset and reboot" path (RAM flag 0x20004f3e). Test before relying on the app.
13. **JSON `/` escaping.** If an SSID/password contains `/`, confirm the device accepts the
    `\/`-escaped JSON the Android encoder produces (else switch to a custom serializer).

## Phase 2 (optional, only if building flexible set-any-server-over-BLE)

14. **set_mqtt_token repurpose** writes the host DCT field(s) from a BLE command, and the
    device then reaches that server. (Not yet built; see tasks/todo.md.)

## MQTT device-control commands (if the admin control panel is built)

15. Exact subscribed command topic string (read "Subscribing MQTT: %s" on the device).
16. `display` command accepted modes; `setTimezone` utc_offset unit; `sensor-server`
    `disable_mdns` polarity; `connection-monitor` cadence mapping.
