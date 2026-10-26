# Awair Element validation runbook

Ordered steps to validate the local stack on the **designated validation device**, using stock Awair Element
firmware 1.6.1. Do not use production hardware for validation. Pair this with `docs/HARDWARE-VALIDATION.md`.
Use this procedure with a compatible device and verify hardware-dependent behavior using the checklist.

## Fill these in

| Placeholder | Meaning | Example |
|---|---|---|
| `SERVER_IP` | Reachable address of the machine running Docker and the flasher | `SERVER_IP` |
| `PORT` | USB-UART serial device to the sensor (115200 8N1, no password) | `/dev/ttyUSB0` |
| `SSID` / `PSK` | the wifi the validation device should join | — |
| `DEVICE_IP` | the validation device's current local-API IP (to read `/air-data`) | a documentation-only example address |

Non-factory OTA's original `ota.awair.is` slot is only 12 bytes; for longer addresses, the
patcher redirects the OTA hostname pointer to the already-repointed `timeserver.awair.is` slot,
which holds 18 hostname bytes plus a NUL terminator. The critical host slots fit full IPv4
addresses, including 13- to 15-character values. The old OTA slot is set to `192.0.2.2` as a
guard. This enables local normal-OTA routing through the public HTTPS upgrade endpoint. Raw app
images cannot use the relocation and fail closed for addresses over 12 bytes.

## 1. Check the patched 2.1.3 image settings

The default stock input is Awair firmware 1.6.1; the image served to devices
reports patched release 2.1.3. The served metadata preserves both values.

```sh
python3 patch_firmware.py \
  --in captures/firmware/by-version/awair-element-1.6.1.elf \
  --out /tmp/custom.bin --server SERVER_IP \
  --https-port 8443 --mqtt-port 1883
```
Use the same values as the server's `AWAIR_TLS_PORT` and `AWAIR_MQTT_PORT`. The example uses
the defaults: normal OTA and time use TLS on 8443; factory OTA remains plain HTTP on 8080.
Factory MQTT is plain TCP and normal-mode MQTT uses TLS, both on configured port 1883. The
patcher rewrites normal MQTTS 8883 to that configured port. The bootstrap flasher downloads
the Docker server's current patched image over public HTTPS without requiring certificate setup,
then serves those bytes over temporary plain HTTP :8080 to stock firmware. Set the bootstrap CA
option to verify a custom server certificate. Docker has no plain HTTP listener.
Factory-mode `ota_app` uses HTTP :8080; normal OTA uses TLS.
The local patch command is an optional sanity check only. The default flash command does not
build locally: it downloads the image from Docker, which verifies `served.json` against the
image bytes, firmware version, target host and configured ports before returning it. The
response carries the length, Content-MD5 and SHA-256 for the flasher to verify. The `.ota.elf`
file is a different image variant and is unsupported.

The DHCP DNS patch removes the app's forced registration of `8.8.8.8`; the DHCP client
continues to register the first DNS address received in DHCP option 6. Static-IP configuration
is unchanged. This patch has not yet been validated on hardware.

## 2. Start the server

```sh
echo "AWAIR_SERVER_IP=SERVER_IP" > .env
echo "AWAIR_ADMIN_KEY=<pick-a-key>" >> .env      # enables authenticated admin UI
docker compose up -d --build     # build and start; use logs to watch startup
```
The Docker service publishes TLS (`AWAIR_TLS_PORT`, default 8443) and MQTT
(`AWAIR_MQTT_PORT`, default 1883). Those values are compiled into the firmware and changing
one rebuilds the image cache. The bootstrap flasher downloads the artifact from the public HTTPS
`/bootstrap/firmware` endpoint, then transfers it to stock firmware from its temporary HTTP :8080
listener. It does not depend on a Docker HTTP listener. `AWAIR_ADMIN_KEY` protects the admin UI
only; bootstrap and firmware image downloads are public.

Watch startup logs for patched and stock firmware versions and stock/output hashes, followed by the configured
listeners. The default stock input is 1.6.1 and the patched release is 2.1.3. The patch cache identity includes stock SHA-256, patcher
SHA-256, server IP, and both ports; output SHA-256 and MD5 are checked before serving.
The old cache volume can be reused; it is rebuilt automatically when its identity differs.

## 3. Flash the validation device over UART

The default flash command downloads the patched 2.1.3 image (built from stock
1.6.1) from Docker over public HTTPS without requiring certificate setup, checks the
version, configured host and ports, length, Content-MD5, SHA-256, and ELF format,
then serves those exact bytes temporarily from the setup computer's HTTP :8080. The firmware
embeds the permanent `SERVER_IP` and configured TLS/MQTT ports. The stock device downloads from
the temporary bootstrap IP; after install/reboot, UART reprovisions the permanent factory OTA
and MQTT hosts. Factory OTA remains HTTP :8080; normal OTA uses HTTPS on `AWAIR_TLS_PORT`.
The temporary bootstrap IP may be the same as or different from `SERVER_IP`.

Run the flasher (scripts the console and self-serves the image):
   ```sh
   python3 uart-bootstrap.py flash \
     --port PORT --ssid "SSID" --psk "PSK" \
     --security WPA2-AES-PSK \
     --server SERVER_IP
   ```
   Use `--serve-ip IP` when autodetection would choose the wrong interface. To override the
   stock image path, pass `--stock PATH` or set `AWAIR_STOCK_PATH`. The command reads permanent
   server/port settings from `.env` (`AWAIR_SERVER_IP`, `AWAIR_TLS_PORT`, `AWAIR_MQTT_PORT`)
   unless flags override them. The bootstrap listener always uses :8080 and checks that the
   port can be bound before UART activity begins. Stop any local process that already owns host
   port 8080. To verify the Docker server certificate, provide its CA with `--ca-cert PATH`
   or `AWAIR_BOOTSTRAP_CA_CERT=PATH`; the certificate must match the server hostname or IP.
   Local image mode requires an explicit
   `--image PATH` or `--stock PATH` option.

   To override the firmware's device ID, add `--device-id INTEGER` to either `flash` or
   `provision`. The flasher sends the console command `set_dev_id INTEGER` when provisioning;
   `flash` sends it during the initial factory setup and again during post-OTA provisioning.
   The CLI accepts positive decimal integers from 1 through 4294967295. The firmware's exact
   accepted range and the command's persistence behavior have not been verified on hardware.

The bootstrap sequence enters factory mode, downloads `/firmwares/default` from the temporary
bootstrap listener, installs the patched firmware, then re-provisions permanent factory hosts.
Keep `AWAIR_SERVER_IP` as the reachable permanent server address. Factory OTA stays on HTTP :8080;
normal OTA and the public legacy migration route use HTTPS on `AWAIR_TLS_PORT`. Ensure Docker
publishes the TLS and MQTT ports compiled into the image.

After reboot the device runs the patched firmware and uses the Docker TLS/MQTT services.

## 4. Phase-1 checks (device stays up, HA can read)

Work through `docs/HARDWARE-VALIDATION.md` items 1–7. Fastest signals:
- Confirm MQTT connects; if disconnected, verify the patched 30-second retry without the former
  automatic ~90-second connection-loss reset. Intentional reboot behavior is unchanged.
- `curl http://DEVICE_IP/air-data/latest` returns live JSON (local API on).
- Clock is set (check the device display / API timestamp).

## 5. Phase-2 checks (BLE provisioning)

1. Build the app: `cd provisioner-android && ./gradlew assembleDebug` (or open in Android
   Studio), install the APK.
2. Run **Diagnostics** first — dump the GATT table, confirm it matches `docs/HARDWARE-VALIDATION.md` item 8.
3. Factory-reset the validation device, confirm it advertises BLE, then provision wifi from the app.
4. Work through checklist items 9–13 — especially **10** (does the non-factory OTA client route to
   SERVER_IP?) and **12** (an app disconnect must NOT factory-reset the device). Normal OTA uses
   public HTTPS :8443 and returns raw current-image bytes; `force` downloads, while a matching
   base/local version can return 204.

## 6. After validation

Record pass/fail against the checklist. Only update devices that have been explicitly selected for validation. The flexible set-server-over-BLE
patch stays unbuilt until Phase 2 is confirmed on the validation device.

## Console command sequence (where supported)

Full command table is available at the `>` prompt (no unlock needed). Note: there is NO `get_fw_version`
(use `wifi_info` / the boot log). Flash sequence (type individually, verify as you go):

```
set_wlan <SSID> WPA2-AES-PSK <PSK>      # help shows: "set_wlan ssid security, key"
wifi_config up                          # bring the interface up
wifi_info                               # verify association + IP; "[OTA] No WLAN" must stop
ping <LAN_IP>                           # verify reachability to the Docker host
set_factory_ota <LAN_IP>                # factory OTA host -> our server
set_factory_mqtt <LAN_IP>               # factory MQTT host -> our server
get_dct                                 # optional: verify hosts + factory flag
tmode t1                                # enter factory OTA mode
ota_app                                 # download + install; device reboots into patched image
```
Prereqs for the initial install: Docker server up with AWAIR_SERVER_IP=<LAN_IP>; bootstrap flasher
and device on a reachable LAN. The bootstrap image is served by the Python flasher over temporary
HTTP :8080. Recovery if an install leaves the slot empty: `boot_sflash_app 0` (FR_APP), then retry.

## Targeted admin updates after bootstrap

Set `AWAIR_ADMIN_KEY` and open the admin UI on port 8081. For an online device, use its **Update**
button. The firmware subscribes to
`device/awair-element/<decimal-device-id>/command/ota-upgrade`; the server checks that the device
is online and has a matching subscription before publishing `{"desired_version":"force"}`.
Firmware downloads are public and repeatable; the command does not create an image permit or bind
downloads to the device IP/MD5. Factory OTA uses HTTP :8080; normal OTA uses TLS on `AWAIR_TLS_PORT`
(default 8443). The public HTTPS `/firmwares/default` route remains available to migrate older
patched units that use TLS for factory OTA. External MQTT relay mode does not support targeted admin
updates. A successful command publish does not confirm install;
watch device logs and verify its uptime/connectivity after reboot. Same-version Wi-Fi persistence
needs confirmation on the validation device.
Common console commands include: reboot, set_boot, wifi_info, ping, ls/cat/rm (LittleFS), rsync, set_timezone/set_utc_off.

## Firmware 1.6.1 validation

Use `docs/HARDWARE-VALIDATION.md` to record pass/fail for TLS time, MQTT keepalive, the local API, and retry behavior. Historical results are not evidence that these checks pass for a current build.
