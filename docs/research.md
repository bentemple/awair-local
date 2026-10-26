# Awair cloud, firmware, and device research

This note consolidates positive findings from sanitized app inspection, successful read-only cloud responses, firmware downloads, and static analysis of stock binaries. Evidence is labeled where it matters: **observed** means a successful captured response; **download verified** means the catalog URL returned a complete HTTP 200 binary whose size/hash were recorded; **static** means recovered from APK/ELF code and not necessarily exercised on a device. Static route declarations are not presented as live endpoints. No private identifiers, credentials, raw captures, or machine-specific paths are included.

## Confirmed successful cloud requests

The following application requests returned HTTP 200 in sanitized observation. Placeholders stand for per-account/device path components. They establish route reachability for the observed requests, not the meaning of every response field.

| Method | Host | Path | Query | Result |
|---|---|---|---|---:|
| GET | `awair-app-notice.awair.is` | `/b2c_en.json` | — | 200 |
| GET | `b2c-mobile-app.awair.is` | `/v1/users/self/devices/{deviceUuid}` | — | 200 |
| GET | `internal.awair.is` | `/v1.2/devices/{deviceType}/{deviceId}/timeline` | `from`, `to` | 200 |
| GET | `mobile-app.awair.is` | `/v1/spaces` | `lang` | 200 |
| GET | `mobile-app.awair.is` | `/v1/users/self` | — | 200 |
| GET | `mobile-app.awair.is` | `/v1/users/self/settings` | `deviceUuid` | 200 |
| GET | `mobile-app.awair.is` | `/v1/users/self/spaces` | — | 200 |

Firmware download URLs successfully returned complete binary responses (HTTP 200). These OTA routes are cloud download paths, separate from the app's MQTT upgrade command. Downloads used authorization where required; credentials are omitted.

| Host/path | Artifact | Bytes | SHA-256 |
|---|---|---:|---|
| `ota.awair.is/v2/firmwares/awair-element/1.4.1` | Element 1.4.1 ELF | 495,396 | `5162e356101c2116aed7807f1c9e9e048797715af4a35053a7eeae2df5af165d` |
| `ota.awair.is/v2/firmwares/awair-element/1.6.1` | Element 1.6.1 ELF | 495,396 | `22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803` |

The available canonical product archive is incomplete: its ten support-listed entries resolve for seven entries using six unique images; Mint shares the Omni 0.5MB payload for ID301. Surface Mount 1.4.2, Baby 55.70, and Awair Original 55.70 are unresolved. The legacy Wi-Fi 70/77 and Main 50 files above are component captures, not verified matches for Baby or Original 55.70. Do not equate Omni 1.4.2 with Surface Mount 1.4.2. Other Mint variants are not established. A `.ota` suffix response can be empty for some versions; only the status/size combinations above represent complete binaries. The Element 1.6.1 normal ELF and `.ota` ELF have equal size but differ at 10,265 byte positions.

For the Element images, `.text` sizes are 459,968 / 463,936 / 469,136 bytes for versions 1.2.0 / 1.4.1 / 1.6.1; `.data` is 3,380 / 3,412 / 3,420 bytes. `.data` begins at file offset `0x78000` in each ELF; growth occupies the gap. Current patcher version 2.2.0 accepts only the exact stock 1.6.1 normal-image hash as input; 1.4.1 analysis below is historical and does not make it a current patch profile. The similarly named `.ota` artifact is distinct.

## Firmware selection and upgrade control

### App behavior (static APK evidence)

The current inspected app's `FirmwareUpdatePresenter.upgradeFirmware` builds `CommandOtaUpgradeRequest` with `payload.desired_version`, then sends `MqttCommandType.OTA_UPGRADE` through `PostCommandUseCase`. It does not fetch the firmware blob in that path. The setting can name a target such as `awair-element:1.6.1.ota`, but that string is command payload, not a proven download URL.

The app command carries JSON `{"payload":{"desired_version":"awair-element:1.6.1.ota"}}` (example target). Static source recovery identifies `MqttCommandType.OTA_UPGRADE`, `InternalService.postCommand`, and the request model fields. The command request was not sent in the read-only capture; Bearer authorization was observed on successful read requests to the internal host, but the token role for this command is not established here. The device then downloads the image independently over its firmware transport. Command acceptance does not prove delivery or installation.

### Older APK OTA metadata evidence

Awair Home 3.4.3 statically binds an OTA metadata service to `https://ota.awair.is/` with the access-token client. Its check-upgrade use case supplies device type in both the path and `type` query. The original firmware-type set includes `wifi`, `main`, `awair-glow`, `awair-omni`, and `awair-r2`; using `awair-element` adapts the selector to Element and is not literal in that older APK. These metadata declarations were not confirmed by successful responses, so their paths are omitted. That APK’s registration model serializes `device_id`, `device_type`, and `secure_code`, returning `device_token`; no proven credential retrieval route or OTA use of that token was recovered.

A newer inspected APK (4.7.4) still configures an OTA Retrofit base URL and retains a `CheckUpgradeResponse` model with `target_version` and `upgrade_available`, but has no OTA service declaration and no use of the model. Its presenter retains the MQTT command path above. This is not evidence that the newer app calls a check endpoint.

### Device protocol (stock firmware static evidence)

In stock Element 1.4.1 and 1.6.1, MQTT subscription construction formats `device/{model}/{device-id}/command/{command}`. The OTA command is `ota-upgrade`; the handler reads `desired_version`. Literal `force` requests an unconditional normal update check. Other strings start the normal version-check flow; a value equal to installed version is ignored. The string is not treated as a target artifact selector. Firmware function map:

| Image | Topic builder | OTA command handler | Queue/worker path |
|---|---|---|---|
| 1.6.1 | `sub_8013be8` | `sub_801a798` | `sub_801a784` → `sub_801a56c` → `sub_801d620` |
| 1.4.1 | `sub_80139bc` | `sub_801a364` | `sub_801a350` → OTA worker → `sub_801d13c` |

The concrete topic shape for model `awair-element` is `device/awair-element/{decimal-device-id}/command/ota-upgrade`. App command delivery and device download are distinct control and data operations. A targeted command requires an active MQTT connection/subscription. External MQTT relay mode does not support the targeted update flow.

## Firmware updater routes and transports

The successful cataloged OTA downloads establish the live route shape `GET https://ota.awair.is/v2/firmwares/{product-slug}/{version}`. Legacy component forms `/v2/firmwares/wifi/{version}` and `/v2/firmwares/main/{version}` also returned binary bodies, not JSON metadata.

Static stock Element analysis distinguishes two device download paths. Factory OTA reads its host from DCT item `0x1b`, uses plain HTTP port 8080, and requests `/firmwares/default`; it validates Content-Length and Content-MD5, writes the image, then reboots. Normal OTA uses TLS (stock port 443) and the firmware-derived request shape `/v2/devices/{model}/{deviceId}/upgrade?type={firmwareType}&version={currentVersion}`. This normal path is code-derived, not a live successful vendor request. The local server implements the normal route separately. Current local patch behavior keeps factory OTA at HTTP `:8080`; normal OTA uses configured HTTPS. Initial stock image delivery uses the UART flasher’s temporary HTTP `:8080` server; the main Docker service has no plain HTTP listener.

| Firmware | Factory port instruction | TLS flag instruction | Common downloader |
|---|---|---|---|
| 1.6.1 | VA `0x0801d68e`, file `0x1568e`, `41f69077` (`movw r7,#8080`) | VA `0x0801d692`, file `0x15692`, `0026` (TLS off) | `sub_801cee8` at `0x0801d6c8` |
| 1.4.1 | VA `0x0801d1d6`, file `0x151d6`, `41f6907b` (`movw r11,#8080`) | VA `0x0801d1da`, file `0x151da`, `4ff00009` (TLS off) | `sub_801ca04` at `0x0801d212` |

Non-factory OTA uses hostname `ota.awair.is` and HTTP `Host` from a pointer at 1.6.1 VA `0x0801d714` / file `0x15714`, pointing to string VA `0x0806c3f5` / file `0x643f5`. The original slot cannot hold hostnames or IPv4 addresses longer than 12 characters. The patcher redirects it to the longer timeserver string slot (VA `0x0807e2c4`, file `0x762c4`), which is rewritten with the local server. The corresponding 1.4.1 pointer is VA `0x0801d234` / file `0x15234`; relocation target is VA `0x0807ce9c` / file `0x74e9c`. The request host and DNS hostname therefore move together for normal OTA.

The local normal-upgrade endpoint returns raw image bytes with `Content-MD5` and `X-CURR-VER`. `force` always returns the image; non-force returns 204 when the requested current version matches the base version or local build tag. The MQTT target string does not select the image, and command delivery is not an install receipt.

## Element binary and patch evidence

The supported Element 1.6.1 stock ELF SHA-256 is `22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803`. The 1.4.1 SHA-256 is `5162e356101c2116aed7807f1c9e9e048797715af4a35053a7eeae2df5af165d`. Patcher profiles are hash-gated; unknown inputs are rejected. The 1.6.1 `.ota` ELF is not interchangeable with the supported normal image.

Key 1.6.1 patch sites (VA and file offset) and behavior:

| Behavior | VA | File offset | Evidence/change |
|---|---:|---:|---|
| Enable sensor server | `0x08011716` | `0x9716` | `bne 05d1` → NOP `00bf` |
| TLS verification mode | `0x08021b4c` | `0x19b4c` | `movs r2,#2` → `movs r2,#0` |
| OTA fallback address | `0x0801d1a0` | `0x151a0` | Stock immediate `fb86cb23` |
| MQTT fallback address | `0x0801a030` | `0x12030` | Stock immediate `2752c523` |
| Remove forced public DNS registration | `0x080215f2` | `0x195f2` | `05f013fe` BL → `002000bf` (`movs r0,#0; nop`) |

The 1.6.1 TLS mode setter is in shared path `sub_8021af0` → `sub_8026e20` → `sub_8026c9c`. The explicit mode patch disables peer verification. A boot CA loader at `0x08011608` calls `0x08026c50` and writes BSS global `0x2000f2e4`; it remains intact in the selected 1.6.1 patch. The older 1.4.1 patch instead NOPs its sole CA-loader call at VA `0x080115dc` (file offset `0x95dc`). Time TLS shares global CA/verification setup; it does not have a separate trust anchor. The time caller path in 1.4.1 includes `0x0805bf0c` → `0x0805c1cc` (call at `0x0805bf88`, peer `*.awair.is`) → `0x08021728` → `0x08026a58` → shared `0x080268d4`. Global CA pointer is `0x2000f2c4`; a null pointer passes mode zero at `0x0802697e`. TLS error 5035 (`0x13ab`) is mapped from an untrusted-chain failure, not a cipher mismatch.

### Time, DNS, and TLS host identity

The time client has an inline request template:

| Image | Template file offset | Request |
|---|---:|---|
| 1.4.1 | `0x74f34` | `GET /v1.1/time?timezone=%s HTTP/1.1`, Host `timeserver.awair.is` |
| 1.6.1 | `0x7635c` | same |

Its NUL-terminated lookup hostname slot is file `0x74e9c` (1.4.1) / `0x762c4` (1.6.1). Rewriting that slot changes DNS destination; the inline Host value is an HTTP virtual-host field. The TLS identity literal `*.awair.is` is separate from DNS. The five PC-relative pointer words to that identity are:

| Image | Stock identity address | Pointer-word file offsets (load sites) | Longer local target VA |
|---|---:|---|---:|
| 1.4.1 | `0x08069145` | `0x11bd4` (`0x08019b4e`); `0x14cc8` (`0x0801cabe`); `0x15e74` (`0x0801de00`, also loaded at `0x0801de2c`); `0x179f0` (`0x0801f788`); `0x54080` (`0x0805bf7a`) | `0x0807ce9c` |
| 1.6.1 | `0x0806a170` | `0x1203c` (`0x08019fb6`); `0x151ac` (`0x0801cfa2`); `0x162e0` (`0x0801e298`); `0x17ddc` (`0x0801fb74`); `0x54b4c` (`0x0805ca46`) | `0x0807e2c4` |

The patcher can repoint these verified references to the rewritten timeserver slot; DNS choice remains independently determined. The 1.6.1 TLS bypass keeps the existing CA loader. Static evidence does not prove TLS behavior of a flashed image.

DHCP setup reads DHCP option 6 into a four-byte buffer, registering the first advertised DNS address, then independently registers hardcoded `8.8.8.8`. The patch skips only the second call. Corresponding sites:

| Image | Setup function | DHCP DNS registration | Forced resolver call (VA / file offset) |
|---|---:|---:|---|
| 1.4.1 | `0x08020fe0` | `0x0802120c` (`sub_8026e54`) | `0x0802122a` / `0x1922a` |
| 1.6.1 | `0x080213a8` | `0x080215d4` (`sub_802721c`) | `0x080215f2` / `0x195f2` |

Both forced calls contain `05 f0 13 fe` and are replaced by `00 20 00 bf`, preserving a success return. Static-IP DNS is separate and unchanged. This analysis is static; runtime confirmation is pending.

### Configurable listeners and remaining boundaries

The patcher accepts `--https-port` and `--mqtt-port` (standalone defaults 443 and 1883). The server generates images with its listener settings (defaults TLS 8443 and MQTT 1883). The UART bootstrap client skips server-certificate verification by default; optional `--ca-cert` supplies a CA certificate to verify the Docker HTTPS server. HTTPS substitution covers the known 1.6.1 time, normal OTA, and IoT clients. Factory OTA remains HTTP 8080. The MQTT setting replaces normal stock MQTTS 8883 and also serves factory plain MQTT. Ports are compiled into the image, so a changed listener port requires regeneration. The registration client's port is unresolved and not covered by known HTTPS patch sites.

The 1.6.1 time path goes through `0x0805c9d8` → `0x0805cc98` → shared connect. The time DNS-failure fallback at file `0x54b3c` is a fixed IPv4 destination. 1.4.1 equivalent is file `0x54070`. Other fixed diagnostic/fallback sites include BLE TLS tests (1.4.1 files `0x16004`, `0x1600c`, `0x16014`; 1.6.1 `0x16470`, `0x16478`, `0x16480`), 1.4.1 ping table `0x62e8c`–`0x62e98`, factory OTA fallback files `0x14cbc` / `0x151a0`, and MQTT fallback files `0x11bc8` / `0x12030`. These are IPv4 slots; hostname configurations use loopback for those sites. This static inventory does not guarantee zero outbound traffic under all DCT, runtime, or future firmware configurations.

## Hardware architecture and Rewair comparison

Element hardware uses an STM32 host MCU with an Inventek WBM radio module based on BCM4343. The firmware evidence identifies a WICED/ThreadX environment and little-endian ARM Thumb code.

Stock firmware's MQTT command/telemetry path and HTTP firmware transfer are separate. Firmware static analysis traces an OTA command to a queue/worker and then the common image downloader. The downloader validates length and MD5 before flash write/reboot. OTA worker entry does not itself unconditionally factory-reset DCT: 1.6.1 startup resets only if `sub_801e7f0(0x157c)` returns exactly 2; corresponding 1.4.1 startup paths are conditional. Repeat-update Wi-Fi retention still requires hardware confirmation.

Rewair source/wiki analysis describes a replacement firmware for a different product generation. It distinguishes hourly OTA check, sensor-image selection, and UART `HASH`/`UPGR` transfer. Its documented MQTT LED command topic is `org/{org}/device/awair/{device}/command/led/format/json`; this does not reveal Element's OTA topic. Rewair’s replacement-firmware upload, chunking, validation, and rollback mechanisms do not establish stock Element behavior or unsigned image acceptance. Rewair documents do not provide a vendor Element OTA URL. V1 registration uses type `awair`; do not generalize it to `awair-element`.

## Evidence limits

Binary Ninja results prove static instruction locations and call paths for the exact stock images listed; they do not establish active-slot installation or successful post-flash TLS, MQTT keepalive, DNS, or local API behavior. The app's recovered command contract is static; successful read requests do not prove the write command was accepted. Firmware download status and hashes prove archived response bytes, not device installation. Product mappings not named as verified above remain unknown.

## Sources

- [Awair firmware release list](https://support.getawair.com/hc/en-us/articles/360039236613-Updating-Awair-Firmware)
- [Awair Element network requirements](https://support.getawair.com/hc/en-us/articles/360039239213-Connecting-Awair-Element-to-Advanced-Network-Configurations)
- [Separate Surface Mount and Omni setup](https://support.getawair.com/hc/en-us/articles/4417986664471-Setting-up-Omni-with-Ethernet-or-BACnet-for-the-First-Time)
- [Rewair stock firmware analysis](https://github.com/naorunaoru/rewair/wiki/Stock-Firmware-Analysis)
- [Third-party firmware collection](https://github.com/804682D2/awair-firmware-collection). The hashes above identify the binaries used for analysis.

The [Ghidra reference-export helper](../tools/ghidra/ExportFocused.java) remains available for inspecting call and data references.
