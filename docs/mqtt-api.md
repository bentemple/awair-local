# Awair Element MQTT API

OpenAPI cannot describe MQTT, so this page covers the broker the device connects to, the telemetry it publishes, and the commands it accepts.

Sources: `tasks/interfaces.md` sections 9, 10, 12 and the telemetry schema documented below. Items marked NEEDS HW CONFIRMATION come from static firmware analysis only.

## 1. Broker role

| Mode | What our server does |
|---|---|
| `bundled` (default) | Broker for device status and targeted admin commands. Accepts CONNECT, replies CONNACK, answers PINGREQ, grants subscriptions up to QoS 1, acknowledges device QoS 1 PUBLISH packets, and discards telemetry payloads. Telemetry is not stored. |
| `external` | TCP relay from our configured MQTT port to `AWAIR_MQTT_UPSTREAM` (the configured broker). Traffic is passed through unchanged, so the upstream broker must accept plain MQTT on the factory path and TLS MQTT on the normal path. |

The patched image bypasses the empty-token MQTT startup guard and changes connection-loss handling to retry every 30 seconds instead of taking the automatic ~90-second reset path; the retry counter's 0..254 bounds remain. Intentional reboot paths are unchanged. MQTT is still needed for telemetry and targeted admin commands. Home Assistant reads air data from the device's local HTTP API.

The patch also changes the firmware's command wildcard subscription to request QoS 1.
The broker grants that QoS, allowing targeted command publishes to use QoS 1 and
receive a PUBACK receipt when the device acknowledges delivery.

## 2. Connection

| Path | Transport | Port | Notes |
|---|---|---|---|
| Factory | Plain TCP, no TLS | configured port (default 1883) | Uses factory MQTT host (DCT 0x1a). |
| Normal/default | TLS | configured port (default 1883) | Stock port 8883 is rewritten to `AWAIR_MQTT_PORT`; expected server name `*.awair.is`. |

The broker accepts both plain and TLS MQTT on the same configured listener. Factory mode uses
plain MQTT; normal mode uses TLS.

CONNECT parameters the device sends:

| Field | Value |
|---|---|
| Protocol level | 4 (MQTT 3.1.1) |
| Keepalive | 60 seconds |
| Client ID | `device-<model>-<id>`, for example `device-awair-element-12345` |
| Username | `device/awair-element/<id>/event/network` |
| Password | literal `{"connected":false}` |
| Will | Topic present, no will message |

Broker behavior:

- Do not validate the CONNECT fields above.
- Reply CONNACK `20 02 00 00` (accepted).
- Reply to PINGREQ `C0 00` with PINGRESP `D0 00` within the keepalive interval.
- Accept PUBLISH and SUBSCRIBE. A SUBSCRIBE request is granted at the lower of its requested QoS and QoS 1; SUBACK reports that grant. Device telemetry PUBLISH packets are acknowledged when sent at QoS 1 and their payloads are discarded.

## 3. Telemetry (device to broker)

### Topic

```
device/<model>/<id>/...
```

- `<model>`: `awair-element`
- `<id>`: decimal Device ID, the same value as in the OTA path `/v2/devices/awair-element/<id>/upgrade`
- The trailing segments are not fully captured. NEEDS HW CONFIRMATION: the exact telemetry topic suffix.

### Telemetry payload

Schema derived from static firmware analysis. Preserve the documented fields unless new firmware evidence supports a change.

```
{"report_time":"%s","firmware_version":"%s","mac_address":"…","user_id":"%s",
"wifi_rssi":"%d","wifi_security":"%s","timezone_offset":%d,"dst_offset":%d,
"utc_time_sec":"<identifier redacted>","dst_on":"…","dst_off":"…","voc_fs":%u}
```

The `%s`, `%d`, `<identifier redacted>` and `%u` markers are the firmware's printf format specifiers. Quoting follows the source: `wifi_rssi` and `utc_time_sec` are quoted, `timezone_offset`, `dst_offset` and `voc_fs` are unquoted.

### Fault variant

```json
{"report_time":"fault_log","fault_log":<string>}
```

## 4. Commands (broker to device)

### Topic

```
device/<model>/<id>/command/<name>
```

Static Binary Ninja analysis confirms the topic builder uses `device/%s/<identifier redacted>/command/%s`;
the model and decimal device ID are `awair-element` and the DCT device ID. The device logs
`Subscribing MQTT: %s`; the live value still needs hardware confirmation.

The bundled broker routes targeted admin commands only to the selected online device when its subscription matches the command topic. The external relay forwards traffic unchanged, but targeted admin commands are unavailable in external relay mode; an upstream broker can route other command publishers to the device subscription.

### Command table

| `<name>` | Payload | Notes |
|---|---|---|
| `led` | `{"mode":"manual\|auto\|sleep","brightness":<int 0-100>}` | Brightness is converted as trunc(b * 255 / 100). Values above 100 are not clamped. |
| `display` | `{"mode":"score\|clock\|temp\|humid\|co2\|voc\|pm25","temp_unit":"c\|f","clock_mode":"12hr\|24hr","default_mode":"on\|off"}` | Only 7 modes reach the write path. Omit `mode` to change only settings. Text or device_id modes are likely rejected. NEEDS HW CONFIRMATION of modes. |
| `setTimezone` | `{"timezone":"<string, max 30 chars>","utc_offset":<signed int>}` | Writes DCT 6 and 7 and triggers a time sync. `utc_offset` unit assumed to be seconds. NEEDS HW CONFIRMATION. |
| `sysctrl` | `{"command":"reboot\|voc-cal-reset\|factory-reset\|time-sync\|rsync"}` | `reboot` and `factory-reset` have a 3-second delay. |
| `ota-upgrade` | `{"desired_version":"force"}` | Schedules the firmware updater. Any other desired version different from the installed version schedules the normal version-check flow; matching installed version is ignored. The value is not an image selector. |
| `preference` | `{"preference":"general\|productivity\|sleep\|allergy\|baby"}` | |
| `score-formula` | `{"rule":"linear\|pollution-emphasized"}` | |
| `connection-monitor` | `{"enable":true\|false}` | |
| `sensor-server` | `{"enable":true\|false,"disable_mdns":true\|false}` | `enable` turns the local API on. This stack's patch forces it on. NEEDS HW CONFIRMATION: `disable_mdns` polarity. |

For device ID `<device-id>`, the OTA command topic is `device/awair-element/<device-id>/command/ota-upgrade`.
Binary Ninja confirms this command is mapped to the OTA handler in both supported stock versions.
The authenticated server admin update button publishes the `force` payload only when the device
is online and has a matching subscription. Firmware downloads are public, repeatable, and not
gated by the MQTT command or a source-IP/MD5 permit. Delivery does not confirm that the image was
downloaded or installed.
The targeted update button is unavailable in external MQTT relay mode.

### Admin delivery confirmation and settings readback

The bundled broker publishes commands at the best QoS allowed by the matching device
subscription's grant. All command types use QoS 1 when available and are reported as
confirmed only after the matching PUBACK arrives on that device connection. The broker
sends each command once and waits for PUBACK; it does not automatically resend after a
timeout or reconnect. A command sent at QoS 0, including one whose subscription grant is
QoS 0, has no PUBACK receipt.

A broker receipt confirms MQTT delivery to the device's MQTT client; it does not
confirm that firmware accepted or applied the command. The patched firmware requests
QoS 1 for its command wildcard subscription, which permits QoS 1 publishes. Devices
using stock firmware or another broker can still have a QoS 0 grant.

If a QoS 1 receipt times out or the connection drops while waiting, delivery is
unknown: the device may have received the command even though the broker did not see
its PUBACK. The admin interface does not automatically replay timed-out commands,
including destructive commands, to avoid repeating an action whose delivery is
uncertain.

The device manage page also makes a best-effort read of the local
`/settings/config/data` endpoint when it loads. It validates values against the
documented settings schema and displays only recognized values (currently display,
LED, and timezone fields); unsupported or malformed fields are omitted. This is a
readback of reported settings, not confirmation that a just-sent command took effect.

Confidence is high for command parsing, including OTA, except the display modes, the `utc_offset`
unit and the mDNS polarity. MQTT OTA transport and post-reboot behavior still need hardware
confirmation.

## 5. Needs on-hardware confirmation

1. Exact subscribed command topic string (`Subscribing MQTT: %s` log).
2. Exact telemetry topic suffix after `device/<model>/<id>/`.
3. Display modes accepted by the `display` command.
4. `utc_offset` unit in `setTimezone` (seconds assumed).
5. `disable_mdns` polarity in `sensor-server`.
6. Whether `connection-monitor` value maps to the 60-second or 2-hour check cadence.
7. Whether the bundled broker's CONNACK keeps the device from resetting over a full cycle.
