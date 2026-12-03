# De-Awair: Decloud awair element air quality sensors

De-Awair: This project houses everything needed to de-cloud the Awair Element
air quality sensor. Why would a simple air quality sensor that exposes a local
api for accessing data, reboot every 90 seconds if it's on an isolated network?
Malicious incomptence? Shitty programming? I don't know and I don't care.
This project let's you remove all dependencies on the cloud from the device. 
The docker image provides a simple way for flashing new firmware changes, as well as controlling all device preferences and even moving the device to a different wifi network. 

Included: Local firmware patching, UART bootstrap, and a Docker server for Awair Element.
The current patched release is **2.3.0**, built from stock Element **1.6.1**.
The server provides time, MQTT, configuration commands, and firmware delivery;
Home Assistant can read measurements through the device's local HTTP API.

This repository contains source and sanitized research notes. Credentials, packet captures,
raw device records, unredacted board photographs, and generated firmware are excluded.
Annotated UART access photos are included below.
Research notes describe historical experiments and may reference private artifacts
that are intentionally absent. Historical results do not establish validation of
the current release; see [hardware validation](docs/HARDWARE-VALIDATION.md).

## Web UI screenshots


Dashboard with server status and connected devices:

![Web UI dashboard](screenshots/dashboard.jpg)

Device configuration, including display, LED, Wi-Fi, and firmware settings:

![Device configuration](screenshots/device-config.jpg)

## AI Use Disclosure
I used LLMs extensively for this repository.
The project works well for me and I have it running on multiple devices, but use at your own risk.

## Quick start

1. Supply the stock image and sound assets using the instructions below.
2. Copy `.env.example` to `.env`. Set `AWAIR_SERVER_IP` to your reachable LAN
   address, set Wi-Fi credentials for UART provisioning, and choose a private
   `AWAIR_ADMIN_KEY` to enable the admin UI.
   The root `.env` contains Wi-Fi and server settings and is the only configuration
   file needed for this setup.
3. Run `docker compose up -d --build`. TLS defaults to port 8443, MQTT to 1883,
   and the admin UI to 8081. These ports must be reachable by your device.
4. Install `pyserial` and `picocom`, then follow [UART access and wiring](#uart-access-and-wiring)
   to check the console and flash the device. The bootstrap tool reads server and
   Wi-Fi settings from `.env`; `--help` lists explicit overrides.

### UART access and wiring

With Element USB-C power disconnected, remove the four screws circled in red in
the [back cover photo](docs/images/back.jpg), then pry the cover off with a
spudger or a thin screwdriver through the holes. While the Element remains
unpowered, connect a **3.3 V USB-UART adapter**: adapter TX to board RX, adapter
RX to board TX, and GND to GND. The photos label board signals: RX is red, TX is
blue, and GND is yellow.

In the [V1 board layout](docs/images/board-v1.jpg), RX is very close to the
USB-C connector. On one inspected unit, solder from the USB-C connector covered
about half of the RX pad, but UART writes still worked.

In the [V2 board layout](docs/images/board-v2.jpg), RX is farther from the USB-C
connector, likely to keep solder from covering the pad.

Plug the USB-UART adapter into the computer and identify its serial port. The
examples below use `/dev/ttyUSB0`; substitute the actual port, such as
`/dev/ttyACM0`, if yours differs. Open a serial console at 115200 baud, 8 data
bits, no parity, 1 stop bit (8N1), with flow control disabled:

```sh
picocom --baud 115200 --flow n /dev/ttyUSB0
```

Only after picocom is open, connect USB-C power to the Element. Boot output
should appear. Press Enter to get the `>` prompt, then type `help` and press
Enter to see the UART commands. Exit picocom with **Ctrl+A**, then **Ctrl+X** to
release the port. Keep both the USB-UART adapter and Element USB-C power
connected, then run bootstrap using the same serial port:

```sh
python3 uart-bootstrap.py flash --port /dev/ttyUSB0
```

The computer downloads the generated image over HTTPS without requiring a local
certificate or CA setup, which supports self-signed certificates on a Docker LAN.
To verify the server certificate, provide its CA with `--ca-cert PATH` or
`AWAIR_BOOTSTRAP_CA_CERT=PATH`; the certificate must also match the server
hostname or IP. The tool then serves the image over plain HTTP on port 8080 for
the device's factory-mode OTA. Normal OTA uses TLS on port 8443 by default.
`AWAIR_ADMIN_KEY` protects the admin UI only; firmware and bootstrap downloads
are public endpoints on your server.

See the [UART guide](docs/FIND-UART.md), [validation runbook](docs/VALIDATION-RUNBOOK.md),
[MQTT API](docs/mqtt-api.md), and [HTTP API](docs/openapi.yaml).

## Files you supply

This repository does not ship Awair's stock firmware or sound files. Supply them
locally before building the image or running the server.

### Stock firmware

| File | Size (bytes) | SHA-256 |
| --- | --- | --- |
| `captures/firmware/by-version/awair-element-1.6.1.elf` | 495396 | `22a2c00279be73a6524934fd91742dc086796470b57dcace2dc016d4481fb803` |

Download stock Element 1.6.1 from Awair using a device key, or from
[this third-party collection](https://github.com/804682D2/awair-firmware-collection).
It must match the SHA-256 above. `patch_firmware.py` accepts only this hash (`FIRMWARE_PROFILES`),
and the Dockerfile copies this file into the image.

Use the `1.6.1` build. Awair's separate `1.6.1.ota` build has a different SHA-256
(`607a45af2e8c2426babe9275121549abcbef7fab1fcfdbc567ce1d07b9d069d5`) and is rejected.

### Sound files

The firmware references these sound URLs, but it is not confirmed that devices
need them to work. The patched firmware points those URLs at the local server, so
place all 20 files in `server/assets/awair-r2/v3/` to serve them at
`/v1beta1/assets/awair-r2/v3/<name>` (or `/s/<name>`). A missing file returns
HTTP 404 for its name.

| name | sha256 | Awair download |
| --- | --- | --- |
| `Attention.mp3` | `c8e5743b90ba239f307e828a69724307dbeecb0b2a0be1839a5fc89cc7b990b1` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Attention.mp3) |
| `Bamboo.mp3` | `0a0c9f8c8e686cc20d23ac7ccb7cc034538aa18b824159a723055d3e94dc2450` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Bamboo.mp3) |
| `Click.mp3` | `fa2b2b385de24c566a9d862d4e4b7555efded6f4c5607ff47267e23da6648f5f` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Click.mp3) |
| `Confirm.mp3` | `8d3bb5f7565d1f5535c7bc9ea87e58598142e31f7dddad7df779c7f1d467b1ea` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Confirm.mp3) |
| `Fade.mp3` | `571b6b3cdbce3013fe7997656a040e7b0d6e788bbbe7a795082b7da15f4f7d7f` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Fade.mp3) |
| `Horn.mp3` | `ee79a01db28c37b35011eb3eebc7c70ca0a7285f12e637e7969d8501992c4752` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Horn.mp3) |
| `Marimba.mp3` | `6c8f85a970f8a0fa2dbc4d4e92fe77c0e79d3c2c809b9f794be1c64b14cfe95c` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Marimba.mp3) |
| `Notice.mp3` | `9ba97cb6296a0fc1028289ad034fe37d4d69b2cf9330f79f52e3326f981266d4` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Notice.mp3) |
| `Open.mp3` | `60fcbcd42935002757f58bc9e9c828e8433da9f1a81be1c9b5abff4c07a9c011` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Open.mp3) |
| `Question.mp3` | `cdb90e9ffa1a9452d9b80b4646672376b1841a6499798b8fec0fe63aade47450` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Question.mp3) |
| `Ready.mp3` | `e7de2e741127503ea1ee62b1bb7a66b63f894c44c58ac8295380120f14f09b57` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Ready.mp3) |
| `Rise.mp3` | `04b9276f934ff5f7c96d7632e61be40ba4e12c65bf316cad6a70eabd2b45222e` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Rise.mp3) |
| `Stanby.mp3` | `437325522374b2203c3457e72d2026e1598f3d0c23f488c2029323276062b909` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Stanby.mp3) |
| `Tap.mp3` | `88f761acbe5b23d34df48b5f32476091164778739c73062cca8ab6efe533de1b` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Tap.mp3) |
| `Twinkle.mp3` | `73b659baa71a075ec4196459ecb39944ae9456bc3ee2252a02e9c321ed16e873` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Twinkle.mp3) |
| `Woodstick.mp3` | `c97c6881d562dcee6c3c734b3ceef5e60e9f8bd5d00c7d38a342696bea3eb047` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/Woodstick.mp3) |
| `anthem_usa.mid` | `32c015096c592924f9227e16c54b5a713fb31f3d7aa9e6727bf8e23942fbff32` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/anthem_usa.mid) |
| `daisyvoice.mid` | `2ecc504cc61f52bb3bd4022a517240ff851206f977f8f86df877ed4b52156245` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/daisyvoice.mid) |
| `kr_sound_test.mp3` | `628a42d80f511e22496a149bee4c0bf49c5dc471b43ddfb3ef71d056984b7514` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/kr_sound_test.mp3) |
| `mario1.mid` | `c17b0cc371e668ded413a811d180f8423f09aafe3c36f1f5e996fa7dc91385e1` | [download](https://iot.awair.is/v1beta1/assets/awair-r2/v3/mario1.mid) |

Run the setup script from the repository root. It fetches everything in this section:

```sh
python3 fetch_awair_files.py
```

- Downloads stock Element 1.6.1 from `awair-firmware-collection` and saves it to `captures/firmware/by-version/awair-element-1.6.1.elf` after checking its SHA-256.
- Downloads all 20 sounds from the links in `manifest.json` and checks each one.
- Skips files that are already present with the right hash.
- To use another firmware source, pass its URL or local path: `python3 fetch_awair_files.py <link-or-path-to-1.6.1-firmware>`.
- To fetch sounds only, run `python3 fetch_awair_files.py --sounds-only`.
- If Awair no longer hosts some sounds, the script exits 1 and lists the missing names. Find another copy that matches the hashes in the table above and place it in `server/assets/awair-r2/v3/`.

## Firmware releases

`PATCHED_FIRMWARE_VERSION` tracks patched releases separately from stock firmware.
`state/served.json` records both versions and the image hashes. The current
patcher accepts only the exact stock 1.6.1 hash above; the separate 1.6.1.ota
variant and stock 1.4.1 are unsupported inputs.

Release `2.3.0` fixes the `/settings/config/data` response-buffer leak (the
error path skipped `free()`, draining 512 bytes per failed read under Home
Assistant's polling) and adds a `"heap":<free-bytes>` field to
`/air-data/latest`, sourced from the same mutex-protected heap-stats call the
firmware's telemetry task uses. The fix and the new field live in code caves
carved from whitespace-collapsing the `/` index page (rendering-identical;
its Content-Length is retargeted to the collapsed size).

Changing the target host, ports, stock image, or patcher invalidates the server's
image cache. When changing patch behavior, bump the patched release version
and run the immutable release recorder after the source is final:

```sh
python3 tools/record_firmware_release.py
python3 -m unittest discover -s tests -p 'test_*.py'
```

Use patch increments for fixes, minor increments for features, and major
increments for incompatible changes. Existing release fingerprints must remain
unchanged. Firmware image tests require the stock image to exercise binary
patching; without it, those checks skip.

## Development and research

Use Python 3.12 or newer. `requirements.txt` includes the firmware ELF parser
and mitmproxy used by the capture tools. Install `pyserial` separately for UART
and `pytest` to run the capture-tool test suite:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt pyserial pytest
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
.venv/bin/python -m pytest tools/ -q
node --test tests/test_admin_js.js
```

The [research notes](docs/research.md) summarize firmware and protocol findings, with the [MQTT rationale](docs/WHY-MQTT-IS-REQUIRED.md) retained separately. Capture and probing tools write to ignored `captures/`
and `state/` directories. Addresses and device identifiers in published
examples are synthetic; replace them with your own values locally.

Stock firmware and sound assets remain the property of their respective owners.
Their hashes identify the exact inputs; this source repository does not bundle
those vendor artifacts.
