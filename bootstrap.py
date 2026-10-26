#!/usr/bin/env python3
"""Portable UART flasher for the Awair Element (firmware 1.x, WICED/ThreadX).

Drives the device's built-in serial console to install firmware over its own
factory-mode OTA path: plain HTTP on port 8080, MD5-checked, no TLS, no token.

Two things happen:
  - a local HTTP server offers the image at GET /firmwares/default
  - the console is scripted: set_wlan -> set_factory_ota -> set_factory_mqtt -> tmode t1 -> ota_app
    then normal mode + normal boot are stored after OTA and during standalone provisioning

Connect a 3.3V USB-UART to the console pads (TX/RX/GND), 115200 8N1.

  # Default: download the generated patched image from the permanent server,
  # then serve those exact bytes locally.
  python3 flash_over_uart.py flash --port /dev/ttyUSB0

  # Or serve a prebuilt image locally.
  python3 flash_over_uart.py flash --port /dev/ttyUSB0 \
      --image custom-element.bin --serve-ip 192.0.2.50

  # or point at a firmware host you already run:
  python3 flash_over_uart.py flash --port /dev/ttyUSB0 \
      --ssid MyWifi --psk secret --fw-host 192.0.2.50

  python3 flash_over_uart.py serve --image custom-element.bin   # server only
  python3 flash_over_uart.py console --port /dev/ttyUSB0        # interactive
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import socket
import socketserver
import sys
import threading
import time
import ssl
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OTA_PORT = 8080           # factory-mode OTA is hardwired to this port
OTA_PATH = "/firmwares/default"
BAUD = 115200
BOOTSTRAP_PATH = "/bootstrap/firmware"
BOOTSTRAP_TIMEOUT = 30
MQTT_KEEPALIVE_IDLE = 300

# WiFi credentials and settings resolve from CLI, environment, then the local .env file.
SECRET_FILES = [os.path.join(os.getcwd(), ".env")]


def _resolve_secret(cli_val, *env_keys):
    # Precedence: CLI arg -> environment -> the local .env file.
    # Keeps the passphrase off the command line and shell history.
    if cli_val:
        return cli_val
    for k in env_keys:
        if os.environ.get(k):
            return os.environ[k]
    for path in SECRET_FILES:
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[7:].strip()
                    key, _, val = line.partition("=")
                    if key.strip() in env_keys:
                        return val.strip().strip('"').strip("'")
        except OSError:
            pass
    return None

# Console progress markers emitted by the device during OTA.
PROGRESS_KEYS = ("checking", "connecting", "erasing", "downloading",
                 "verifying", "rebooting", "done", "aborting")


# --------------------------------------------------------------------------
# HTTP server: answers the device's single GET with the image + Content-MD5.
# --------------------------------------------------------------------------
def _make_handler(image: bytes, md5_b64: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            print(f"  [http] {self.address_string()} {fmt % args}")

        def do_GET(self):
            # The device always fetches OTA_PATH; serve the image to any GET.
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(image)))
            self.send_header("Content-MD5", md5_b64)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(image)

    return Handler


def start_server(image: bytes, bind: str = "0.0.0.0") -> ThreadingHTTPServer:
    md5_b64 = base64.b64encode(hashlib.md5(image).digest()).decode()
    httpd = ThreadingHTTPServer((bind, OTA_PORT), _make_handler(image, md5_b64))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    httpd._awair_serve_thread = t
    try:
        t.start()
    except BaseException:
        httpd.server_close()
        raise
    print(f"[serve] {len(image)} bytes on :{OTA_PORT}{OTA_PATH}  md5={md5_b64}")
    return httpd


class _MqttKeepaliveHandler(socketserver.BaseRequestHandler):
    """Answers CONNECT with CONNACK and PINGREQ with PINGRESP so the device's connection monitor stays satisfied."""
    def handle(self):
        conn = self.request
        conn.settimeout(MQTT_KEEPALIVE_IDLE)
        try:
            while True:
                header = conn.recv(1)
                if not header:
                    return
                length, mult = 0, 1
                while True:
                    b = conn.recv(1)
                    if not b:
                        return
                    length += (b[0] & 0x7f) * mult
                    if not (b[0] & 0x80):
                        break
                    mult *= 128
                remaining = length
                while remaining > 0:
                    chunk = conn.recv(remaining)
                    if not chunk:
                        return
                    remaining -= len(chunk)
                ptype = header[0] & 0xF0
                if ptype == 0x10:        # CONNECT
                    conn.sendall(b"\x20\x02\x00\x00")   # CONNACK, accepted
                elif ptype == 0xC0:      # PINGREQ
                    conn.sendall(b"\xd0\x00")           # PINGRESP
                elif ptype == 0xE0:      # DISCONNECT
                    return
                # SUBSCRIBE/PUBLISH/etc. are drained and ignored; the monitor only needs the connected state.
        except OSError:
            return


class _MqttKeepaliveServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_mqtt_keepalive(port, bind="0.0.0.0"):
    """Start the keepalive broker in a daemon thread. Returns (server, None), or (None, exc) if the port is already bound."""
    try:
        srv = _MqttKeepaliveServer((bind, port), _MqttKeepaliveHandler)
    except OSError as exc:
        return None, exc
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[serve] MQTT keepalive on :{port}")
    return srv, None


def guess_lan_ip() -> str:
    # No traffic is sent; this just reveals the default-route source address.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


# --------------------------------------------------------------------------
# Serial console driver.
# --------------------------------------------------------------------------
class Console:
    def __init__(self, port: str, baud: int = BAUD, verbose: bool = True):
        import serial  # pyserial; imported late so `serve` needs no dependency
        self.ser = serial.Serial(port, baud, timeout=0.2)
        self.verbose = verbose

    def close(self):
        self.ser.close()

    def send(self, line: str) -> str:
        self.ser.reset_input_buffer()
        self.ser.write((line + "\r\n").encode())
        return self.read_until(1.5)

    def read_until(self, seconds: float, needle: str | None = None) -> str:
        end = time.time() + seconds
        buf = ""
        while time.time() < end:
            chunk = self.ser.read(256).decode("latin1", "replace")
            if chunk:
                buf += chunk
                if self.verbose:
                    sys.stdout.write(chunk)
                    sys.stdout.flush()
                if needle and needle in buf:
                    break
        return buf

    def wake(self) -> str:
        # A bare newline should return a prompt on the WICED console.
        return self.send("")


_IP_RE = re.compile(r"IPv4 IP:\s*(\d{1,3}(?:\.\d{1,3}){3})")


def wait_for_wifi(con: "Console", fw_host: str, timeout: float, poll: float = 4.0) -> bool:
    # Force DHCP + bring the net up, then poll wifi_info until associated with an IP.
    # A stale static IP (not matching the SSID's subnet) or a down net is the usual
    # "no network" cause; wifi_info's own fields are the reliable signal. ping is advisory.
    print(f"\n[console] set_ip_mode dhcp + wifi_config netup; waiting up to {timeout:.0f}s for an IP")
    con.send("set_ip_mode dhcp")
    con.send("wifi_config netup")
    end = time.time() + timeout
    while time.time() < end:
        info = con.send("wifi_info") + con.read_until(1.5)
        m = _IP_RE.search(info)
        if m and "Wifi Up: YES" in info and m.group(1) != "0.0.0.0":
            print(f"\n[console] wifi up, device IP {m.group(1)}")
            pong = (con.send(f"ping {fw_host}") + con.read_until(3.0)).lower()
            reach = (any(t in pong for t in ("reply", "bytes from", "time=", "ttl", "icmp"))
                     and "unreachable" not in pong)
            print(f"[console] ping {fw_host}: {'reachable' if reach else 'no clear reply (advisory)'}")
            return True
        time.sleep(poll)
    return False


def _post_ota_boot_ready(text: str) -> bool:
    """Return true only when the fresh CON_MON report confirms a normal boot."""
    state = 0
    for line in text.splitlines():
        if state == 0 and "[CON_MON] Finished Initialisation with the following:" in line:
            state = 1
        elif state == 1 and re.search(r"\*\s*Boot Type:\s*Normal Boot\s*$", line):
            state = 2
        elif state == 2 and re.search(r"\*\s*Enabled:\s*Yes\s*$", line):
            return True
    return False


def wait_for_post_ota_boot(con: "Console", timeout: float, ota_output: str) -> bool:
    """Wait for the post-OTA CON_MON normal/enabled report within timeout."""
    terminal = ota_output.rfind("Upgrade completed")
    pending = ota_output[terminal + len("Upgrade completed"):] if terminal >= 0 else ""
    if _post_ota_boot_ready(pending):
        return True

    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        chunk = con.read_until(min(0.2, max(0.0, deadline - time.monotonic())))
        pending += chunk
        if _post_ota_boot_ready(pending):
            return True
    return False


def provision(con: "Console", args, ota_host: str, mqtt_host: str | None = None,
              factory_mode: bool = False) -> bool:
    # set_wlan -> DHCP/netup/wait -> point OTA and MQTT at their hosts. Only
    # the initial pre-OTA bootstrap needs factory OTA mode; patched firmware
    # uses normal HTTPS/MQTT and must store a normal boot selection.
    mqtt_host = mqtt_host or ota_host
    device_id = getattr(args, "device_id", None)
    if device_id is not None:
        print(f"\n[console] set_dev_id {device_id}")
        con.send(f"set_dev_id {device_id}")
    print(f"\n[console] set_wlan {args.ssid} {args.security} ****")
    con.send(f"set_wlan {args.ssid} {args.security} {args.psk}")
    up = wait_for_wifi(con, ota_host, args.wifi_wait)
    print(f"[console] set_factory_ota {ota_host}")
    con.send(f"set_factory_ota {ota_host}")
    # Factory MQTT host; unset -> no broker -> ~90s Connection Monitor reboot loop.
    print(f"[console] set_factory_mqtt {mqtt_host}")
    con.send(f"set_factory_mqtt {mqtt_host}")
    if factory_mode:
        print("[console] tmode t1  (factory OTA mode)")
        con.send("tmode t1")
    else:
        print("[console] tmode off + set_boot 0  (normal runtime)")
        con.send("tmode off")
        con.send("set_boot 0")
    return up


def _resolved_config(cli_value, env_key, default=None):
    """Resolve a non-secret setting from CLI, environment, .env, then default."""
    value = _resolve_secret(cli_value, env_key)
    return value if value is not None else default


def _valid_host(host: str, label: str) -> str:
    host = host.strip()
    if not host or any(c.isspace() for c in host) or any(ord(c) < 0x20 for c in host):
        raise ValueError(f"{label} must be a host or IP without whitespace")
    return host


def _parse_device_id(value: str) -> int:
    """Parse the firmware's unsigned 32-bit device identifier."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value):
        raise argparse.ArgumentTypeError("device ID must be an integer")
    try:
        device_id = int(value, 10)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("device ID must be an integer") from exc
    if not 1 <= device_id <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("device ID must be between 1 and 4294967295")
    return device_id


def _validated_device_id(args):
    """Return an optional validated device ID, supporting older test namespaces."""
    device_id = getattr(args, "device_id", None)
    if device_id is None:
        return None
    try:
        return _parse_device_id(str(device_id))
    except argparse.ArgumentTypeError as exc:
        raise ValueError(str(exc)) from exc


def _load_image(path: str) -> bytes:
    with open(path, "rb") as fh:
        image = fh.read()
    if len(image) <= 0x1000:
        raise ValueError("image looks too small / wrong; expected a raw app image")
    return image


def _bootstrap_ssl_context(args):
    ca_cert = _resolved_config(getattr(args, "ca_cert", None), "AWAIR_BOOTSTRAP_CA_CERT")
    if not ca_cert:
        return ssl._create_unverified_context()
    try:
        return ssl.create_default_context(cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        raise RuntimeError(f"cannot load bootstrap CA certificate {ca_cert!r}: {exc}") from exc


def _header(headers, name):
    value = headers.get(name)
    if value is None:
        raise ValueError(f"Docker bootstrap response is missing {name} header")
    return str(value).strip()


def _validate_elf32_arm(image: bytes):
    if len(image) < 52 or image[:4] != b"\x7fELF":
        raise ValueError("downloaded firmware is not an ELF image")
    if image[4] != 1 or image[5] != 1 or int.from_bytes(image[18:20], "little") != 40:
        raise ValueError("downloaded firmware is not a little-endian ELF32 ARM image")


def _download_image(permanent_host: str, https_port: int, mqtt_port: int, args) -> bytes:
    host_for_url = f"[{permanent_host}]" if ":" in permanent_host and not permanent_host.startswith("[") else permanent_host
    url = f"https://{host_for_url}:{https_port}{BOOTSTRAP_PATH}"
    request = urllib.request.Request(url)
    context = _bootstrap_ssl_context(args)
    try:
        response = urllib.request.urlopen(request, timeout=BOOTSTRAP_TIMEOUT, context=context)
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            detail = "the Docker server may not have the bootstrap endpoint yet"
        else:
            detail = f"HTTP {exc.code}"
        raise RuntimeError(f"bootstrap download rejected by {permanent_host}:{https_port} ({detail})") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeError(f"cannot download bootstrap firmware from {permanent_host}:{https_port}: {reason}; "
                           "check Docker reachability, TLS trust, and the configured port") from exc
    try:
        with response:
            if response.status != 200:
                raise RuntimeError(f"bootstrap download returned HTTP {response.status}, expected 200")
            image = response.read()
            headers = response.headers
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"bootstrap download failed while reading response: {exc}") from exc

    try:
        from patch_firmware import PATCHED_FIRMWARE_VERSION

        if int(_header(headers, "Content-Length")) != len(image):
            raise ValueError("downloaded firmware length does not match Content-Length")
        if _header(headers, "X-Awair-Firmware-Version") != PATCHED_FIRMWARE_VERSION:
            raise ValueError(
                "Docker bootstrap image must report firmware version "
                f"{PATCHED_FIRMWARE_VERSION}"
            )
        expected_host = _header(headers, "X-Awair-Server-Host")
        if expected_host.rstrip(".").lower() != permanent_host.rstrip(".").lower():
            raise ValueError(f"Docker image host {expected_host!r} does not match configured server {permanent_host!r}")
        if int(_header(headers, "X-Awair-HTTPS-Port")) != https_port:
            raise ValueError("Docker image HTTPS port does not match configured AWAIR_TLS_PORT")
        if int(_header(headers, "X-Awair-MQTT-Port")) != mqtt_port:
            raise ValueError("Docker image MQTT port does not match configured AWAIR_MQTT_PORT")
        if _header(headers, "Content-MD5") != base64.b64encode(hashlib.md5(image).digest()).decode("ascii"):
            raise ValueError("downloaded firmware Content-MD5 verification failed")
        if _header(headers, "X-Awair-Image-SHA256").lower() != hashlib.sha256(image).hexdigest():
            raise ValueError("downloaded firmware SHA-256 verification failed")
        _validate_elf32_arm(image)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"invalid Docker bootstrap firmware response: {exc}") from exc
    print(f"[download] verified firmware {PATCHED_FIRMWARE_VERSION}, "
          f"{len(image)} bytes; SHA-256={hashlib.sha256(image).hexdigest()}")
    return image


def _close_server(httpd):
    if httpd:
        try:
            httpd.shutdown()
        finally:
            httpd.server_close()


def _start_checked_server(image: bytes):
    try:
        httpd = start_server(image)
    except OSError as exc:
        if exc.errno in (48, 98, 10048):
            raise RuntimeError(f"cannot bind local OTA HTTP port {OTA_PORT}: it is already in use; "
                               "stop the conflicting listener or choose the legacy --fw-host path") from exc
        raise RuntimeError(f"cannot start local OTA HTTP server on port {OTA_PORT}: {exc}") from exc
    thread = getattr(httpd, "_awair_serve_thread", None)
    if thread is not None and not thread.is_alive():
        _close_server(httpd)
        raise RuntimeError("local OTA HTTP server did not start its serving thread")
    return httpd


def do_flash(args):
    try:
        args.device_id = _validated_device_id(args)
    except ValueError as exc:
        sys.exit(str(exc))

    explicit_fw_host = getattr(args, "fw_host", None)
    image_path = getattr(args, "image", None)

    args.ssid = _resolve_secret(args.ssid, "WIFI_SSID")
    args.psk = _resolve_secret(args.psk, "WIFI_PASSWORD")
    if not args.ssid or not args.psk:
        sys.exit("wifi creds missing: set WIFI_SSID / WIFI_PASSWORD in .env or environment, "
                 "or pass --ssid/--psk")

    try:
        permanent_host = _resolved_config(getattr(args, "server", None), "AWAIR_SERVER_IP")
        permanent_host = _valid_host(permanent_host, "permanent server host") if permanent_host else None

        # --fw-host alone is the old remote-server flow. --image with --fw-host
        # retains its old meaning: serve the image locally but advertise the supplied
        # address (for example when TCP/8080 is forwarded to this computer).
        download_mode = not image_path and not explicit_fw_host
        local_serve = bool(image_path or download_mode)
        serve_ip = None
        if local_serve:
            serve_ip = getattr(args, "serve_ip", None) or guess_lan_ip()
            serve_ip = _valid_host(serve_ip, "bootstrap serve IP")
        if download_mode and not permanent_host:
            raise ValueError("default bootstrap download requires AWAIR_SERVER_IP in .env/environment or --server")
        if not permanent_host:
            permanent_host = explicit_fw_host
        if not permanent_host:
            permanent_host = serve_ip
        permanent_host = _valid_host(permanent_host, "permanent server host")

        ota_host = (explicit_fw_host or serve_ip) if local_serve else explicit_fw_host
        ota_host = _valid_host(ota_host, "bootstrap OTA host")

        https_port = int(_resolved_config(getattr(args, "https_port", None), "AWAIR_TLS_PORT", 8443))
        mqtt_port = int(_resolved_config(getattr(args, "mqtt_port", None), "AWAIR_MQTT_PORT", 1883))
    except (ValueError, TypeError) as exc:
        sys.exit(str(exc))

    httpd = None
    mqtt_srv = None
    con = None
    try:
        if download_mode:
            image = _download_image(permanent_host, https_port, mqtt_port, args)
        elif image_path:
            try:
                image = _load_image(image_path)
            except (OSError, ValueError) as exc:
                sys.exit(f"cannot load image: {exc}")

        if local_serve:
            httpd = _start_checked_server(image)
            print(f"[serve] bootstrap URL http://{ota_host}:{OTA_PORT}{OTA_PATH}")
            mqtt_srv, mqtt_err = start_mqtt_keepalive(mqtt_port)
            if mqtt_err is not None:
                print(f"[serve] MQTT port {mqtt_port} already bound ({mqtt_err}); using the existing broker")
        else:
            print(f"[note] legacy external OTA host: {ota_host}:{OTA_PORT}{OTA_PATH}")
        print(f"[note] permanent patched firmware host: {permanent_host}")

        if not args.yes:
            ans = input(f"\nFlash via OTA from {ota_host}? type YES: ")
            if ans.strip() != "YES":
                sys.exit("aborted")

        # Download validation and local HTTP bind/thread startup complete before UART opens.
        con = Console(args.port, args.baud)
        print("\n[console] waking...")
        con.wake()

        # OTA and MQTT both point at this machine during the factory window, because a
        # factory-mode device may not route to the permanent server's subnet. The keepalive
        # broker here satisfies the connection monitor; the patched image uses the permanent
        # host after reboot.
        factory_mqtt_host = serve_ip if local_serve else permanent_host
        if not provision(con, args, ota_host, factory_mqtt_host, factory_mode=True):
            msg = f"wifi not up within {args.wifi_wait:.0f}s (see wifi_info above)"
            if args.yes:
                sys.exit("aborted: " + msg)
            if input(f"\n[warn] {msg}. Proceed to ota_app anyway? type YES: ").strip() != "YES":
                sys.exit("aborted: " + msg)

        print("\n[console] ota_app  (download + install)\n")
        out = con.send("ota_app")
        if "Upgrade completed" not in out:
            out += con.read_until(args.ota_timeout, needle="Upgrade completed")
        if "Upgrade completed" not in out:
            print("\n[warn] no 'Upgrade completed' seen; check the log for the abort point.")
            return
        print("\n[ok] OTA installed; device is rebooting into the new image.")

        if args.no_reprovision:
            print("[note] --no-reprovision: the OTA boot factory-resets the DCT, so wifi/hosts "
                  "must be set again manually before the device is usable.")
            return

        # Phase 2: the OTA's first boot wipes the DCT (wifi + hosts cleared), so re-provision
        # on the patched image so the device comes back on wifi pointing at the server.
        print(f"\n[console] waiting up to {args.reboot_wait:.0f}s for the post-OTA reboot...")
        if not wait_for_post_ota_boot(con, args.reboot_wait, out):
            sys.exit("post-OTA readiness timeout: did not see the CON_MON normal boot report "
                     "(Boot Type: Normal Boot, Enabled: Yes); WiFi was not re-provisioned. "
                     "Check the UART log and retry after the device finishes booting.")
        print("[console] re-provisioning on the patched image...")
        if provision(con, args, permanent_host, permanent_host, factory_mode=False):
            print("\n[ok] device provisioned on the patched firmware and on wifi.")
        else:
            print("\n[warn] re-provision couldn't confirm wifi; set it by hand (see wifi_info above).")
    finally:
        try:
            if con:
                con.close()
        finally:
            _close_server(httpd)
            try:
                if mqtt_srv is not None:
                    mqtt_srv.shutdown()
                    mqtt_srv.server_close()
            except OSError:
                pass


def do_provision(args):
    # (Re)provision an already-flashed device for normal runtime, no OTA.
    try:
        args.device_id = _validated_device_id(args)
    except ValueError as exc:
        sys.exit(str(exc))

    args.ssid = _resolve_secret(args.ssid, "WIFI_SSID")
    args.psk = _resolve_secret(args.psk, "WIFI_PASSWORD")
    if not args.ssid or not args.psk:
        sys.exit("wifi creds missing: set WIFI_SSID / WIFI_PASSWORD in .env or environment, "
                 "or pass --ssid/--psk")
    con = Console(args.port, args.baud)
    try:
        con.wake()
        if provision(con, args, args.fw_host, factory_mode=False):
            print("\n[ok] provisioned: on wifi and pointed at the server.")
        else:
            print("\n[warn] couldn't confirm wifi; check wifi_info above.")
    finally:
        con.close()


def do_serve(args):
    with open(args.image, "rb") as fh:
        image = fh.read()
    httpd = start_server(image, bind=args.bind)
    print("serving; Ctrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        httpd.shutdown()


def do_console(args):
    con = Console(args.port, args.baud)
    print("interactive console; type commands, Ctrl-C to quit")
    con.wake()
    try:
        while True:
            con.send(input("> "))
    except (KeyboardInterrupt, EOFError):
        con.close()


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("flash", help="serve image and script the console")
    f.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyUSB0")
    f.add_argument("--baud", type=int, default=BAUD)
    f.add_argument("--ssid", help="wifi SSID (else env WIFI_SSID, else .env)")
    f.add_argument("--psk", help="wifi passphrase (else env WIFI_PASSWORD, else .env); "
                                 "prefer the file so it never hits the command line")
    f.add_argument("--security", default="WPA2-AES-PSK",
                   help="wifi security token; unknown tokens are silently ignored by the "
                        "firmware. Valid: None, WEP-PSK, WEP-SHARED, WPA-TKIP-PSK, "
                        "WPA-AES-PSK, WPA-MIXED-PSK, WPA2-AES-PSK, WPA2-TKIP-PSK, WPA2-MIXED-PSK")
    f.add_argument("--device-id", type=_parse_device_id,
                   help="set the device identifier during provisioning (integer 1..4294967295)")
    f.add_argument("--image", help="raw app .bin to serve locally")
    f.add_argument("--server", help="permanent firmware/server host (else AWAIR_SERVER_IP)")
    f.add_argument("--fw-host", help="legacy external OTA host; explicit use skips the Docker download")
    f.add_argument("--serve-ip", help="local bootstrap IP to advertise in local image mode (else autodetect)")
    f.add_argument("--https-port", type=int, help="Docker HTTPS port (else AWAIR_TLS_PORT, default 8443)")
    f.add_argument("--mqtt-port", type=int, help="expected image MQTT port (else AWAIR_MQTT_PORT, default 1883)")
    f.add_argument("--ca-cert", help="CA certificate file for verifying the Docker HTTPS certificate (else AWAIR_BOOTSTRAP_CA_CERT)")
    f.add_argument("--wifi-wait", type=float, default=60.0,
                   help="max seconds to wait for wifi to associate (poll wifi_info) before ota_app")
    f.add_argument("--ota-timeout", type=float, default=180.0)
    f.add_argument("--reboot-wait", type=float, default=90.0,
                   help="max seconds to wait for the post-OTA reboot before re-provisioning")
    f.add_argument("--no-reprovision", action="store_true",
                   help="skip the post-OTA re-provision (OTA boot wipes the DCT; wifi must then be set manually)")
    f.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    f.set_defaults(func=do_flash)

    pr = sub.add_parser("provision", help="(re)provision wifi + server host on an already-flashed device (no OTA)")
    pr.add_argument("--port", required=True)
    pr.add_argument("--baud", type=int, default=BAUD)
    pr.add_argument("--ssid", help="else env WIFI_SSID / .env")
    pr.add_argument("--psk", help="else env WIFI_PASSWORD / .env")
    pr.add_argument("--security", default="WPA2-AES-PSK")
    pr.add_argument("--device-id", type=_parse_device_id,
                    help="set the device identifier during provisioning (integer 1..4294967295)")
    pr.add_argument("--fw-host", required=True, help="server IP to point factory OTA/MQTT at")
    pr.add_argument("--wifi-wait", type=float, default=60.0, help="max seconds to wait for wifi to associate")
    pr.set_defaults(func=do_provision)

    s = sub.add_parser("serve", help="only run the firmware HTTP server")
    s.add_argument("--image", required=True)
    s.add_argument("--bind", default="0.0.0.0")
    s.set_defaults(func=do_serve)

    c = sub.add_parser("console", help="interactive serial console")
    c.add_argument("--port", required=True)
    c.add_argument("--baud", type=int, default=BAUD)
    c.set_defaults(func=do_console)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
