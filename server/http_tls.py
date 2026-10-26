"""TLS HTTPS listener for the device time endpoint and connection checks."""

import logging
import base64
import hashlib
import json
import os
import ssl
import time
from datetime import datetime
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from server.asset_files import read_r2_asset
from server.http_plain import TRANSFER_TIMEOUT, _make_handler as _make_ota_handler

log = logging.getLogger("awair.http_tls")

HANDSHAKE_TIMEOUT = 10
HTTP_TIMEOUT = TRANSFER_TIMEOUT


def make_tls_context(cfg):
    """Build the pinned TLS 1.2 context used by both HTTPS and normal MQTT."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cfg.AWAIR_TLS_CERT, cfg.AWAIR_TLS_KEY)
    # The 2017-era WICED/BCM4343 TLS stack only does TLS1.2 with a narrow
    # cipher set; Python's modern defaults fail its handshake (device err 5035).
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    for setup in (
        lambda: ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256:"
                                "ECDHE-RSA-AES128-SHA256:AES128-SHA256:"
                                "ECDHE-RSA-AES128-SHA:AES128-SHA:@SECLEVEL=1"),
        lambda: ctx.set_ecdh_curve("prime256v1"),  # secp256r1
    ):
        try:
            setup()
        except (ssl.SSLError, ValueError) as exc:
            log.warning("tls setup: %s", exc)
    return ctx


def _bootstrap_image(cfg):
    """Read and validate the current served image, returning bytes and its metadata."""
    try:
        with open(cfg.AWAIR_IMAGE_PATH, "rb") as image_file:
            body = image_file.read()
        with open(os.path.join(cfg.AWAIR_STATE_PATH, "served.json"), encoding="utf-8") as meta_file:
            meta = json.load(meta_file)
    except (OSError, ValueError, TypeError):
        return None

    if not isinstance(meta, dict):
        return None
    sha256 = hashlib.sha256(body).hexdigest()
    md5 = hashlib.md5(body).digest()
    import patch_firmware

    if (meta.get("firmware_version") != patch_firmware.PATCHED_FIRMWARE_VERSION
            or meta.get("sha256") != sha256
            or meta.get("md5") != hashlib.md5(body).hexdigest()
            or meta.get("size") != len(body)
            or meta.get("server_ip") != cfg.AWAIR_SERVER_IP
            or meta.get("https_port") != cfg.AWAIR_TLS_PORT
            or meta.get("mqtt_port") != cfg.AWAIR_MQTT_PORT):
        return None
    return body, meta, base64.b64encode(md5).decode("ascii"), sha256


def time_body(tz_name, now=None):
    """Return the flat /v1.1/time JSON body; tz offset is 0 when tz_name is unknown."""
    now = int(time.time()) if now is None else now
    offset = 0
    try:
        local = datetime.fromtimestamp(now, ZoneInfo(tz_name))
        offset = int(local.utcoffset().total_seconds())
    except (ZoneInfoNotFoundError, ValueError, TypeError, KeyError, OSError):
        pass
    # Flat, unquoted numbers, no nested braces: the device parses this with a naive scanner.
    return (
        '{"utc_in_seconds":%d,"utc_offset_in_seconds":%d,'
        '"dst_offset_in_minutes":0,"dst_on":"","dst_off":""}' % (now, offset)
    ).encode("ascii")


def _make_handler(cfg):
    class TlsHandler(_make_ota_handler(cfg)):
        def setup(self):
            # Handshake here, not in accept(), so a stalled client cannot block the listener.
            self.request.settimeout(HANDSHAKE_TIMEOUT)
            try:
                self.request.do_handshake()
            except OSError as e:
                log.warning("TLS handshake FAILED from %s: %s", self.client_address[0], e)
                raise
            # The handshake timeout is only for establishing TLS. A firmware
            # download can take much longer on the device's slow Wi-Fi link.
            self.request.settimeout(HTTP_TIMEOUT)
            try:
                log.info("TLS ok from %s cipher=%s", self.client_address[0], self.request.cipher())
            except Exception:
                pass
            super().setup()

        def log_message(self, fmt, *args):
            log.info("%s %s", self.client_address[0], fmt % args)

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path == "/bootstrap/firmware":
                return self._bootstrap_firmware()
            if url.path == "/v1.1/time":
                tz = parse_qs(url.query).get("timezone", [""])[0]
                return self._send(200, time_body(tz), [("Content-Type", "application/json")])
            asset = read_r2_asset(url.path)
            if asset is not None:
                body, content_type = asset
                return self._send(200, body, [("Content-Type", content_type)])
            return super().do_GET()

        def _bootstrap_firmware(self):
            image = _bootstrap_image(cfg)
            if image is None:
                return self._send(503, b"Served firmware image is missing or does not match server configuration")
            body, meta, content_md5, sha256 = image
            headers = [
                ("Content-Type", "application/octet-stream"),
                ("Content-MD5", content_md5),
                ("X-Awair-Firmware-Version", meta["firmware_version"]),
                ("X-Awair-Server-Host", cfg.AWAIR_SERVER_IP),
                ("X-Awair-HTTPS-Port", str(cfg.AWAIR_TLS_PORT)),
                ("X-Awair-MQTT-Port", str(cfg.AWAIR_MQTT_PORT)),
                ("X-Awair-Image-SHA256", sha256),
            ]
            return self._send(200, body, headers)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if urlsplit(self.path).path == "/v1/register-device":
                return self._send(200, b'{"success":true}', [("Content-Type", "application/json")])
            return self._send(404)

    return TlsHandler


def serve_tls(cfg, tls_context=None):
    """Serve HTTPS on cfg.AWAIR_BIND_ADDR:cfg.AWAIR_TLS_PORT (blocking)."""
    ctx = tls_context or make_tls_context(cfg)
    server = ThreadingHTTPServer((cfg.AWAIR_BIND_ADDR, cfg.AWAIR_TLS_PORT), _make_handler(cfg))
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    log.info("HTTPS listening on %s:%d", cfg.AWAIR_BIND_ADDR, cfg.AWAIR_TLS_PORT)
    server.serve_forever()
