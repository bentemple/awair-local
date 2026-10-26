"""Shared firmware-download routes used by the HTTPS listener."""

import base64
import json
import hashlib
import logging
import os
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

log = logging.getLogger("awair.http_plain")
_served_lock = threading.Lock()
_devices_lock = threading.Lock()
MAX_IMAGE_SIZE = 786432
TRANSFER_TIMEOUT = 120
WRITE_CHUNK_SIZE = 4096
_VERSION_RE = re.compile(r"\A\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\Z")
# Label form the server itself hands out as X-CURR-VER; devices may echo it back.
_LOCAL_LABEL_RE = re.compile(r"\A\d+\.\d+\.\d+\+local\.[0-9a-f]{8}\Z")


def _targets_path(cfg):
    return os.path.join(cfg.AWAIR_STATE_PATH, "ota_targets.json")


def _read_targets(cfg):
    try:
        with open(_targets_path(cfg)) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_targets(cfg, targets):
    path = _targets_path(cfg)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(targets, f, sort_keys=True)
    os.replace(tmp, path)


def arm_target_ota(cfg, device_id, peer_ip, md5):
    """Allow one image GET from the current MQTT peer for this device and MD5."""
    with _served_lock:
        targets = _read_targets(cfg)
        # Repeating Update resets only this device's permit; other pending permits
        # remain intact even when they refer to the same image digest.
        targets[str(device_id)] = {"peer_ip": str(peer_ip), "md5": str(md5), "served": False}
        _write_targets(cfg, targets)


def cancel_target_ota(cfg, device_id, md5):
    """Remove a just-armed request after its MQTT command could not be sent."""
    with _served_lock:
        targets = _read_targets(cfg)
        entry = targets.get(str(device_id))
        if isinstance(entry, dict) and entry.get("md5") == md5 and not entry.get("served"):
            del targets[str(device_id)]
            _write_targets(cfg, targets)


def record_device(cfg, device_id, path, client_ip, reported_version=None):
    """Merge last-seen data (and a valid reported version, never "force") into devices.json."""
    dev_path = os.path.join(cfg.AWAIR_STATE_PATH, "devices.json")
    with _devices_lock:
        try:
            with open(dev_path) as f:
                devices = json.load(f)
        except (OSError, ValueError):
            devices = {}
        if not isinstance(devices, dict):
            devices = {}
        entry = devices.get(str(device_id))
        entry = dict(entry) if isinstance(entry, dict) else {}
        entry["last_seen_iso"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        entry["last_path"] = str(path)
        entry["last_ip"] = str(client_ip)
        if (isinstance(reported_version, str) and reported_version != "force"
                and (_VERSION_RE.fullmatch(reported_version)
                     or _LOCAL_LABEL_RE.fullmatch(reported_version))):
            entry["reported_version"] = reported_version
        devices[str(device_id)] = entry
        os.makedirs(os.path.dirname(dev_path) or ".", exist_ok=True)
        tmp = dev_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(devices, f, sort_keys=True)
        os.replace(tmp, dev_path)


def _make_handler(cfg):
    class PlainHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            log.info("%s %s", self.client_address[0], fmt % args)

        def _send(self, status, body=b"", headers=()):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Connection", "close")
            if status != 204:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                previous_timeout = self.connection.gettimeout()
                self.connection.settimeout(TRANSFER_TIMEOUT)
                try:
                    view = memoryview(body)
                    for offset in range(0, len(view), WRITE_CHUNK_SIZE):
                        self.wfile.write(view[offset:offset + WRITE_CHUNK_SIZE])
                finally:
                    self.connection.settimeout(previous_timeout)
            self.close_connection = True

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path == "/firmwares/default":
                return self._firmware()
            parts = url.path.strip("/").split("/")
            if (len(parts) == 5 and parts[0] == "v2" and parts[1] == "devices"
                    and parts[4] == "upgrade"):
                return self._normal_upgrade(parts[2], parts[3], parse_qs(url.query, keep_blank_values=True))
            self._send(404)

        def _normal_upgrade(self, model, device_id, query):
            if model != "awair-element" or not re.fullmatch(r"[0-9]+", device_id):
                return self._send(404)
            if query.get("type") != ["awair-element"]:
                return self._send(404)
            versions = query.get("version")
            if not versions or len(versions) != 1:
                return self._send(404)
            # Query decoders treat a literal '+' as a space; firmware build
            # labels use '+' for SemVer local metadata, so accept either form.
            requested_version = versions[0].replace(" ", "+")
            try:
                record_device(cfg, device_id, self.path, self.client_address[0],
                              reported_version=requested_version)
            except Exception:  # recording must never break the OTA response
                log.exception("could not record device %s", device_id)

            # Read once so the digest used to authorize delivery is guaranteed to
            # describe the exact bytes sent on this response.
            try:
                with open(cfg.AWAIR_IMAGE_PATH, "rb") as image_file:
                    body = image_file.read(MAX_IMAGE_SIZE + 1)
                with open(os.path.join(cfg.AWAIR_STATE_PATH, "served.json"), encoding="utf-8") as meta_file:
                    metadata = json.load(meta_file)
            except OSError:
                return self._send(404)
            except (ValueError, TypeError):
                return self._send(503, b"Firmware metadata is unavailable")
            if len(body) > MAX_IMAGE_SIZE:
                return self._send(413)
            if not isinstance(metadata, dict):
                return self._send(503, b"Firmware metadata is unavailable")

            image_md5 = hashlib.md5(body).digest()
            md5 = base64.b64encode(image_md5).decode("ascii")
            sha256 = hashlib.sha256(body).hexdigest()
            firmware_version = metadata.get("firmware_version")
            if (not isinstance(firmware_version, str)
                    or not _VERSION_RE.fullmatch(firmware_version)
                    or metadata.get("sha256") != sha256
                    or metadata.get("md5") != image_md5.hex()
                    or metadata.get("size") != len(body)):
                return self._send(503, b"Firmware metadata does not match the current image")
            current_version = f"{firmware_version}+local.{sha256[:8]}"
            if len(current_version) > 31:
                return self._send(503, b"Firmware version label is too long")
            if requested_version != "force" and requested_version in (firmware_version, current_version):
                return self._send(204)

            return self._send(200, body, [
                ("Content-Type", "application/octet-stream"),
                ("Content-MD5", md5),
                ("X-CURR-VER", current_version),
            ])

        def _firmware(self):
            # The factory migration URL is intentionally public and repeatable.
            try:
                with open(cfg.AWAIR_IMAGE_PATH, "rb") as f:
                    body = f.read()
            except OSError:
                return self._send(404)
            md5 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
            headers = [
                ("Content-Type", "application/octet-stream"),
                ("Content-MD5", md5),
            ]
            try:
                with open(os.path.join(cfg.AWAIR_STATE_PATH, "served.json"), encoding="utf-8") as meta_file:
                    metadata = json.load(meta_file)
                version = metadata.get("firmware_version") if isinstance(metadata, dict) else None
                sha256 = hashlib.sha256(body).hexdigest()
                if (isinstance(version, str) and _VERSION_RE.fullmatch(version)
                        and metadata.get("sha256") == sha256
                        and metadata.get("md5") == hashlib.md5(body).hexdigest()
                        and metadata.get("size") == len(body)):
                    label = f"{version}+local.{sha256[:8]}"
                    if len(label) <= 31:
                        headers.append(("X-CURR-VER", label))
            except (OSError, ValueError, TypeError):
                pass
            return self._send(200, body, headers)

    return PlainHandler
