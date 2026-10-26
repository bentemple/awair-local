"""Startup firmware self-patch, Content-MD5, and TLS certificate generation."""

import base64
import datetime
import hashlib
import json
import os
import subprocess
import tempfile


def _sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _served_path(cfg):
    return os.path.join(cfg.AWAIR_STATE_PATH, "served.json")


def _read_served(cfg):
    """Return the cached served.json dict, or None if missing or unreadable."""
    try:
        with open(_served_path(cfg)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_served(cfg, meta):
    """Write served.json atomically via temp file + rename."""
    path = _served_path(cfg)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(meta, f)
    os.replace(tmp, path)


def ensure_image(cfg):
    """Reuse an image only when stock, patcher, target and output hashes match."""
    import patch_firmware

    # Test and embedding callers may provide a minimal config object. Keep
    # those callers on the patcher's standalone defaults.
    https_port = getattr(cfg, "AWAIR_TLS_PORT", 443)
    mqtt_port = getattr(cfg, "AWAIR_MQTT_PORT", 1883)
    mqtt_reboot_timeout = getattr(cfg, "AWAIR_MQTT_REBOOT_TIMEOUT", None)
    inputs = {
        "server_ip": cfg.AWAIR_SERVER_IP,
        "https_port": https_port,
        "mqtt_port": mqtt_port,
        "mqtt_reboot_timeout": mqtt_reboot_timeout,
        "stock_sha256": _sha256(cfg.AWAIR_STOCK_PATH),
        "patcher_sha256": _sha256(patch_firmware.__file__),
    }
    meta = _read_served(cfg)
    if isinstance(meta, dict) and all(meta.get(k) == v for k, v in inputs.items()):
        try:
            if (meta.get("sha256") == _sha256(cfg.AWAIR_IMAGE_PATH)
                    and meta.get("md5") == _md5_hex(cfg.AWAIR_IMAGE_PATH)):
                return meta
        except OSError:
            pass

    image_dir = os.path.dirname(cfg.AWAIR_IMAGE_PATH) or "."
    os.makedirs(image_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".firmware-", dir=image_dir)
    os.close(fd)
    try:
        report = patch_firmware.patch(
            cfg.AWAIR_STOCK_PATH,
            tmp,
            cfg.AWAIR_SERVER_IP,
            https_port=https_port,
            mqtt_port=mqtt_port,
            mqtt_reboot_timeout=mqtt_reboot_timeout,
        )
        output_sha256 = _sha256(tmp)
        os.replace(tmp, cfg.AWAIR_IMAGE_PATH)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    meta = {
        **inputs,
        "firmware_version": report.firmware_version,
        "stock_firmware_version": report.stock_firmware_version,
        "md5": report.md5_hex,
        "sha256": output_sha256,
        "size": report.size_after,
        "patch_count": len(report.changes),
        "patched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    os.makedirs(cfg.AWAIR_STATE_PATH, exist_ok=True)
    _write_served(cfg, meta)
    return meta


def _md5_hex(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "md5").hexdigest()


def content_md5(path):
    """Return the base64 MD5 digest of the file at path (HTTP Content-MD5 form)."""
    digest = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return base64.b64encode(digest.digest()).decode("ascii")


def ensure_cert(cfg):
    """Generate a self-signed *.awair.is cert and key if either file is missing."""
    if os.path.exists(cfg.AWAIR_TLS_CERT) and os.path.exists(cfg.AWAIR_TLS_KEY):
        return
    os.makedirs(os.path.dirname(cfg.AWAIR_TLS_CERT) or ".", exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cfg.AWAIR_TLS_KEY, "-out", cfg.AWAIR_TLS_CERT,
            "-days", "3650", "-subj", "/CN=*.awair.is",
            "-addext", "subjectAltName=DNS:*.awair.is",
        ],
        check=True,
        capture_output=True,
    )
