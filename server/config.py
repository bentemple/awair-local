"""Environment-driven configuration for the local server."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    AWAIR_SERVER_IP: str
    AWAIR_BIND_ADDR: str
    AWAIR_TLS_PORT: int
    AWAIR_MQTT_PORT: int
    AWAIR_MQTT_REBOOT_TIMEOUT: int | None
    AWAIR_MQTT_MODE: str
    AWAIR_MQTT_UPSTREAM: str
    AWAIR_IMAGE_PATH: str
    AWAIR_STOCK_PATH: str
    AWAIR_STATE_PATH: str
    AWAIR_TLS_CERT: str
    AWAIR_TLS_KEY: str
    AWAIR_LOG_LEVEL: str
    AWAIR_ADMIN_PORT: str
    AWAIR_ADMIN_KEY: str


def parse_upstream(value):
    """Parse 'host:port' -> (host, int port); 'none' or '' -> None."""
    if value in ("", "none"):
        return None
    host, sep, port = value.rpartition(":")
    if not sep or not host:
        raise ValueError(f"AWAIR_MQTT_UPSTREAM must be host:port, got {value!r}")
    return host, int(port)


def _parse_port(name, value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer TCP port, got {value!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535, got {port}")
    return port


MQTT_REBOOT_TIMEOUT_DEFAULT = 300


def _parse_reboot_timeout(value):
    """Parse '' -> 300 default, 'off' -> None, positive integer string -> int seconds."""
    text = value.strip()
    if text == "":
        return MQTT_REBOOT_TIMEOUT_DEFAULT
    if text.lower() == "off":
        return None
    try:
        seconds = int(text)
    except ValueError:
        raise ValueError(
            f"AWAIR_MQTT_REBOOT_TIMEOUT must be 'off' or a positive integer, got {value!r}"
        ) from None
    if seconds <= 0:
        raise ValueError(f"AWAIR_MQTT_REBOOT_TIMEOUT must be positive, got {seconds}")
    return seconds


def load_config(environ=None):
    """Read AWAIR_* env vars -> Config; raises ValueError on bad values."""
    env = os.environ if environ is None else environ
    server_ip = env.get("AWAIR_SERVER_IP", "").strip()
    if not server_ip:
        raise ValueError("AWAIR_SERVER_IP is required")

    mode = env.get("AWAIR_MQTT_MODE", "bundled")
    upstream = env.get("AWAIR_MQTT_UPSTREAM", "none")
    if mode not in ("bundled", "external"):
        raise ValueError(f"AWAIR_MQTT_MODE must be bundled or external, got {mode!r}")
    if mode == "external" and parse_upstream(upstream) is None:
        raise ValueError("AWAIR_MQTT_MODE=external requires AWAIR_MQTT_UPSTREAM=host:port")

    state = env.get("AWAIR_STATE_PATH", "/state")
    tls_port = _parse_port("AWAIR_TLS_PORT", env.get("AWAIR_TLS_PORT", "8443"))
    mqtt_port = _parse_port("AWAIR_MQTT_PORT", env.get("AWAIR_MQTT_PORT", "1883"))
    reboot_timeout = _parse_reboot_timeout(env.get("AWAIR_MQTT_REBOOT_TIMEOUT", ""))
    return Config(
        AWAIR_SERVER_IP=server_ip,
        AWAIR_BIND_ADDR=env.get("AWAIR_BIND_ADDR", "0.0.0.0"),
        AWAIR_TLS_PORT=tls_port,
        AWAIR_MQTT_PORT=mqtt_port,
        AWAIR_MQTT_REBOOT_TIMEOUT=reboot_timeout,
        AWAIR_MQTT_MODE=mode,
        AWAIR_MQTT_UPSTREAM=upstream,
        AWAIR_IMAGE_PATH=env.get("AWAIR_IMAGE_PATH", os.path.join(state, "custom.bin")),
        AWAIR_STOCK_PATH=env.get("AWAIR_STOCK_PATH", "/app/stock/awair-element-1.6.1.elf"),
        AWAIR_STATE_PATH=state,
        AWAIR_TLS_CERT=env.get("AWAIR_TLS_CERT", os.path.join(state, "server.crt")),
        AWAIR_TLS_KEY=env.get("AWAIR_TLS_KEY", os.path.join(state, "server.key")),
        AWAIR_LOG_LEVEL=env.get("AWAIR_LOG_LEVEL", "info").upper(),
        AWAIR_ADMIN_PORT=env.get("AWAIR_ADMIN_PORT", "8081"),
        AWAIR_ADMIN_KEY=env.get("AWAIR_ADMIN_KEY", ""),
    )
