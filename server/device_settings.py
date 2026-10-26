"""Read the device's read-only local settings endpoint."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_TIMEOUT = 5.0
_DISPLAY_MODES = frozenset(("score", "clock", "temp", "humid", "co2", "voc", "pm25"))
_LED_MODES = frozenset(("manual", "auto", "sleep"))
_LOCAL_BUILD_RE = re.compile(r"(?P<version>[^+]{1,70})\+local\.(?P<hash>[0-9a-fA-F]{8})\Z")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep a device IP request on the validated peer address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validated_ip(peer_ip: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, str]:
    if not isinstance(peer_ip, str):
        raise ValueError("peer address must be an IP address")
    try:
        address = ipaddress.ip_address(peer_ip.strip())
    except ValueError as exc:
        raise ValueError("peer address must be an IP address") from exc
    # Scoped IPv6 literals require URL zone escaping and can redirect the target
    # interface. The caller supplies the peer IP itself, so accept plain literals.
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise ValueError("scoped IPv6 addresses are not supported")
    host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return address, host


def _normalize_settings(payload: dict) -> dict[str, dict[str, object]]:
    """Keep only values whose shape and command choices are documented."""
    settings: dict[str, dict[str, object]] = {}

    display = payload.get("display")
    if isinstance(display, str) and display in _DISPLAY_MODES:
        # The device's local API serializes display as a quoted string, while
        # the display command and this UI use the mode field. Accept only the
        # same documented mode tokens; do not parse arbitrary embedded JSON.
        settings["display"] = {"mode": display}
    elif isinstance(display, dict):
        normalized = {}
        for field, allowed in (
            ("mode", _DISPLAY_MODES),
            ("temp_unit", frozenset(("c", "f"))),
            ("clock_mode", frozenset(("12hr", "24hr"))),
            ("default_mode", frozenset(("on", "off"))),
        ):
            value = display.get(field)
            if isinstance(value, str) and value in allowed:
                normalized[field] = value
        if normalized:
            settings["display"] = normalized

    led = payload.get("led")
    if isinstance(led, dict):
        normalized = {}
        mode = led.get("mode")
        if isinstance(mode, str) and mode in _LED_MODES:
            normalized["mode"] = mode
        brightness = led.get("brightness")
        if isinstance(brightness, int) and not isinstance(brightness, bool) and 0 <= brightness <= 255:
            normalized["brightness"] = (brightness * 100 + 127) // 255
        elif isinstance(brightness, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", brightness):
            number = int(brightness)
            if number <= 255:
                normalized["brightness"] = (number * 100 + 127) // 255
        if normalized:
            settings["led"] = normalized

    timezone = payload.get("timezone")
    if isinstance(timezone, str) and 0 < len(timezone) <= 30:
        candidate = timezone.replace("\\", "/")
        try:
            ZoneInfo(candidate)
        except (ZoneInfoNotFoundError, ValueError):
            pass
        else:
            settings["timezone"] = {"timezone": candidate}

    # The local endpoint's documented schema does not establish the shapes or
    # current values for preference, score formula, connection monitor, or the
    # sensor-server command; those are intentionally left out.
    return settings


def _repair_timezone_backslash(text: str) -> str | None:
    """Quote the observed raw timezone string, without changing its value."""
    marker = '"timezone":"'
    if text.count(marker) != 1:
        return None
    start = text.index(marker) + len(marker)
    end = text.find('"', start)
    if end < 0 or not text[end:].startswith('","display":'):
        return None
    raw_timezone = text[start:end]
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-/\\"
    if "\\" not in raw_timezone or not raw_timezone or any(char not in allowed for char in raw_timezone):
        return None
    candidate = raw_timezone.replace("\\", "/")
    if len(candidate) > 30:
        return None
    try:
        ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, ValueError):
        return None
    escaped_value = json.dumps(raw_timezone)[1:-1]
    return text[:start] + escaped_value + text[end:]


def _get_json(url: str, timeout: float) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    )
    with opener.open(request, timeout=timeout) as response:
        body = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(body) > _MAX_RESPONSE_BYTES:
        raise ValueError("device response is too large")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("device returned invalid JSON") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        repaired = _repair_timezone_backslash(text)
        if repaired is not None:
            try:
                payload = json.loads(repaired)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict):
                return payload
        # Include a location so malformed firmware output can be diagnosed
        # without echoing any potentially identifying response content.
        raise ValueError(
            f"device returned invalid JSON at line {exc.lineno}, column {exc.colno}"
        ) from exc
    if not isinstance(payload, dict):
        raise ValueError("device response must be a JSON object")
    return payload


def read_device_settings(peer_ip: str, timeout: float = 1.5) -> dict:
    """Read and normalize settings from a device peer IP.

    This only contacts the literal IP supplied by the caller. The request is
    direct, does not follow redirects or use proxy environment variables, and
    has bounded timeout and response size.
    """
    result: dict[str, object] = {"settings": {}}
    try:
        _, host = _validated_ip(peer_ip)
    except ValueError as exc:
        result["error"] = str(exc)
        return result

    try:
        requested_timeout = float(timeout)
        if not math.isfinite(requested_timeout) or requested_timeout <= 0:
            raise ValueError
        bounded_timeout = min(requested_timeout, _MAX_TIMEOUT)
    except (TypeError, ValueError, OverflowError):
        result["error"] = "timeout must be a positive number"
        return result

    url = f"http://{host}:80/settings/config/data"
    try:
        payload = _get_json(url, bounded_timeout)
    except urllib.error.HTTPError as exc:
        exc.close()
        result["error"] = f"device returned HTTP {exc.code}"
        return result
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            result["error"] = "device request timed out"
            return result
        result["error"] = "device request failed"
        return result
    except TimeoutError:
        result["error"] = "device request timed out"
        return result
    except (OSError, ValueError) as exc:
        result["error"] = str(exc) or "device request failed"
        return result

    reported_timezone = payload.get("timezone")
    result["settings"] = _normalize_settings(payload)
    normalized_timezone = result["settings"].get("timezone", {}).get("timezone")
    if isinstance(reported_timezone, str) and "\\" in reported_timezone and normalized_timezone:
        result["notes"] = [
            "The device reported a backslash in its time zone. Send the selected time zone to save the correction."
        ]

    version = payload.get("fw_version")
    if not isinstance(version, str):
        version = payload.get("firmware_version")
    if isinstance(version, str) and 0 < len(version) <= 80 and version.strip() == version:
        local_build = _LOCAL_BUILD_RE.fullmatch(version)
        if local_build:
            result["firmware_version"] = local_build.group("version")
            result["firmware_hash"] = local_build.group("hash").lower()
        else:
            result["firmware_version"] = version

    # No separate hash field is currently documented or captured for this
    # local API. Never derive a hash from an image served by this stack.
    return result
