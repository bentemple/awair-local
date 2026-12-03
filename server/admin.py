"""Admin web UI: per-device console, OTA confirmation, MQTT settings commands. Stdlib only, LAN use."""

import hmac
import html
import ipaddress
import json
import os
import re
import zoneinfo
from datetime import datetime
from server.mqtt_broker import BROKER_REGISTRY, _topic_matches
from server.device_settings import read_device_settings
from server.heap_monitor import classify_heap, heap_trend, read_heap_state
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
MAX_BODY = 65536
MAX_TEXT = 64
OTA_COMMAND = "ota-upgrade"
SETTINGS_BANNER = "Current device settings load when this page opens."
SET_NETWORK_COMMAND = "set-network"
WIFI_SECURITY = ("None", "WEP-PSK", "WEP-SHARED", "WPA-TKIP-PSK", "WPA-AES-PSK", "WPA-MIXED-PSK",
                 "WPA2-AES-PSK", "WPA2-TKIP-PSK", "WPA2-MIXED-PSK")
WIFI_WPA_SECURITY = ("WPA-TKIP-PSK", "WPA-AES-PSK", "WPA-MIXED-PSK",
                     "WPA2-AES-PSK", "WPA2-TKIP-PSK", "WPA2-MIXED-PSK")
WIFI_DEFAULT_SECURITY = "WPA2-AES-PSK"

CSS = """
body{font-family:system-ui,sans-serif;margin:0 auto;max-width:44em;padding:16px;color:#111;background:#fff}
h1{font-size:1.4em}h2{font-size:1.1em;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:1.5em}
h3{font-size:1em;margin:0 0 6px}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:4px;vertical-align:top}
input,select{font-size:1em;padding:4px;max-width:100%;box-sizing:border-box}
button{font-size:1em;padding:6px 12px;margin-top:6px}
a{color:#05a}
.note{border:2px solid #b60;background:#fff7e6;padding:10px;margin-top:1.5em}
.banner{border:2px solid #b60;background:#fff7e6;padding:10px;margin:10px 0}
.card{border:1px solid #ccc;border-radius:6px;padding:10px 12px;margin:10px 0}
.card label{display:block;margin:4px 0}
.setting-cards{columns:16em;column-gap:10px}
.setting-cards>.card{break-inside:avoid;margin:0 0 10px}
.pair{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(18em,1fr));align-items:start}
.pair>.card{margin:0}
details{margin:1.5em 0}summary{cursor:pointer;font-weight:600}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:.85em;border:1px solid #888}
.badge.online{background:#e6f6e6;border-color:#2a7}.badge.offline{background:#f2f2f2;border-color:#888}
.heap-ok{color:#1a7f37;font-weight:600}.heap-warn{color:#9a6700;font-weight:600}.heap-low{color:#b00;font-weight:600}
.danger{background:#fbe9e9;border:2px solid #b00;color:#b00;border-radius:4px}
.muted{color:#666;font-size:.9em}.err{color:#b00}
.form-status{min-height:1.2em;margin:6px 0 0}.form-status.err{color:#b00}
.settings-summary{padding:8px;background:#f6f8fa;border-radius:4px}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
@media (min-width:60em){body{max-width:74em}}
"""

DISPLAY_MODES = ("score", "clock", "temp", "humid", "co2", "voc", "pm25")
LED_MODES = ("manual", "auto", "sleep")
PREFERENCES = ("general", "productivity", "sleep", "allergy", "baby")
SCORE_RULES = ("linear", "pollution-emphasized")
SYSCTRL_COMMANDS = ("reboot", "voc-cal-reset", "factory-reset", "time-sync", "rsync")
DESTRUCTIVE_SYSCTRL = ("reboot", "factory-reset")

# Fallback used only when no IANA tz database is available (slim images without tzdata).
_FALLBACK_TIMEZONES = (
    "UTC", "America/Los_Angeles", "America/Denver", "America/Chicago",
    "America/New_York", "America/Sao_Paulo", "Europe/London", "Europe/Paris",
    "Europe/Berlin", "Europe/Moscow", "Asia/Dubai", "Asia/Kolkata",
    "Asia/Shanghai", "Asia/Tokyo", "Australia/Sydney", "Pacific/Auckland",
)


def _load_timezones():
    """IANA zone names <=30 chars (the firmware limit), sorted; fallback if no tz database."""
    try:
        zones = sorted(z for z in zoneinfo.available_timezones() if len(z) <= 30)
    except Exception:
        zones = []
    return tuple(zones) if zones else _FALLBACK_TIMEZONES


TIMEZONES = _load_timezones()
TIMEZONE_SET = frozenset(TIMEZONES)


def _zone_offset_seconds(name):
    """Current UTC offset of an IANA zone in seconds (DST-aware), or 0 if the zone has no data."""
    try:
        offset = datetime.now(zoneinfo.ZoneInfo(name)).utcoffset()
    except Exception:
        return 0
    return int(offset.total_seconds()) if offset else 0


def _read_json(path, default):
    """Return the parsed JSON object at path, or default if missing or unreadable."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return default
    return data if isinstance(data, dict) else default


def _write_json(path, obj):
    """Write obj to path atomically via temp file + rename."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _clean(text):
    """Strip whitespace and non-printable characters, cap at MAX_TEXT."""
    return "".join(ch for ch in text.strip() if ch.isprintable())[:MAX_TEXT]


def _page(title, body):
    """Wrap body HTML in the shared page skeleton."""
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{html.escape(title)}</title><style>{CSS}</style>"
        "<script defer src=\"/admin.js\"></script></head><body>" + body + "</body></html>"
    )


def _login_html(error=""):
    """Return the login form page."""
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return _page("Awair admin login", (
        "<h1>Awair admin</h1>" + err +
        "<form method=\"post\" action=\"/login\">"
        "<label>Admin key <input type=\"password\" name=\"key\" autofocus></label> "
        "<button type=\"submit\">Log in</button></form>"
    ))


def _device_id(value):
    """Return value if it is a decimal device id, else raise ValueError."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value):
        raise ValueError("device id must be decimal digits")
    return value


def _choice(form, field, allowed, blank=False):
    """Return form[field] if it is in allowed, None for a blank optional field, else raise ValueError."""
    value = form.get(field, "").strip()
    if value == "" and blank:
        return None
    if value not in allowed:
        raise ValueError(f"invalid value for {field}")
    return value


def _int_field(form, field, lo, hi):
    """Return form[field] as an int within [lo, hi], else raise ValueError."""
    value = form.get(field, "").strip()
    if not re.fullmatch(r"-?[0-9]{1,10}", value) or not lo <= int(value) <= hi:
        raise ValueError(f"{field} must be an integer from {lo} to {hi}")
    return int(value)


def _bool_field(form, field):
    """Return form[field] as a bool from the values true/false."""
    return _choice(form, field, ("true", "false")) == "true"


def _build_display(form):
    """Return the display payload with only the fields the user set."""
    payload = {}
    for field, allowed in (("mode", DISPLAY_MODES), ("temp_unit", ("c", "f")),
                           ("clock_mode", ("12hr", "24hr")), ("default_mode", ("on", "off"))):
        value = _choice(form, field, allowed, blank=True)
        if value is not None:
            payload[field] = value
    if not payload:
        raise ValueError("choose at least one display setting")
    return payload


def _build_led(form):
    """Return the LED payload."""
    return {"mode": _choice(form, "mode", LED_MODES),
            "brightness": _int_field(form, "brightness", 0, 100)}


def _build_preference(form):
    """Return the preference payload."""
    return {"preference": _choice(form, "preference", PREFERENCES)}


def _build_score(form):
    """Return the air quality score formula payload."""
    return {"rule": _choice(form, "rule", SCORE_RULES)}


def _build_timezone(form):
    """Return the time zone payload; utc_offset is derived from the selected zone (seconds)."""
    tz = _choice(form, "timezone", TIMEZONE_SET)
    return {"timezone": tz, "utc_offset": _zone_offset_seconds(tz)}


def _build_connection_monitor(form):
    """Return the connection monitor payload."""
    return {"enable": _bool_field(form, "enable")}


def _build_sensor_server(form):
    """Return the sensor server payload."""
    return {"enable": _bool_field(form, "enable"), "disable_mdns": _bool_field(form, "disable_mdns")}


def _build_sysctrl(form):
    """Return the system control payload."""
    return {"command": _choice(form, "command", SYSCTRL_COMMANDS)}


# route -> (MQTT command name, payload builder)
COMMANDS = {
    "display": ("display", _build_display),
    "led": ("led", _build_led),
    "preference": ("preference", _build_preference),
    "score-formula": ("score-formula", _build_score),
    "timezone": ("setTimezone", _build_timezone),
    "connection-monitor": ("connection-monitor", _build_connection_monitor),
    "sensor-server": ("sensor-server", _build_sensor_server),
    "sysctrl": ("sysctrl", _build_sysctrl),
}


def _command_topic(device_id, command):
    """Return the MQTT command topic for a device."""
    return f"device/awair-element/{device_id}/command/{command}"


def _command_blocker(cfg, device_id, command, mqtt):
    """Return why a command cannot be sent to device_id now, or None when it can."""
    if cfg.AWAIR_MQTT_MODE != "bundled":
        return "targeted commands are unavailable in external MQTT mode"
    if mqtt is None:
        return f"device {device_id} is offline"
    topic = _command_topic(device_id, command)
    if not any(_topic_matches(filter_, topic) for filter_ in mqtt["subscriptions"]):
        return f"device {device_id} is online but is not subscribed to {topic}"
    return None


def _ota_blocker(cfg, device_id, mqtt):
    """Return why an OTA update cannot be sent now, or None when it can."""
    reason = _command_blocker(cfg, device_id, OTA_COMMAND, mqtt)
    if reason is None and not os.path.isfile(cfg.AWAIR_IMAGE_PATH):
        return "firmware image is missing"
    return reason


def _send_command(cfg, device_id, command, payload):
    """Publish payload as compact JSON and return whether its receipt was acknowledged."""
    mqtt = BROKER_REGISTRY.status().get(device_id)
    reason = _command_blocker(cfg, device_id, command, mqtt)
    if reason:
        raise ValueError(reason)
    body = json.dumps(payload, separators=(",", ":")).encode()
    sent, acknowledged, reason = BROKER_REGISTRY.publish_with_receipt(
        device_id, _command_topic(device_id, command), body,
        expected_peer=mqtt["peer"])
    if not sent:
        raise ValueError(f"command was not sent: {reason}")
    return acknowledged, reason


def _delivery_message(device_id, acknowledged, reason=""):
    """Describe device receipt without claiming that it applied a command."""
    if acknowledged:
        return f"Sent to device {device_id}; device receipt confirmed.", ""
    detail = f" ({reason})" if reason else ""
    return (f"Sent to device {device_id}; delivery receipt not confirmed{detail}.",
            "Warning: delivery receipt was not confirmed.")


def _reported_build_hash(version):
    """Return the explicit eight-character local build label, if present."""
    match = re.search(r"\+local\.([0-9a-fA-F]{8})(?:\b|$)", str(version))
    return match.group(1) if match else "not reported"


def _status_label(cfg, mqtt):
    """Return the online/offline/external status text for a device."""
    if cfg.AWAIR_MQTT_MODE != "bundled":
        return "unavailable (external mode)"
    return "offline" if mqtt is None else "online"


def _badge(status):
    """Return a status badge for a status label."""
    cls = status if status in ("online", "offline") else "offline"
    return f"<span class=\"badge {cls}\">{html.escape(status)}</span>"


def _subscriptions_html(mqtt):
    """Return escaped subscription filters joined with line breaks."""
    if mqtt is None:
        return ""
    if not mqtt["subscriptions"]:
        return "<span class=\"muted\">no subscriptions</span>"
    return "<br>".join(html.escape(filter_) for filter_ in mqtt["subscriptions"])


def _device_info(devices, device_id):
    """Return the devices.json entry for device_id, or an empty dict."""
    info = devices.get(device_id)
    return info if isinstance(info, dict) else {}


def _device_ip(info, mqtt):
    """Return the current MQTT peer IP, falling back to the last recorded IP."""
    peer = mqtt.get("peer") if mqtt else None
    candidate = peer[0] if isinstance(peer, (tuple, list)) and peer else None
    candidate = candidate or info.get("last_ip")
    return html.escape(str(candidate)) if candidate else '<span class="muted">unknown</span>'


def _heap_cell(samples, cfg, now=None):
    """Return the free-heap cell: current KB with a 1 h trend, or gray n/a when unknown."""
    heap = samples[-1][1] if samples else None
    level = classify_heap(heap, getattr(cfg, "AWAIR_HEAP_GREEN_KB", 60),
                          getattr(cfg, "AWAIR_HEAP_YELLOW_KB", 30))
    if level is None:
        return "<span class=\"muted\">n/a</span>"
    delta = heap_trend(samples, now)
    trend = ""
    if delta is not None:
        sign = "+" if delta >= 0 else "\u2212"
        trend = f" <span class=\"muted\">{sign}{abs(delta) / 1024:.1f} KB/h</span>"
    return f"<span class=\"heap-{level}\">{heap / 1024:.0f} KB</span>{trend}"


def _select(name, values, blank_label=None, setting_field=None, selected=None):
    """Return a select element over values, with an optional blank first option."""
    options = [f'<option value="">{html.escape(blank_label)}</option>'] if blank_label is not None else []
    options += [f'<option value="{html.escape(v)}"{" selected" if v == selected else ""}>{html.escape(v)}</option>'
                for v in values]
    field_attr = f' data-setting-field="{html.escape(setting_field)}"' if setting_field else ""
    return f'<select name="{html.escape(name)}"{field_attr}>' + "".join(options) + "</select>"


def _build_wifi(form):
    """Return the set-network payload for wifi_ssid, wifi_key and wifi_security, or raise ValueError.

    Length limits are checked in bytes. Error text names the field, never its value.
    """
    ssid = form.get("wifi_ssid", "")
    password = form.get("wifi_key", "")
    security = _choice(form, "wifi_security", WIFI_SECURITY)
    if not ssid or len(ssid.encode()) > 31:
        raise ValueError("Wi-Fi SSID must be 1 to 31 bytes")
    if len(password.encode()) > 63:
        raise ValueError("Wi-Fi passphrase must be at most 63 bytes")
    if security in WIFI_WPA_SECURITY and len(password.encode()) < 8:
        raise ValueError("WPA passphrase must be 8 to 63 bytes")
    return {"SSID": ssid, "password": password, "security": security, "fallback": True}


def _wifi_fields(ssid="", security=WIFI_DEFAULT_SECURITY):
    """Return the SSID, passphrase and security inputs shared by the Wi-Fi forms."""
    return ("<label>Wi-Fi SSID <input name=\"wifi_ssid\" maxlength=\"31\" "
            f"value=\"{html.escape(ssid)}\" required></label>"
            "<label>Passphrase <input type=\"password\" name=\"wifi_key\" maxlength=\"63\" autocomplete=\"off\"></label>"
            f"<label>Security {_select('wifi_security', WIFI_SECURITY, selected=security)}</label>")


def _device_ids(*sources):
    """Return the sorted decimal device ids found in any of the given mappings."""
    return sorted({i for source in sources for i in source if re.fullmatch(r"[0-9]{1,20}", i)}, key=int)


def _reviewed_device_ids(form):
    """Return the deduplicated numeric ids from the devices field, or raise ValueError when none."""
    reviewed = list(dict.fromkeys(
        i for i in form.get("devices", "").split(",") if re.fullmatch(r"[0-9]{1,20}", i)))
    if not reviewed:
        raise ValueError("no reviewed devices to update")
    return reviewed


def _ssid_telemetry_note(devices):
    """Return the UI line saying whether bulk Wi-Fi skips devices already on the target network."""
    if any("wifi_ssid" in info for info in devices.values() if isinstance(info, dict)):
        return "Devices already on the target network are skipped."
    return "Devices do not report their current Wi-Fi network, so every online device is sent the change."


def _plan_wifi_all(cfg, device_ids, devices, ssid):
    """Return (device_id, action, reason) per device, action in send, skipped or blocked.

    Skips a device only when devices.json records a wifi_ssid equal to ssid. No code writes
    wifi_ssid yet, so today every online device gets send.
    """
    mqtt_status = BROKER_REGISTRY.status()
    plan = []
    for device_id in device_ids:
        reason = _command_blocker(cfg, device_id, SET_NETWORK_COMMAND, mqtt_status.get(device_id))
        if reason:
            plan.append((device_id, "blocked", reason))
        elif _device_info(devices, device_id).get("wifi_ssid") == ssid:
            plan.append((device_id, "skipped", f"already on {ssid}"))
        else:
            plan.append((device_id, "send", ""))
    return plan


def _plan_ota_all(cfg, device_ids):
    """Return (device_id, action, reason) per device, action in send or blocked."""
    mqtt_status = BROKER_REGISTRY.status()
    plan = []
    for device_id in device_ids:
        reason = _ota_blocker(cfg, device_id, mqtt_status.get(device_id))
        plan.append((device_id, "blocked" if reason else "send", reason or ""))
    return plan


def _make_handler(cfg, key, log):
    """Return a request handler class bound to cfg, the admin key and log."""
    state = cfg.AWAIR_STATE_PATH
    names_path = os.path.join(state, "names.json")
    served_path = os.path.join(state, "served.json")
    devices_path = os.path.join(state, "devices.json")
    heap_path = os.path.join(state, "heap.json")
    esc = html.escape

    class AdminHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            log.info("%s %s", self.client_address[0], fmt % args)

        def handle_one_request(self):
            # A client that speaks TLS to this plain-HTTP port sends a ClientHello (first byte
            # 0x16). Drop it quietly instead of logging the handshake bytes as a bad request.
            try:
                if self.rfile.peek(1)[:1] == b"\x16":
                    self.close_connection = True
                    return
            except (OSError, ValueError):
                self.close_connection = True
                return
            super().handle_one_request()

        def _send(self, status, body=b"", ctype="text/html; charset=utf-8", headers=()):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Cache-Control", "no-store")
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _html(self, status, page, headers=()):
            self._send(status, page.encode(), headers=headers)

        def _redirect(self, location, headers=()):
            self._send(303, b"", headers=[("Location", location), *headers])

        def _authed(self):
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "admin":
                    return hmac.compare_digest(value.encode(), key.encode())
            return False

        def _unauthorized(self):
            if self._wants_json():
                return self._json(401, {"error": "Login required."}, headers=[("Location", "/login")])
            page = _page("Login required", "<p>Login required. <a href=\"/login\">Log in</a></p>"
                         "<meta http-equiv=\"refresh\" content=\"0;url=/login\">")
            self._html(401, page, headers=[("Location", "/login")])

        def _wants_json(self):
            return "application/json" in self.headers.get("Accept", "")

        def _json(self, status, obj, headers=()):
            self._send(status, json.dumps(obj).encode(), "application/json; charset=utf-8", headers)

        def _form(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("request body too large")
            raw = self.rfile.read(length).decode("utf-8", "replace")
            return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/admin.js":
                try:
                    with open(os.path.join(os.path.dirname(__file__), "admin.js"), "rb") as f:
                        return self._send(200, f.read(), "text/javascript; charset=utf-8")
                except OSError:
                    return self._send(404, b"not found", "text/plain; charset=utf-8")
            if path == "/login":
                return self._html(200, _login_html())
            if not self._authed():
                return self._unauthorized()
            if path == "/":
                return self._html(200, self._dashboard())
            settings = re.fullmatch(r"/device/([0-9]{1,20})/settings", path)
            if settings:
                return self._device_settings_get(settings.group(1))
            device = re.fullmatch(r"/device/([0-9]{1,20})", path)
            if device:
                return self._html(200, self._device_page(device.group(1)))
            self._send(404, b"not found", "text/plain; charset=utf-8")

        def do_POST(self):
            path = urlsplit(self.path).path
            if path == "/login":
                return self._login_post()
            if not self._authed():
                return self._unauthorized()
            routes = {
                "/names": self._names_post,
                "/rename": self._rename_post,
                "/ota/confirm": self._ota_confirm_post,
                "/ota/update": self._ota_update_post,
                "/wifi": self._wifi_post,
                "/wifi/all": self._wifi_all_post,
                "/ota/all": self._ota_all_post,
                "/logout": self._logout_post,
            }
            command = path[len("/cmd/"):] if path.startswith("/cmd/") else None
            if command in COMMANDS:
                handler = lambda: self._command_post(command)  # noqa: E731
            else:
                handler = routes.get(path)
            if handler is None:
                return self._send(404, b"not found", "text/plain; charset=utf-8")
            try:
                handler()
            except ValueError as exc:
                if command in COMMANDS and self._wants_json():
                    return self._json(400, {"error": str(exc)})
                self._html(400, _page("Bad request", f"<p class=\"err\">{esc(str(exc))}</p>"))

        def _login_post(self):
            form = self._form()
            if hmac.compare_digest(form.get("key", "").encode(), key.encode()):
                cookie = f"admin={key}; Path=/; HttpOnly; SameSite=Strict"
                return self._redirect("/", headers=[("Set-Cookie", cookie)])
            self._html(401, _login_html("Wrong key."))

        def _logout_post(self):
            cookie = "admin=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
            self._redirect("/login", headers=[("Set-Cookie", cookie)])

        def _device_settings_get(self, device_id):
            """Read settings only from a broker peer or a previously recorded device IP."""
            mqtt = BROKER_REGISTRY.status().get(device_id)
            devices = _read_json(devices_path, {})
            info = _device_info(devices, device_id)
            candidate = mqtt.get("peer", (None,))[0] if mqtt else info.get("last_ip")
            try:
                peer_ip = str(ipaddress.ip_address(candidate))
            except (ValueError, TypeError):
                return self._json(200, {"settings": {}, "error": "No valid device IP is available."})
            try:
                result = read_device_settings(peer_ip, timeout=1.5)
            except Exception:
                result = {"settings": {}, "error": "Could not read device settings."}
            if not isinstance(result, dict):
                result = {"settings": {}, "error": "Could not read device settings."}
            # The helper validates all settings; return only its documented fields.
            response = {"settings": result.get("settings", {})}
            for field in ("firmware_version", "firmware_hash", "error"):
                value = result.get(field)
                if isinstance(value, str) and value:
                    response[field] = value
            notes = result.get("notes")
            if isinstance(notes, list):
                response["notes"] = [note for note in notes if isinstance(note, str)]
            return self._json(200, response)

        def _names_post(self):
            form = self._form()
            names = {}
            for field, value in form.items():
                dev = field[len("name_"):] if field.startswith("name_") else ""
                if re.fullmatch(r"[0-9]{1,20}", dev) and _clean(value):
                    names[dev] = _clean(value)
            new_id = form.get("new_id", "").strip()
            if new_id:
                if not re.fullmatch(r"[0-9]{1,20}", new_id):
                    raise ValueError("device id must be decimal digits")
                if _clean(form.get("new_name", "")):
                    names[new_id] = _clean(form["new_name"])
            _write_json(names_path, names)
            self._redirect("/")

        def _rename_post(self):
            form = self._form()
            device_id = _device_id(form.get("device", ""))
            names = _read_json(names_path, {})
            name = _clean(form.get("name", ""))
            if name:
                names[device_id] = name
            else:
                names.pop(device_id, None)
            _write_json(names_path, names)
            self._redirect(f"/device/{device_id}")

        def _ota_confirm_post(self):
            form = self._form()
            device_id = form.get("update_device", "")
            if not re.fullmatch(r"[0-9]{1,20}", device_id):
                raise ValueError("select a valid numeric device ID")
            reason = _ota_blocker(cfg, device_id, BROKER_REGISTRY.status().get(device_id))
            if reason:
                raise ValueError(reason)
            served = _read_json(served_path, {})
            info = _device_info(_read_json(devices_path, {}), device_id)
            name = _read_json(names_path, {}).get(device_id, "")
            self._html(200, _page("Confirm OTA Update", (
                "<h1>Confirm OTA Update</h1>"
                "<table>"
                f"<tr><th>device id</th><td>{esc(device_id)}</td></tr>"
                f"<tr><th>friendly name</th><td>{esc(str(name))}</td></tr>"
                f"<tr><th>reported current firmware</th><td>{esc(str(info.get('reported_version', 'unknown')))}</td></tr>"
                f"<tr><th>target firmware</th><td>{esc(str(served.get('firmware_version', 'unknown')))}</td></tr>"
                f"<tr><th>target md5</th><td>{esc(str(served.get('md5', 'unknown')))}</td></tr>"
                f"<tr><th>target server IP</th><td>{esc(str(served.get('server_ip', 'unknown')))}</td></tr>"
                f"<tr><th>target ports</th><td>HTTPS {esc(str(served.get('https_port', 'unknown')))}, MQTT {esc(str(served.get('mqtt_port', 'unknown')))}</td></tr>"
                "</table>"
                "<div class=\"note\">The device will download and install new firmware and reboot; "
                "this cannot be undone remotely. After the update the device will point at this "
                "server IP and ports for OTA, time, and MQTT.</div>"
                "<form method=\"post\" action=\"/ota/update\">"
                f"<input type=\"hidden\" name=\"update_device\" value=\"{esc(device_id)}\">"
                "<button class=\"danger\">Confirm OTA Update</button></form>"
                f"<p><a href=\"/device/{esc(device_id)}\">Cancel</a></p>"
            )))

        def _ota_update_post(self):
            form = self._form()
            device_id = form.get("update_device", "")
            if not re.fullmatch(r"[0-9]{1,20}", device_id):
                raise ValueError("select a valid numeric device ID")
            reason = _ota_blocker(cfg, device_id, BROKER_REGISTRY.status().get(device_id))
            if reason:
                raise ValueError(reason)
            acknowledged, reason = _send_command(cfg, device_id, OTA_COMMAND, {"desired_version": "force"})
            delivery, warning = _delivery_message(device_id, acknowledged, reason)
            self._html(200, _page("Update requested", (
                f"<h1>Update requested</h1><p>{esc(delivery)}</p>"
                + (f'<p class="banner">{esc(warning)}</p>' if warning else "")
                + f"<p><a href=\"/device/{esc(device_id)}\">Back to device</a></p>"
            )))

        def _wifi_post(self):
            # Step 1 (no confirmed=1) renders a confirm page; step 2 publishes set-network.
            form = self._form()
            device_id = _device_id(form.get("device", ""))
            payload = _build_wifi(form)
            reason = _command_blocker(cfg, device_id, SET_NETWORK_COMMAND, BROKER_REGISTRY.status().get(device_id))
            if reason:
                raise ValueError(reason)
            if form.get("confirmed") != "1":
                return self._html(200, self._wifi_confirm_page(device_id, form))
            acknowledged, delivery_reason = _send_command(cfg, device_id, SET_NETWORK_COMMAND, payload)
            delivery, _ = _delivery_message(device_id, acknowledged, delivery_reason)
            self._html(200, _page("Wi-Fi change sent", (
                f"<h1>Wi-Fi change sent</h1><p>{esc(delivery)}</p>"
                "<p>A sent command does not confirm the device applied it. If the new network does not connect, "
                "the device returns to its previous network.</p>"
                f"<p><a href=\"/device/{esc(device_id)}\">Back to device</a></p>"
            )))

        def _wifi_confirm_page(self, device_id, form):
            # The passphrase is carried in hidden fields so the confirm POST can re-validate and send it.
            hidden = "".join(f"<input type=\"hidden\" name=\"{name}\" value=\"{esc(form.get(name, ''))}\">"
                             for name in ("wifi_ssid", "wifi_security", "wifi_key"))
            return _page("Confirm Wi-Fi change", (
                "<h1>Confirm Wi-Fi change</h1>"
                "<table>"
                f"<tr><th>device id</th><td>{esc(device_id)}</td></tr>"
                f"<tr><th>new Wi-Fi network</th><td>{esc(form.get('wifi_ssid', ''))}</td></tr>"
                f"<tr><th>security</th><td>{esc(form.get('wifi_security', ''))}</td></tr>"
                "<tr><th>passphrase</th><td>entered (not shown)</td></tr>"
                "</table>"
                f"<div class=\"note\">The device will try the new network and return to the "
                "previous one if it does not connect. Command delivery does not confirm the change.</div>"
                "<form method=\"post\" action=\"/wifi\">"
                f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                + hidden +
                "<input type=\"hidden\" name=\"confirmed\" value=\"1\">"
                "<button class=\"danger\">Confirm Wi-Fi change</button></form>"
                f"<p><a href=\"/device/{esc(device_id)}\">Cancel</a></p>"
            ))

        def _wifi_all_post(self):
            # Step 1 (no confirmed=1) shows the per-device plan; step 2 publishes to each device sent in it.
            form = self._form()
            payload = _build_wifi(form)
            names = _read_json(names_path, {})
            devices = _read_json(devices_path, {})
            if form.get("confirmed") != "1":
                plan = _plan_wifi_all(cfg, _device_ids(names, devices, BROKER_REGISTRY.status()), devices,
                                      payload["SSID"])
                return self._html(200, self._wifi_all_page(
                    "Confirm Wi-Fi change for all devices", plan, names, devices, form))
            plan = _plan_wifi_all(cfg, _reviewed_device_ids(form), devices, payload["SSID"])
            results = []
            for device_id, action, reason in plan:
                if action == "send":
                    try:
                        acknowledged, delivery_reason = _send_command(
                            cfg, device_id, SET_NETWORK_COMMAND, payload)
                        action = "sent"
                        reason = _delivery_message(device_id, acknowledged, delivery_reason)[0]
                    except ValueError as exc:
                        action, reason = "blocked", str(exc)
                results.append((device_id, action, reason))
            self._html(200, self._wifi_all_page("Wi-Fi change results", results, names, devices, None))

        def _ota_all_post(self):
            # Step 1 (no confirmed=1) shows the per-device plan; step 2 publishes to each device sent in it.
            form = self._form()
            names = _read_json(names_path, {})
            devices = _read_json(devices_path, {})
            if form.get("confirmed") != "1":
                plan = _plan_ota_all(cfg, _device_ids(names, devices, BROKER_REGISTRY.status()))
                return self._html(200, self._ota_all_page("Confirm firmware update for all devices", plan, names, True))
            plan = _plan_ota_all(cfg, _reviewed_device_ids(form))
            results = []
            for device_id, action, reason in plan:
                if action == "send":
                    try:
                        acknowledged, delivery_reason = _send_command(
                            cfg, device_id, OTA_COMMAND, {"desired_version": "force"})
                        action = "sent"
                        reason = _delivery_message(device_id, acknowledged, delivery_reason)[0]
                    except ValueError as exc:
                        action, reason = "blocked", str(exc)
                results.append((device_id, action, reason))
            self._html(200, self._ota_all_page("Firmware update results", results, names, False))

        def _ota_all_page(self, title, rows_in, names, form_confirm):
            # form_confirm=True renders the confirm page with its send button; False renders the result table.
            labels = {"send": "will send", "sent": "sent", "blocked": "blocked"}
            rows = "".join(
                f"<tr><td>{esc(device_id)}</td><td>{esc(str(names.get(device_id, '')))}</td>"
                f"<td>{esc(labels.get(action, action))}</td><td>{esc(reason)}</td></tr>"
                for device_id, action, reason in rows_in)
            table = ("<table><tr><th>id</th><th>friendly name</th><th>result</th><th>detail</th></tr>"
                     + (rows or "<tr><td colspan=\"4\" class=\"muted\">no devices known</td></tr>") + "</table>")
            back = "<p><a href=\"/\">Back to devices</a></p>"
            if not form_confirm:
                return _page(title, f"<h1>{esc(title)}</h1>" + table + back)
            served = _read_json(served_path, {})
            info = (
                "<table>"
                f"<tr><th>target firmware</th><td>{esc(str(served.get('firmware_version', 'unknown')))}</td></tr>"
                f"<tr><th>target md5</th><td>{esc(str(served.get('md5', 'unknown')))}</td></tr>"
                f"<tr><th>target server IP</th><td>{esc(str(served.get('server_ip', 'unknown')))}</td></tr>"
                f"<tr><th>target ports</th><td>HTTPS {esc(str(served.get('https_port', 'unknown')))}, MQTT {esc(str(served.get('mqtt_port', 'unknown')))}</td></tr>"
                "</table>"
            )
            note = ("<div class=\"note\">Each listed device will download and install new firmware and reboot; "
                    "this cannot be undone remotely. After the update the devices will point at this "
                    "server IP and ports for OTA, time, and MQTT.</div>")
            if any(action == "send" for _, action, _ in rows_in):
                reviewed = ",".join(device_id for device_id, action, _ in rows_in if action == "send")
                action_html = ("<form method=\"post\" action=\"/ota/all\">"
                               "<input type=\"hidden\" name=\"confirmed\" value=\"1\">"
                               f"<input type=\"hidden\" name=\"devices\" value=\"{esc(reviewed)}\">"
                               "<button class=\"danger\">Update listed devices</button></form>")
            else:
                action_html = "<p class=\"muted\">No connected device can be updated now.</p>"
            return _page(title, f"<h1>{esc(title)}</h1>" + info + note + table + action_html + back)

        def _wifi_all_page(self, title, rows_in, names, devices, form):
            # form=None renders the result table; a form renders the confirm page with its send button.
            labels = {"send": "will send", "sent": "sent", "skipped": "skipped (same network)", "blocked": "blocked"}
            rows = "".join(
                f"<tr><td>{esc(device_id)}</td><td>{esc(str(names.get(device_id, '')))}</td>"
                f"<td>{esc(labels.get(action, action))}</td><td>{esc(reason)}</td></tr>"
                for device_id, action, reason in rows_in)
            if form is None:
                body = f"<h1>{esc(title)}</h1>"
                tail = f"<p class=\"muted\">{esc(_ssid_telemetry_note(devices))}</p>"
            else:
                hidden = "".join(f"<input type=\"hidden\" name=\"{name}\" value=\"{esc(form.get(name, ''))}\">"
                                 for name in ("wifi_ssid", "wifi_security", "wifi_key"))
                body = (f"<h1>{esc(title)}</h1>"
                        f"<p>New network <strong>{esc(form.get('wifi_ssid', ''))}</strong> "
                        f"({esc(form.get('wifi_security', ''))}), passphrase entered (not shown).</p>")
                tail = "<div class=\"note\">" + esc(_ssid_telemetry_note(devices)) + "</div>"
                if any(action == "send" for _, action, _ in rows_in):
                    reviewed = ",".join(device_id for device_id, action, _ in rows_in if action == "send")
                    tail += ("<form method=\"post\" action=\"/wifi/all\">" + hidden +
                             f"<input type=\"hidden\" name=\"devices\" value=\"{esc(reviewed)}\">"
                             "<input type=\"hidden\" name=\"confirmed\" value=\"1\">"
                             "<button class=\"danger\">Send to listed devices</button></form>")
                else:
                    tail += "<p class=\"muted\">No connected device can be changed now.</p>"
            table = ("<table><tr><th>id</th><th>friendly name</th><th>result</th><th>detail</th></tr>"
                     + (rows or "<tr><td colspan=\"4\" class=\"muted\">no devices known</td></tr>") + "</table>")
            return _page(title, body + table + tail + "<p><a href=\"/\">Back to devices</a></p>")

        def _command_post(self, route):
            form = self._form()
            command, builder = COMMANDS[route]
            device_id = _device_id(form.get("device", ""))
            payload = builder(form)
            if route == "sysctrl" and payload["command"] in DESTRUCTIVE_SYSCTRL and form.get("confirmed") != "1":
                return self._html(200, self._sysctrl_confirm_page(device_id, payload["command"]))
            acknowledged, reason = _send_command(cfg, device_id, command, payload)
            delivery, warning = _delivery_message(device_id, acknowledged, reason)
            if route != "sysctrl" and self._wants_json():
                return self._json(200, {"message": delivery, "delivery_note": warning})
            self._html(200, _page("Command sent", (
                f"<h1>Command sent</h1><p>{esc(delivery)}</p>"
                + (f'<p class="banner">{esc(warning)}</p>' if warning else "")
                + f"<p><a href=\"/device/{esc(device_id)}\">Back to device</a></p>"
            )))

        def _sysctrl_confirm_page(self, device_id, command):
            return _page("Confirm system command", (
                f"<h1>Confirm {esc(command)}</h1>"
                f"<p>Device {esc(device_id)} will run <strong>{esc(command)}</strong>.</p>"
                "<div class=\"note\">This is a destructive system command and cannot be undone remotely.</div>"
                "<form method=\"post\" action=\"/cmd/sysctrl\">"
                f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                f"<input type=\"hidden\" name=\"command\" value=\"{esc(command)}\">"
                "<input type=\"hidden\" name=\"confirmed\" value=\"1\">"
                f"<button class=\"danger\">Confirm {esc(command)}</button></form>"
                f"<p><a href=\"/device/{esc(device_id)}\">Cancel</a></p>"
            ))

        def _dashboard(self):
            served = _read_json(served_path, {})
            names = _read_json(names_path, {})
            devices = _read_json(devices_path, {})
            mqtt_devices = BROKER_REGISTRY.status()
            heap_state = read_heap_state(heap_path)

            ids = _device_ids(names, devices, mqtt_devices)
            rows = []
            for dev in ids:
                info = _device_info(devices, dev)
                mqtt = mqtt_devices.get(dev)
                status = _status_label(cfg, mqtt)
                seen = esc(str(info.get("last_seen_iso", ""))) if info else "<span class=\"muted\">not seen</span>"
                rows.append(
                    f"<tr data-device=\"{esc(dev)}\"><td>{esc(dev)}</td>"
                    f"<td><input name=\"name_{esc(dev)}\" value=\"{esc(str(names.get(dev, '')))}\" maxlength=\"{MAX_TEXT}\"></td>"
                    f"<td>{esc(str(info.get('reported_version', 'unknown')))}</td>"
                    f"<td>{_badge(status)}<br>{_subscriptions_html(mqtt)}</td>"
                    f"<td>{seen}</td>"
                    f"<td>{_device_ip(info, mqtt)}</td>"
                    f"<td>{_heap_cell(heap_state.get(dev), cfg)}</td>"
                    f"<td><a href=\"/device/{esc(dev)}\">Manage</a></td></tr>"
                )
            if not rows:
                rows.append("<tr><td colspan=\"8\" class=\"muted\">no devices seen yet</td></tr>")

            ports = (
                f"HTTPS :{cfg.AWAIR_TLS_PORT} (time/OTA), "
                f"MQTT :{cfg.AWAIR_MQTT_PORT} ({esc(cfg.AWAIR_MQTT_MODE)}), admin :{esc(cfg.AWAIR_ADMIN_PORT)}"
            )
            return _page("Awair admin", (
                "<header><h1>Awair local server</h1>"
                "<form method=\"post\" action=\"/logout\"><button>Log out</button></form></header>"

                "<h2>Server status</h2><table>"
                f"<tr><th>served firmware</th><td>{esc(str(served.get('firmware_version', 'unknown')))} (stock {esc(str(served.get('stock_firmware_version', 'unknown')))})</td></tr>"
                f"<tr><th>served image md5</th><td>{esc(str(served.get('md5', 'unknown')))}</td></tr>"
                f"<tr><th>target IP</th><td>{esc(cfg.AWAIR_SERVER_IP)}</td></tr>"
                f"<tr><th>patched at</th><td>{esc(str(served.get('patched_at', 'unknown')))}</td></tr>"
                f"<tr><th>MQTT mode</th><td>{esc(cfg.AWAIR_MQTT_MODE)}</td></tr>"
                f"<tr><th>listeners</th><td>{ports}</td></tr>"
                "</table>"

                "<h2>Devices</h2>"
                "<p class=\"muted\" id=\"device-refresh-status\" role=\"status\">Device status refreshes every 30 seconds.</p>"
                "<form method=\"post\" action=\"/names\">"
                "<button>Save names</button>"
                "<table>"
                "<tr><th>id</th><th>friendly name</th><th>firmware</th><th>status</th>"
                "<th>last seen</th><th>device IP</th><th>free heap</th><th></th></tr>"
                + "".join(rows) +
                "<tr><td><input name=\"new_id\" placeholder=\"id\" inputmode=\"numeric\" size=\"12\"></td>"
                f"<td><input name=\"new_name\" placeholder=\"new friendly name\" maxlength=\"{MAX_TEXT}\"></td>"
                "<td></td><td></td><td></td><td></td><td></td><td></td></tr></table>"
                "<p class=\"muted\">Empty name removes it. Open Manage for settings, rename and firmware.</p>"
                "</form>"

                "<details><summary>Update all device Wi-Fi</summary>"
                "<p class=\"muted\">Sends one Wi-Fi network to every online device. "
                f"{esc(_ssid_telemetry_note(devices))}</p>"
                "<p class=\"muted\">Wi-Fi can also be changed for a single device on its Manage page.</p>"
                "<form method=\"post\" action=\"/wifi/all\">"
                + _wifi_fields() +
                "<button>Review Wi-Fi change</button></form></details>"

                "<details><summary>Update all device firmware</summary>"
                "<p class=\"muted\">Sends the served firmware "
                f"({esc(str(served.get('firmware_version') or 'unknown'))}) to every connected device. "
                "Devices that are offline or not subscribed are listed and skipped.</p>"
                "<p class=\"muted\">Firmware can also be updated for a single device on its Manage page.</p>"
                "<form method=\"post\" action=\"/ota/all\"><button>Review firmware update</button></form></details>"
            ))

        def _device_page(self, device_id):
            served = _read_json(served_path, {})
            names = _read_json(names_path, {})
            devices = _read_json(devices_path, {})
            info = _device_info(devices, device_id)
            mqtt = BROKER_REGISTRY.status().get(device_id)
            status = _status_label(cfg, mqtt)
            name = str(names.get(device_id, ""))
            reported = str(info.get("reported_version", "unknown"))
            served_version = str(served.get("firmware_version", "unknown"))

            reason = _ota_blocker(cfg, device_id, mqtt)
            wifi_reason = _command_blocker(cfg, device_id, SET_NETWORK_COMMAND, mqtt)
            if reason is None:
                ota = ("<form method=\"post\" action=\"/ota/confirm\">"
                       f"<input type=\"hidden\" name=\"update_device\" value=\"{esc(device_id)}\">"
                       "<button>OTA Update</button></form>")
            else:
                ota = f"<p class=\"muted\">OTA Update unavailable: {esc(reason)}</p>"

            def command_form(route, inner, button, danger=False):
                cls = " class=\"danger\"" if danger else ""
                async_attr = " data-async=\"settings\"" if route != "sysctrl" else ""
                return (f"<form method=\"post\" action=\"/cmd/{route}\"{async_attr} data-settings-route=\"{route}\">"
                        f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                        f"{inner}<button{cls}>{button}</button>"
                        "<p class=\"form-status muted\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></p></form>")

            def card(title, inner):
                return f"<section class=\"card\"><h3>{title}</h3>{inner}</section>"

            display = command_form("display",
                f"<label>Mode {_select('mode', DISPLAY_MODES, '(leave unchanged)', 'mode')}</label>"
                f"<label>Temperature unit {_select('temp_unit', ('c', 'f'), '(leave unchanged)', 'temp_unit')}</label>"
                f"<label>Clock {_select('clock_mode', ('12hr', '24hr'), '(leave unchanged)', 'clock_mode')}</label>"
                f"<label>Screen {_select('default_mode', ('on', 'off'), '(leave unchanged)', 'default_mode')}</label>",
                "Send display settings")
            led = command_form("led",
                f"<label>Mode {_select('mode', LED_MODES, setting_field='mode')}</label>"
                "<label>Brightness <input type=\"number\" name=\"brightness\" data-setting-field=\"brightness\" min=\"0\" max=\"100\" value=\"50\"></label>",
                "Send LED settings")
            preference = command_form("preference",
                f"<label>Preference {_select('preference', PREFERENCES)}</label>",
                "Send preference")
            score = command_form("score-formula",
                f"<label>Rule {_select('rule', SCORE_RULES)}</label>",
                "Send score formula")
            tz_options = "".join(
                f"<option value=\"{esc(z)}\">{esc(z)}</option>"
                for z in TIMEZONES)
            timezone = command_form("timezone",
                f"<label>Time zone <select name=\"timezone\" data-setting-field=\"timezone\">{tz_options}</select></label>"
                "<p class=\"muted\">The UTC offset is derived from the zone automatically.</p>",
                "Send time zone")
            connection = command_form("connection-monitor",
                f"<label>Connection monitor {_select('enable', ('true', 'false'))}</label>",
                "Send connection monitor")
            sensor = command_form("sensor-server",
                f"<label>Sensor server {_select('enable', ('true', 'false'))}</label>"
                f"<label>Disable mDNS {_select('disable_mdns', ('true', 'false'))}</label>",
                "Send sensor server settings")
            sysctrl = (f"<form method=\"post\" action=\"/cmd/sysctrl\">"
                       f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                       + "".join(f"<button name=\"command\" value=\"{esc(c)}\" class=\"danger\">{esc(c)}</button> "
                                 for c in SYSCTRL_COMMANDS)
                       + "</form>")

            return _page(f"Device {device_id}", (
                "<header><h1>Device " + esc(device_id) + "</h1>"
                "<div><a href=\"/\">Devices</a> "
                "<form method=\"post\" action=\"/logout\" style=\"display:inline\"><button>Log out</button></form></div></header>"

                + card("Identity",
                    "<table>"
                    f"<tr><th>id</th><td>{esc(device_id)}</td></tr>"
                    "<tr><th>model</th><td>awair-element</td></tr>"
                    f"<tr><th>status</th><td>{_badge(status)}</td></tr>"
                    f"<tr><th>reported firmware</th><td id=\"reported-firmware-version\">{esc(reported)}</td></tr>"
                    f"<tr><th>reported build hash</th><td id=\"reported-firmware-hash\">{esc(_reported_build_hash(reported))}</td></tr>"
                    f"<tr><th>last seen</th><td>{esc(str(info.get('last_seen_iso', 'never')))}</td></tr>"
                    f"<tr><th>last path</th><td>{esc(str(info.get('last_path', '')))}</td></tr>"
                    f"<tr><th>last IP</th><td>{esc(str(info.get('last_ip', '')))}</td></tr>"
                    f"<tr><th>free heap</th><td>{_heap_cell(read_heap_state(heap_path).get(device_id), cfg)}</td></tr>"
                    f"<tr><th>MQTT subscriptions</th><td>{_subscriptions_html(mqtt)}</td></tr>"
                    "</table>"
                    "<form method=\"post\" action=\"/rename\">"
                    f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                    f"<label>Friendly name <input name=\"name\" value=\"{esc(name)}\" maxlength=\"{MAX_TEXT}\"></label> "
                    "<button>Rename</button></form>"
                    "<p class=\"muted\">Empty name removes it.</p>")

                + "<h2>Settings</h2>"
                f"<div class=\"banner\">{esc(SETTINGS_BANNER)}</div>"
                f"<p id=\"device-settings-current\" data-settings-device=\"{esc(device_id)}\" class=\"settings-summary muted\" role=\"status\" aria-live=\"polite\">Loading current settings…</p>"
                + "<div class=\"setting-cards\">"
                + card("Display", display)
                + card("LED", led)
                + card("Preference", preference)
                + card("Air quality score", score)
                + card("Time zone", timezone)
                + card("Connectivity", connection + sensor)
                + "</div>"

                + card("Power and system (destructive)", sysctrl)

                + "<div class=\"pair\">"
                + card("Firmware / OTA update",
                    "<table>"
                    f"<tr><th>reported on device</th><td>{esc(reported)}</td></tr>"
                    f"<tr><th>served image</th><td>{esc(served_version)} (md5 {esc(str(served.get('md5', 'unknown')))})</td></tr>"
                    "</table>" + ota)

                + card("Wi-Fi",
                    (f"<form method=\"post\" action=\"/wifi\">"
                     f"<input type=\"hidden\" name=\"device\" value=\"{esc(device_id)}\">"
                     + _wifi_fields() +
                     "<button>Review Wi-Fi change</button></form>")
                    if wifi_reason is None else
                    f"<p class=\"muted\">Wi-Fi change unavailable: {esc(wifi_reason)}</p>")
                + "</div>"
            ))

    return AdminHandler


def serve_admin(cfg, log):
    """Serve the admin UI on cfg.AWAIR_BIND_ADDR:AWAIR_ADMIN_PORT until the process exits."""
    key = cfg.AWAIR_ADMIN_KEY
    if not key.isascii() or not key.isprintable() or any(c in ' ;,"\\' for c in key):
        raise ValueError('AWAIR_ADMIN_KEY must be printable ASCII with no spaces, ";", ",", quotes or backslash')
    port = int(cfg.AWAIR_ADMIN_PORT)
    server = ThreadingHTTPServer((cfg.AWAIR_BIND_ADDR, port), _make_handler(cfg, key, log))
    log.info("admin UI listening on %s:%d", cfg.AWAIR_BIND_ADDR, port)
    server.serve_forever()
