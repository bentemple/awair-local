"""Tests for the per-device admin console, OTA confirmation, settings commands and reported firmware."""

import io
import json
import logging
import os
import re
import socket
import struct
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

import server.admin as admin
from server.http_plain import record_device, _make_handler as make_ota_handler
from server.mqtt_broker import BrokerRegistry, _qos0_publish


def mqtt_string(value):
    raw = value.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def connect_body(device_id):
    return (mqtt_string("MQTT") + bytes([4, 0]) + struct.pack(">H", 60)
            + mqtt_string(f"device-awair-element-{device_id}"))


def subscribe_body(packet_id, topic, qos=1):
    return struct.pack(">H", packet_id) + mqtt_string(topic) + bytes([qos])


class FakeSocket:
    def __init__(self):
        self.sent = []

    def sendall(self, data):
        self.sent.append(bytes(data))


def command_topic(device_id, command):
    return f"device/awair-element/{device_id}/command/{command}"


class RecordDeviceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = SimpleNamespace(AWAIR_STATE_PATH=os.path.join(self.tmp.name, "state"),
                                   AWAIR_IMAGE_PATH=os.path.join(self.tmp.name, "missing.bin"))
        self.dev_path = os.path.join(self.cfg.AWAIR_STATE_PATH, "devices.json")

    def tearDown(self):
        self.tmp.cleanup()

    def load(self):
        with open(self.dev_path) as f:
            return json.load(f)

    def test_stores_valid_version_and_never_force(self):
        record_device(self.cfg, "424242", "/p1", "192.0.2.10", reported_version="1.6.1")
        record_device(self.cfg, "424242", "/p2", "192.0.2.11", reported_version="force")
        entry = self.load()["424242"]
        self.assertEqual(entry["reported_version"], "1.6.1")
        self.assertEqual(entry["last_path"], "/p2")
        self.assertEqual(entry["last_ip"], "192.0.2.11")
        self.assertTrue(entry["last_seen_iso"].endswith("Z"))

    def test_force_alone_updates_last_seen_without_version(self):
        record_device(self.cfg, "98765", "/p", "192.0.2.12", reported_version="force")
        entry = self.load()["98765"]
        self.assertNotIn("reported_version", entry)
        self.assertIn("last_seen_iso", entry)

    def test_invalid_version_is_not_stored(self):
        record_device(self.cfg, "424242", "/p", "192.0.2.10", reported_version="1.6.1; rm -rf")
        self.assertNotIn("reported_version", self.load()["424242"])

    def test_local_label_version_is_stored(self):
        record_device(self.cfg, "424242", "/p", "192.0.2.10", reported_version="1.6.1+local.abcd1234")
        self.assertEqual(self.load()["424242"]["reported_version"], "1.6.1+local.abcd1234")

    def test_upgrade_route_records_version_from_query(self):
        handler = object.__new__(make_ota_handler(self.cfg))
        handler.path = "/v2/devices/awair-element/424242/upgrade?type=awair-element&version=1.6.1%2Blocal.abcd1234"
        handler.client_address = ("192.0.2.10", 40000)
        sent = []
        handler._send = lambda status, body=b"", headers=(): sent.append(status)
        handler.do_GET()
        self.assertEqual(self.load()["424242"]["reported_version"], "1.6.1+local.abcd1234")
        self.assertEqual(sent, [404])


class AdminUiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.image = os.path.join(self.tmp.name, "image.bin")
        with open(self.image, "wb") as f:
            f.write(b"firmware image")
        self.state = os.path.join(self.tmp.name, "state")
        self.cfg = SimpleNamespace(
            AWAIR_STATE_PATH=self.state,
            AWAIR_IMAGE_PATH=self.image,
            AWAIR_MQTT_MODE="bundled",
            AWAIR_SERVER_IP="192.0.2.1",
            AWAIR_TLS_PORT=8443,
            AWAIR_MQTT_PORT=1883,
            AWAIR_ADMIN_PORT="8081",
        )
        self.registry = BrokerRegistry()
        def publish_receipt(device_id, command, payload, expected_peer=None, timeout=2.0):
            sent, reason = self.registry.publish_to(device_id, command, payload, expected_peer)
            return sent, sent, "PUBACK" if sent else reason
        self.publish_receipt = mock.Mock(side_effect=publish_receipt)
        self.registry.publish_with_receipt = self.publish_receipt
        self.patcher = mock.patch.object(admin, "BROKER_REGISTRY", self.registry)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def write_state(self, name, obj):
        os.makedirs(self.state, exist_ok=True)
        with open(os.path.join(self.state, name), "w") as f:
            json.dump(obj, f)

    def connect(self, device_id, subscribe=(), peer=("192.0.2.10", 40001)):
        sock = FakeSocket()
        client = self.registry.connect(sock, peer, connect_body(device_id))
        for i, topic in enumerate(subscribe, start=1):
            self.registry.subscribe(client, subscribe_body(i, topic))
        return sock

    def request(self, method, path, form=None, cookie=True):
        handler_class = admin._make_handler(self.cfg, "test-key", logging.getLogger("test"))
        handler = object.__new__(handler_class)
        raw = urlencode(form or {}).encode()
        handler.path = path
        handler.headers = {"Content-Length": str(len(raw)),
                           "Cookie": "admin=test-key" if cookie else ""}
        handler.rfile = io.BytesIO(raw)
        captured = {}

        def fake_send(status, body=b"", ctype="text/html; charset=utf-8", headers=()):
            captured.update(status=status, body=body, headers=dict(headers))

        handler._send = fake_send
        if method == "POST":
            handler.do_POST()
        else:
            handler.do_GET()
        return captured["status"], captured["body"].decode("utf-8", "replace"), captured["headers"]

    def test_ota_confirm_renders_page_without_publishing(self):
        topic = command_topic("424242", "ota-upgrade")
        sock = self.connect("424242", [topic])

        status, body, _ = self.request("POST", "/ota/confirm", {"update_device": "424242"})

        self.assertEqual(status, 200)
        self.assertIn("Confirm OTA Update", body)
        self.assertEqual(sock.sent, [])

        status, body, _ = self.request("POST", "/ota/update", {"update_device": "424242"})
        self.assertEqual(status, 200)
        self.assertEqual(sock.sent, [_qos0_publish(topic, b'{"desired_version":"force"}')])
        self.publish_receipt.assert_called_once_with("424242", topic, b'{"desired_version":"force"}', expected_peer=("192.0.2.10", 40001))
        self.assertIn("device receipt confirmed", body)

    def test_ota_fails_for_offline_or_unsubscribed_device(self):
        status, body, _ = self.request("POST", "/ota/update", {"update_device": "424242"})
        self.assertEqual(status, 400)
        self.assertIn("device 424242 is offline", body)

        sock = self.connect("98765", [command_topic("98765", "led")], peer=("192.0.2.11", 40002))
        status, body, _ = self.request("POST", "/ota/update", {"update_device": "98765"})
        self.assertEqual(status, 400)
        self.assertEqual(sock.sent, [])
        status, _, _ = self.request("POST", "/ota/confirm", {"update_device": "98765"})
        self.assertEqual(status, 400)

    def test_led_command_builds_payload_and_rejects_bad_input(self):
        topic = command_topic("424242", "led")
        sock = self.connect("424242", [topic])
        form = {"device": "424242", "mode": "auto", "brightness": "50"}

        status, body, _ = self.request("POST", "/cmd/led", form)

        self.assertEqual(status, 200)
        self.assertIn("device receipt confirmed", body)
        self.assertNotIn("Warning", body)
        self.assertEqual(sock.sent, [_qos0_publish(topic, b'{"mode":"auto","brightness":50}')])
        self.publish_receipt.assert_called_once_with("424242", topic, b'{"mode":"auto","brightness":50}', expected_peer=("192.0.2.10", 40001))

        status, _, _ = self.request("POST", "/cmd/led", {**form, "brightness": "999"})
        self.assertEqual(status, 400)
        status, _, _ = self.request("POST", "/cmd/led", {**form, "mode": "x"})
        self.assertEqual(status, 400)
        self.assertEqual(self.publish_receipt.call_count, 1)

    def test_led_command_not_sent_when_unsubscribed(self):
        sock = self.connect("424242", [command_topic("424242", "ota-upgrade")])
        status, body, _ = self.request("POST", "/cmd/led",
                                       {"device": "424242", "mode": "auto", "brightness": "50"})
        self.assertEqual(status, 400)
        self.assertIn("not subscribed", body)
        self.assertEqual(sock.sent, [])

    def test_timezone_dropdown_builds_payload_with_derived_offset(self):
        payload = admin._build_timezone({"timezone": "America/Chicago"})
        self.assertEqual(payload["timezone"], "America/Chicago")
        self.assertIsInstance(payload["utc_offset"], int)
        self.assertEqual(payload["utc_offset"], admin._zone_offset_seconds("America/Chicago"))
        with self.assertRaises(ValueError):
            admin._build_timezone({"timezone": "Not/AZone"})

    def test_timezone_command_publishes_selected_zone_and_rejects_unknown(self):
        topic = command_topic("424242", "setTimezone")
        sock = self.connect("424242", [topic])

        status, _, _ = self.request("POST", "/cmd/timezone",
                                    {"device": "424242", "timezone": "America/Chicago"})
        self.assertEqual(status, 200)
        self.assertEqual(self.publish_receipt.call_count, 1)
        self.assertIn(b"America/Chicago", sock.sent[0])

        status, _, _ = self.request("POST", "/cmd/timezone",
                                    {"device": "424242", "timezone": "Mars/Phobos"})
        self.assertEqual(status, 400)
        self.assertEqual(len(sock.sent), 1)

    def test_timezone_dropdown_rendered_on_device_page(self):
        sock = self.connect("424242", [command_topic("424242", "setTimezone")])
        status, body, _ = self.request("GET", "/device/424242")
        self.assertEqual(status, 200)
        self.assertIn("<select name=\"timezone\" data-setting-field=\"timezone\">", body)
        self.assertIn("America/Chicago", body)
        self.assertNotIn("utc_offset", body)

    def test_friendly_name_is_escaped_on_dashboard_and_device_page(self):
        evil = "<script>alert(1)</script> & co"
        self.write_state("names.json", {"424242": evil})
        self.write_state("devices.json", {"424242": {"reported_version": "1.6.1",
                                                    "last_seen_iso": "2000-01-01T00:00:00Z"}})

        _, dashboard, _ = self.request("GET", "/")
        _, device, _ = self.request("GET", "/device/424242")

        for page in (dashboard, device):
            self.assertIn('<script defer src="/admin.js"></script>', page)
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertNotIn('value="<script>alert(1)', page)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; &amp; co", page)

    def test_dashboard_shows_live_ip_then_offline_last_ip(self):
        self.write_state("devices.json", {
            "424242": {"reported_version": "1.6.1", "last_ip": "192.0.2.9"},
            "98765": {"last_ip": "192.0.2.12"},
            "12345": {},
        })
        self.connect("424242", peer=("192.0.2.10", 40001))

        _, dashboard, _ = self.request("GET", "/")

        self.assertIn("<th>device IP</th>", dashboard)
        self.assertIn("<td>192.0.2.10</td>", dashboard)
        self.assertIn("<td>192.0.2.12</td>", dashboard)
        self.assertIn('<span class="muted">unknown</span>', dashboard)
        self.assertNotIn("<td>192.0.2.9</td>", dashboard)

    def test_empty_dashboard_row_spans_ip_column(self):
        _, dashboard, _ = self.request("GET", "/")

        self.assertIn('colspan="7" class="muted">no devices seen yet', dashboard)

    def test_device_page_shows_hash_from_reported_local_version(self):
        self.write_state("devices.json", {"424242": {
            "reported_version": "1.6.1+local.abcd1234",
            "last_ip": "192.0.2.10",
        }})
        _, page, _ = self.request("GET", "/device/424242")
        self.assertIn('<td id="reported-firmware-version">1.6.1+local.abcd1234</td>', page)
        self.assertIn('<td id="reported-firmware-hash">abcd1234</td>', page)
        self.assertIn("served image", page)

    def test_factory_reset_requires_confirmation_then_publishes(self):
        topic = command_topic("424242", "sysctrl")
        sock = self.connect("424242", [topic])
        form = {"device": "424242", "command": "factory-reset"}

        status, body, _ = self.request("POST", "/cmd/sysctrl", form)

        self.assertEqual(status, 200)
        self.assertIn('name="confirmed" value="1"', body)
        self.assertEqual(sock.sent, [])

        status, body, _ = self.request("POST", "/cmd/sysctrl", {**form, "confirmed": "1"})
        self.assertEqual(status, 200)
        self.assertEqual(sock.sent, [_qos0_publish(topic, b'{"command":"factory-reset"}')])
        self.assertIn("device receipt confirmed", body)
        self.assertNotIn("Warning", body)
        self.publish_receipt.assert_called_once_with("424242", topic, b'{"command":"factory-reset"}', expected_peer=("192.0.2.10", 40001))

    def test_all_sysctrl_commands_wait_for_receipt(self):
        topic = command_topic("424242", "sysctrl")
        sock = self.connect("424242", [topic])

        for command in admin.SYSCTRL_COMMANDS:
            with self.subTest(command=command):
                status, body, _ = self.request(
                    "POST", "/cmd/sysctrl",
                    {"device": "424242", "command": command, "confirmed": "1"})
                self.assertEqual(status, 200)
                self.assertEqual(sock.sent[-1], _qos0_publish(
                    topic, json.dumps({"command": command}, separators=(",", ":")).encode()))
                self.assertIn("device receipt confirmed", body)
                self.assertNotIn("Warning", body)

        self.assertEqual(self.publish_receipt.call_count, len(admin.SYSCTRL_COMMANDS))
        self.assertTrue(all("max_qos" not in call.kwargs
                            for call in self.publish_receipt.call_args_list))

    def test_rename_merges_into_names_json(self):
        self.write_state("names.json", {"424242": "old", "98765": "keep"})

        status, _, headers = self.request("POST", "/rename", {"device": "424242", "name": "new"})

        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/device/424242")
        with open(os.path.join(self.state, "names.json")) as f:
            self.assertEqual(json.load(f), {"424242": "new", "98765": "keep"})

    def test_device_page_shows_reason_instead_of_ota_button_when_offline(self):
        status, body, _ = self.request("GET", "/device/424242")
        self.assertEqual(status, 200)
        self.assertIn("OTA Update unavailable: device 424242 is offline", body)
        self.assertNotIn('action="/ota/confirm"', body)

    def test_device_page_rejects_non_numeric_id(self):
        status, _, _ = self.request("GET", "/device/abc")
        self.assertEqual(status, 404)

    def test_tls_clienthello_to_admin_port_is_closed_without_400(self):
        handler_class = admin._make_handler(self.cfg, "test-key", logging.getLogger("test"))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.object(logging.getLogger("test"), "info") as info:
                with socket.create_connection(server.server_address, timeout=2) as sock:
                    sock.settimeout(2)
                    sock.sendall(b"\x16\x03\x01\x00\x05hello")
                    data = sock.recv(1024)
            self.assertEqual(data, b"")
            self.assertFalse(info.called)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_settings_routes_require_login(self):
        status, _, _ = self.request("POST", "/cmd/led", {"device": "424242"}, cookie=False)
        self.assertEqual(status, 401)

    WIFI_PUBLISH = b'{"SSID":"ExampleNetwork","password":"example-passphrase","security":"WPA2-AES-PSK","fallback":true}'

    def wifi_form(self, **overrides):
        form = {"device": "424242", "wifi_ssid": "ExampleNetwork",
                "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK"}
        form.update(overrides)
        return form

    def test_device_page_wifi_form_has_nine_options_and_default(self):
        self.connect("424242", subscribe=[command_topic("424242", "set-network")])

        status, body, _ = self.request("GET", "/device/424242")

        self.assertEqual(status, 200)
        self.assertIn('action="/wifi"', body)
        self.assertIn('type="password" name="wifi_key"', body)
        start = body.index('<select name="wifi_security">')
        select = body[start:body.index("</select>", start)]
        self.assertEqual(re.findall(r'<option value="([^"]*)"', select), list(admin.WIFI_SECURITY))
        self.assertIn('<option value="WPA2-AES-PSK" selected>', select)
        self.assertEqual(select.count(" selected"), 1)

    def test_device_page_wifi_form_hidden_with_reason_when_offline(self):
        status, body, _ = self.request("GET", "/device/424242")
        self.assertEqual(status, 200)
        self.assertIn("Wi-Fi change unavailable: device 424242 is offline", body)
        self.assertNotIn('action="/wifi"', body)

    def test_wifi_confirm_renders_without_publishing(self):
        sock = self.connect("424242", [command_topic("424242", "set-network")])

        status, body, _ = self.request("POST", "/wifi", self.wifi_form())

        self.assertEqual(status, 200)
        self.assertIn("Confirm Wi-Fi change", body)
        self.assertIn('name="confirmed" value="1"', body)
        self.assertEqual(sock.sent, [])

    def test_wifi_send_publishes_exact_set_network_payload_to_target_device_only(self):
        one = self.connect("424242", [command_topic("424242", "set-network")], peer=("192.0.2.10", 40001))
        two = self.connect("98765", [command_topic("98765", "set-network")], peer=("192.0.2.11", 40002))

        status, body, _ = self.request("POST", "/wifi", self.wifi_form(confirmed="1"))

        self.assertEqual(status, 200)
        self.assertIn("Wi-Fi change sent", body)
        self.assertIn("device receipt confirmed", body)
        self.assertEqual(one.sent, [_qos0_publish(command_topic("424242", "set-network"), self.WIFI_PUBLISH)])
        self.assertEqual(two.sent, [])
        self.publish_receipt.assert_called_once_with(
            "424242", command_topic("424242", "set-network"), self.WIFI_PUBLISH,
            expected_peer=("192.0.2.10", 40001))

    def test_wifi_open_network_allows_empty_password(self):
        sock = self.connect("424242", [command_topic("424242", "set-network")])

        status, _, _ = self.request("POST", "/wifi",
                                    self.wifi_form(confirmed="1", wifi_security="None", wifi_key="", wifi_ssid="Guest"))

        self.assertEqual(status, 200)
        self.assertEqual(sock.sent, [_qos0_publish(
            command_topic("424242", "set-network"),
            b'{"SSID":"Guest","password":"","security":"None","fallback":true}')])

    def test_bad_wifi_input_returns_400_without_publishing(self):
        sock = self.connect("424242", [command_topic("424242", "set-network")])
        cases = [
            self.wifi_form(wifi_ssid=""),
            self.wifi_form(wifi_ssid="a" * 32),
            self.wifi_form(wifi_ssid="é" * 16),  # 32 bytes in UTF-8
            self.wifi_form(wifi_security="WPA3-SAE"),
            self.wifi_form(wifi_key="short7!"),
            self.wifi_form(wifi_key="x" * 64, wifi_security="None"),
            self.wifi_form(device="not-a-device"),
        ]
        for form in cases:
            for confirmed in ("", "1"):
                status, body, _ = self.request("POST", "/wifi", {**form, "confirmed": confirmed})
                self.assertEqual(status, 400, form)
                self.assertNotIn(form["wifi_key"].encode(), body.encode(), form)
        self.assertEqual(sock.sent, [])

    def test_wifi_blocked_when_offline_or_unsubscribed(self):
        status, body, _ = self.request("POST", "/wifi", self.wifi_form(confirmed="1"))
        self.assertEqual(status, 400)
        self.assertIn(b"device 424242 is offline", body.encode())

        sock = self.connect("424242", [command_topic("424242", "led")])
        status, body, _ = self.request("POST", "/wifi", self.wifi_form(confirmed="1"))
        self.assertEqual(status, 400)
        self.assertIn("not subscribed", body)
        self.assertEqual(sock.sent, [])

    def test_bulk_wifi_sends_to_online_devices_and_reports_offline(self):
        self.write_state("names.json", {"55555": "Hall"})
        one = self.connect("424242", [command_topic("424242", "set-network")], peer=("192.0.2.10", 40001))
        two = self.connect("98765", [command_topic("98765", "set-network")], peer=("192.0.2.11", 40002))
        form = {"wifi_ssid": "ExampleNetwork", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK"}

        status, body, _ = self.request("POST", "/wifi/all", form)
        self.assertEqual(status, 200)
        self.assertIn("Confirm Wi-Fi change for all devices", body)
        self.assertEqual(one.sent + two.sent, [])

        status, body, _ = self.request("POST", "/wifi/all", {**form, "confirmed": "1", "devices": "424242,98765,55555"})

        self.assertEqual(status, 200)
        self.assertIn("Wi-Fi change results", body)
        self.assertIn("device receipt confirmed", body)
        self.assertIn("device 55555 is offline", body)
        self.assertIn("Hall", body)
        self.assertEqual(one.sent, [_qos0_publish(command_topic("424242", "set-network"), self.WIFI_PUBLISH)])
        self.assertEqual(two.sent, [_qos0_publish(command_topic("98765", "set-network"), self.WIFI_PUBLISH)])

    def test_bulk_wifi_skips_devices_already_on_target_ssid_when_reported(self):
        self.write_state("devices.json", {"424242": {"wifi_ssid": "ExampleNetwork"},
                                          "98765": {"wifi_ssid": "Other"}})
        one = self.connect("424242", [command_topic("424242", "set-network")], peer=("192.0.2.10", 40001))
        two = self.connect("98765", [command_topic("98765", "set-network")], peer=("192.0.2.11", 40002))

        status, body, _ = self.request("POST", "/wifi/all", {
            "wifi_ssid": "ExampleNetwork", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK",
            "confirmed": "1", "devices": "424242,98765"})

        self.assertEqual(status, 200)
        self.assertIn("skipped (same network)", body)
        self.assertEqual(one.sent, [])
        self.assertEqual(two.sent, [_qos0_publish(command_topic("98765", "set-network"), self.WIFI_PUBLISH)])

    def test_bulk_wifi_bad_input_returns_400_without_publishing(self):
        sock = self.connect("424242", [command_topic("424242", "set-network")])

        status, body, _ = self.request("POST", "/wifi/all", {
            "wifi_ssid": "", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK", "confirmed": "1"})

        self.assertEqual(status, 400)
        self.assertIn(b"Wi-Fi SSID must be 1 to 31 bytes", body.encode())
        self.assertEqual(sock.sent, [])

    def test_wifi_all_confirm_ignores_devices_not_reviewed(self):
        one = self.connect("424242", [command_topic("424242", "set-network")], peer=("192.0.2.10", 40001))
        two = self.connect("98765", [command_topic("98765", "set-network")], peer=("192.0.2.11", 40002))

        status, _, _ = self.request("POST", "/wifi/all", {
            "wifi_ssid": "ExampleNetwork", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK",
            "confirmed": "1", "devices": "424242"})

        self.assertEqual(status, 200)
        self.assertEqual(one.sent, [_qos0_publish(command_topic("424242", "set-network"), self.WIFI_PUBLISH)])
        self.assertEqual(two.sent, [])

    def test_wifi_all_confirm_without_reviewed_devices_is_rejected(self):
        sock = self.connect("424242", [command_topic("424242", "set-network")])

        status, body, _ = self.request("POST", "/wifi/all", {
            "wifi_ssid": "ExampleNetwork", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK",
            "confirmed": "1", "devices": "abc,,"})

        self.assertEqual(status, 400)
        self.assertIn("no reviewed devices to update", body)
        self.assertEqual(sock.sent, [])

    def test_wifi_all_confirm_without_sendable_devices_omits_button(self):
        status, body, _ = self.request("POST", "/wifi/all", {
            "wifi_ssid": "ExampleNetwork", "wifi_key": "example-passphrase", "wifi_security": "WPA2-AES-PSK"})

        self.assertEqual(status, 200)
        self.assertIn("No connected device can be changed now.", body)
        self.assertNotIn('name="confirmed" value="1"', body)

    def test_wifi_routes_require_login(self):
        status, _, _ = self.request("POST", "/wifi", self.wifi_form(), cookie=False)
        self.assertEqual(status, 401)
        status, _, _ = self.request("POST", "/wifi/all", {"wifi_ssid": "x"}, cookie=False)
        self.assertEqual(status, 401)

    def test_dashboard_wifi_section_is_collapsed_and_states_remote_change(self):
        _, body, _ = self.request("GET", "/")

        self.assertIn("<details><summary>Update all device Wi-Fi</summary>", body)
        self.assertIn('action="/wifi/all"', body)
        self.assertIn("Wi-Fi can also be changed for a single device on its Manage page.", body)
        self.assertNotIn("Wi-Fi can be changed remotely", body)
        self.assertNotIn("uart-bootstrap.py", body)
        self.assertNotIn("only work on firmware", body)
        self.assertNotIn("can only be changed over UART", body)

    def test_dashboard_shows_served_firmware_and_ota_all_section(self):
        self.write_state("served.json", {"firmware_version": "2.2.0", "stock_firmware_version": "1.6.1"})

        _, body, _ = self.request("GET", "/")

        self.assertIn("<details><summary>Update all device firmware</summary>", body)
        self.assertIn('action="/ota/all"', body)
        self.assertIn("2.2.0 (stock 1.6.1)", body)

    def test_ota_all_confirm_lists_send_and_blocked_without_publishing(self):
        topic = command_topic("424242", "ota-upgrade")
        sock = self.connect("424242", [topic])
        self.write_state("names.json", {"98765": "Offline"})

        status, body, _ = self.request("POST", "/ota/all", {})

        self.assertEqual(status, 200)
        self.assertIn("Confirm firmware update for all devices", body)
        self.assertIn("<td>will send</td>", body)
        self.assertIn("<td>blocked</td>", body)
        self.assertIn("device 98765 is offline", body)
        self.assertIn('name="confirmed" value="1"', body)
        self.assertEqual(sock.sent, [])

    def test_ota_all_confirmed_publishes_force_to_online_device_only(self):
        topic = command_topic("424242", "ota-upgrade")
        sock = self.connect("424242", [topic], peer=("192.0.2.10", 40001))
        self.write_state("names.json", {"98765": "Offline"})

        status, body, _ = self.request("POST", "/ota/all", {"confirmed": "1", "devices": "424242,98765"})

        self.assertEqual(status, 200)
        self.assertIn("Firmware update results", body)
        self.assertIn("<td>sent</td>", body)
        self.assertIn("<td>blocked</td>", body)
        self.assertIn("device receipt confirmed", body)
        self.assertIn("device 98765 is offline", body)
        self.assertEqual(sock.sent, [_qos0_publish(topic, b'{"desired_version":"force"}')])
        self.publish_receipt.assert_called_once_with(
            "424242", topic, b'{"desired_version":"force"}', expected_peer=("192.0.2.10", 40001))

    def test_ota_all_blocks_when_firmware_image_missing(self):
        sock = self.connect("424242", [command_topic("424242", "ota-upgrade")])
        self.cfg.AWAIR_IMAGE_PATH = os.path.join(self.tmp.name, "missing.bin")

        status, body, _ = self.request("POST", "/ota/all", {})
        self.assertIn("firmware image is missing", body)
        self.assertNotIn('name="confirmed" value="1"', body)
        self.assertIn("No connected device can be updated now.", body)

        status, body, _ = self.request("POST", "/ota/all", {"confirmed": "1", "devices": "424242"})
        self.assertEqual(status, 200)
        self.assertIn("firmware image is missing", body)
        self.assertEqual(sock.sent, [])
        self.publish_receipt.assert_not_called()

    def test_ota_all_confirm_ignores_devices_not_reviewed(self):
        one = self.connect("424242", [command_topic("424242", "ota-upgrade")], peer=("192.0.2.10", 40001))
        two = self.connect("98765", [command_topic("98765", "ota-upgrade")], peer=("192.0.2.11", 40002))

        status, body, _ = self.request("POST", "/ota/all", {"confirmed": "1", "devices": "424242"})

        self.assertEqual(status, 200)
        self.assertEqual(one.sent, [_qos0_publish(command_topic("424242", "ota-upgrade"), b'{"desired_version":"force"}')])
        self.assertEqual(two.sent, [])

    def test_ota_all_confirm_without_reviewed_devices_is_rejected(self):
        sock = self.connect("424242", [command_topic("424242", "ota-upgrade")])

        status, body, _ = self.request("POST", "/ota/all", {"confirmed": "1", "devices": "abc,,"})

        self.assertEqual(status, 400)
        self.assertIn("no reviewed devices to update", body)
        self.assertEqual(sock.sent, [])

    def test_ota_all_routes_require_login(self):
        status, _, _ = self.request("POST", "/ota/all", {}, cookie=False)
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
