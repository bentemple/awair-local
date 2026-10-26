"""Coverage for progressive, same-page device settings submissions."""

import io
import json
import logging
import os
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlencode

import server.admin as admin
from server.mqtt_broker import BrokerRegistry, _qos0_publish


def mqtt_string(value):
    raw = value.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def connect_body(device_id):
    return (mqtt_string("MQTT") + bytes([4, 0]) + struct.pack(">H", 60)
            + mqtt_string(f"device-awair-element-{device_id}"))


def subscribe_body(packet_id, topic):
    return struct.pack(">H", packet_id) + mqtt_string(topic) + bytes([1])


def topic(device_id, command):
    return f"device/awair-element/{device_id}/command/{command}"


class FakeSocket:
    def __init__(self):
        self.sent = []

    def sendall(self, data):
        self.sent.append(bytes(data))


class InlineSettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = SimpleNamespace(AWAIR_STATE_PATH=os.path.join(self.tmp.name, "state"),
                                   AWAIR_IMAGE_PATH=os.path.join(self.tmp.name, "image.bin"),
                                   AWAIR_MQTT_MODE="bundled", AWAIR_SERVER_IP="192.0.2.1",
                                   AWAIR_TLS_PORT=8443, AWAIR_MQTT_PORT=1883,
                                   AWAIR_ADMIN_PORT="8081")
        self.registry = BrokerRegistry()
        def publish_receipt(device_id, command, payload, expected_peer=None, timeout=2.0):
            sent, reason = self.registry.publish_to(device_id, command, payload, expected_peer)
            return sent, sent, "PUBACK" if sent else reason
        self.publish_receipt = mock.Mock(side_effect=publish_receipt)
        self.registry.publish_with_receipt = self.publish_receipt
        self.patch = mock.patch.object(admin, "BROKER_REGISTRY", self.registry)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def connect(self, device_id, command):
        sock = FakeSocket()
        peer = ("192.0.2.10", 40001)
        client = self.registry.connect(sock, peer, connect_body(device_id))
        self.registry.subscribe(client, subscribe_body(1, topic(device_id, command)))
        return sock

    def request(self, method, path, form=None, *, accept="", cookie=True):
        handler_class = admin._make_handler(self.cfg, "test-key", logging.getLogger("test"))
        handler = object.__new__(handler_class)
        raw = urlencode(form or {}).encode()
        handler.path = path
        handler.headers = {"Content-Length": str(len(raw)),
                           "Cookie": "admin=test-key" if cookie else "", "Accept": accept}
        handler.rfile = io.BytesIO(raw)
        captured = {}

        def fake_send(status, body=b"", ctype="text/html; charset=utf-8", headers=()):
            captured.update(status=status, body=body, ctype=ctype, headers=dict(headers))

        handler._send = fake_send
        (handler.do_POST if method == "POST" else handler.do_GET)()
        return captured["status"], captured["body"].decode("utf-8", "replace"), captured

    def test_async_success_publishes_once_and_returns_command_sent_json(self):
        command_topic = topic("424242", "led")
        sock = self.connect("424242", "led")

        status, body, response = self.request(
            "POST", "/cmd/led", {"device": "424242", "mode": "auto", "brightness": "47"},
            accept="application/json")

        self.assertEqual(status, 200)
        self.assertEqual(response["ctype"], "application/json; charset=utf-8")
        self.assertEqual(json.loads(body), {
            "message": "Sent to device 424242; device receipt confirmed.",
            "delivery_note": ""})
        self.assertEqual(sock.sent, [_qos0_publish(command_topic, b'{"mode":"auto","brightness":47}')])
        self.publish_receipt.assert_called_once_with("424242", command_topic, b'{"mode":"auto","brightness":47}', expected_peer=("192.0.2.10", 40001))

    def test_async_validation_and_offline_errors_are_json_without_publish(self):
        status, body, response = self.request(
            "POST", "/cmd/led", {"device": "424242", "mode": "bad", "brightness": "50"},
            accept="application/json")
        self.assertEqual((status, response["ctype"]), (400, "application/json; charset=utf-8"))
        self.assertIn("invalid value for mode", json.loads(body)["error"])

        status, body, _ = self.request(
            "POST", "/cmd/led", {"device": "424242", "mode": "auto", "brightness": "50"},
            accept="application/json")
        self.assertEqual(status, 400)
        self.assertIn("device 424242 is offline", json.loads(body)["error"])

    def test_unacknowledged_publish_is_reported_as_sent_with_warning(self):
        self.connect("424242", "led")
        self.publish_receipt.side_effect = lambda *args, **kwargs: (True, False, "PUBACK timeout")
        status, body, _ = self.request(
            "POST", "/cmd/led", {"device": "424242", "mode": "auto", "brightness": "47"},
            accept="application/json")
        result = json.loads(body)
        self.assertEqual(status, 200)
        self.assertIn("Sent to device 424242", result["message"])
        self.assertIn("receipt not confirmed", result["message"])
        self.assertIn("Warning", result["delivery_note"])

    def test_settings_readback_uses_recorded_ip_and_is_authenticated(self):
        os.makedirs(self.cfg.AWAIR_STATE_PATH, exist_ok=True)
        with open(os.path.join(self.cfg.AWAIR_STATE_PATH, "devices.json"), "w") as f:
            json.dump({"424242": {"last_ip": "192.0.2.42"}}, f)
        result = {"settings": {"led": {"mode": "auto", "brightness": 47}},
                  "firmware_version": "1.6.1", "firmware_hash": "1234abcd",
                  "notes": ["Send the selected time zone to save the correction."]}
        with mock.patch.object(admin, "read_device_settings", return_value=result) as read:
            status, body, response = self.request("GET", "/device/424242/settings?target=203.0.113.9",
                                                  accept="application/json")
            self.assertEqual(status, 200)
            self.assertEqual(response["ctype"], "application/json; charset=utf-8")
            self.assertEqual(json.loads(body), result)
            read.assert_called_once_with("192.0.2.42", timeout=1.5)

            status, body, _ = self.request("GET", "/device/424242/settings", cookie=False,
                                           accept="application/json")
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body), {"error": "Login required."})
            self.assertEqual(read.call_count, 1)

    def test_async_expired_session_returns_json_401(self):
        status, body, response = self.request(
            "POST", "/cmd/led", {"device": "424242", "mode": "auto", "brightness": "50"},
            accept="application/json", cookie=False)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), {"error": "Login required."})
        self.assertEqual(response["headers"]["Location"], "/login")

    def test_no_javascript_fallback_keeps_html_success_page(self):
        command_topic = topic("424242", "preference")
        sock = self.connect("424242", "preference")
        status, body, response = self.request(
            "POST", "/cmd/preference", {"device": "424242", "preference": "sleep"})
        self.assertEqual(status, 200)
        self.assertEqual(response["ctype"], "text/html; charset=utf-8")
        self.assertIn("device receipt confirmed", body)
        self.assertEqual(sock.sent, [_qos0_publish(command_topic, b'{"preference":"sleep"}')])
        self.publish_receipt.assert_called_once_with("424242", command_topic, b'{"preference":"sleep"}', expected_peer=("192.0.2.10", 40001))

    def test_destructive_confirmation_remains_html_and_static_js_is_same_origin(self):
        sock = self.connect("424242", "sysctrl")
        status, body, _ = self.request(
            "POST", "/cmd/sysctrl", {"device": "424242", "command": "factory-reset"},
            accept="application/json")
        self.assertEqual(status, 200)
        self.assertIn('name="confirmed" value="1"', body)
        self.assertEqual(sock.sent, [])

        status, page, response = self.request("GET", "/device/424242")
        self.assertEqual(status, 200)
        self.assertIn('script-src \'self\'', admin.CSP)
        self.assertIn('connect-src \'self\'', admin.CSP)
        self.assertIn('<script defer src="/admin.js"></script>', page)
        self.assertIn('data-async="settings"', page)
        self.assertIn('data-setting-field="brightness"', page)
        self.assertIn('role="status" aria-live="polite"', page)
        self.assertNotIn('data-async="settings"', page.split('action="/cmd/sysctrl"', 1)[1])

        status, script, response = self.request("GET", "/admin.js")
        self.assertEqual(status, 200)
        self.assertEqual(response["ctype"], "text/javascript; charset=utf-8")
        self.assertIn("fetch(form.action", script)
        self.assertIn("/settings`", script)
        self.assertIn("edited.has(control)", script)
        self.assertIn("refreshDeviceSettings", script)
        self.assertIn("finally", script)


if __name__ == "__main__":
    unittest.main()
