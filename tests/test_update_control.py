"""Focused tests for targeted MQTT update delivery and admin controls."""

import io
import json
import logging
import os
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import server.admin as admin
from server.image import content_md5
from server.http_plain import arm_target_ota, _make_handler as make_ota_handler
from server.mqtt_broker import BrokerRegistry, _qos0_publish, read_packet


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


class FragmentedSocket:
    def __init__(self, data):
        self.data = data

    def recv(self, _n):
        piece, self.data = self.data[:1], self.data[1:]
        return piece


class BrokerRegistryTests(unittest.TestCase):
    def test_targeted_publish_only_reaches_device_subscribed_to_topic(self):
        registry = BrokerRegistry()
        one, two = FakeSocket(), FakeSocket()
        c1 = registry.connect(one, ("192.0.2.10", 40001), connect_body("424242"))
        c2 = registry.connect(two, ("192.0.2.11", 40002), connect_body("98765"))
        topic = "device/awair-element/424242/command/ota-upgrade"
        registry.subscribe(c1, subscribe_body(1, topic))
        registry.subscribe(c2, subscribe_body(2, "device/awair-element/98765/command/led"))

        ok, message = registry.publish_to("424242", topic, b'{"desired_version":"force"}')

        self.assertTrue(ok, message)
        self.assertEqual(one.sent, [_qos0_publish(topic, b'{"desired_version":"force"}')])
        self.assertEqual(two.sent, [])
        status = registry.status()
        self.assertEqual(status["424242"]["subscriptions"], {topic: 1})
        self.assertEqual(status["98765"]["subscriptions"], {
            "device/awair-element/98765/command/led": 1,
        })

    def test_wildcard_subscription_can_match_but_offline_or_unsubscribed_fails(self):
        registry = BrokerRegistry()
        sock = FakeSocket()
        client = registry.connect(sock, ("192.0.2.12", 40003), connect_body("424242"))
        filt = "device/awair-element/+/command/#"
        registry.subscribe(client, subscribe_body(1, filt))
        topic = "device/awair-element/424242/command/ota-upgrade"

        self.assertEqual(registry.publish_to("424242", topic, b"x")[0], True)
        self.assertEqual(registry.publish_to("16293", topic, b"x"), (False, "device is offline"))
        self.assertEqual(registry.publish_to("424242", "other/topic", b"x")[0], False)
        self.assertEqual(len(sock.sent), 1)

    def test_unsubscribe_and_disconnect_clear_device_status(self):
        registry = BrokerRegistry()
        sock = FakeSocket()
        client = registry.connect(sock, ("192.0.2.12", 40003), connect_body("424242"))
        topic = "device/awair-element/424242/command/ota-upgrade"
        registry.subscribe(client, subscribe_body(1, topic))
        packet_id = registry.unsubscribe(client, struct.pack(">H", 2) + mqtt_string(topic))
        self.assertEqual(packet_id, b"\x00\x02")
        self.assertEqual(registry.publish_to("424242", topic, b"x")[0], False)
        self.assertEqual(registry.status()["424242"]["subscriptions"], {})
        registry.disconnect(client)
        self.assertNotIn("424242", registry.status())

    def test_read_packet_handles_fragmented_input(self):
        self.assertEqual(read_packet(FragmentedSocket(b"\xd0\x00")), (0xD0, b""))


class AdminUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.image = os.path.join(self.tmp.name, "image.bin")
        with open(self.image, "wb") as f:
            f.write(b"firmware image")
        self.cfg = SimpleNamespace(
            AWAIR_STATE_PATH=os.path.join(self.tmp.name, "state"),
            AWAIR_IMAGE_PATH=self.image,
            AWAIR_MQTT_MODE="bundled",
            AWAIR_SERVER_IP="192.0.2.1",
            AWAIR_TLS_PORT=8443,
            AWAIR_MQTT_PORT=1883,
            AWAIR_ADMIN_PORT="8081",
        )
        self.registry = BrokerRegistry()
        def publish_receipt(device_id, topic, payload, expected_peer=None, timeout=2.0):
            sent, reason = self.registry.publish_to(device_id, topic, payload, expected_peer)
            return sent, sent, "PUBACK" if sent else reason
        self.publish_receipt = mock.Mock(side_effect=publish_receipt)
        self.registry.publish_with_receipt = self.publish_receipt
        self.patcher = mock.patch.object(admin, "BROKER_REGISTRY", self.registry)
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def post(self, path, body, cookie=None):
        handler_class = admin._make_handler(self.cfg, "test-key", logging.getLogger("test"))
        handler = object.__new__(handler_class)
        handler.path = path
        handler.headers = {"Content-Length": str(len(body)), "Cookie": cookie or ""}
        handler.rfile = io.BytesIO(body.encode("utf-8"))
        captured = {}

        def fake_html(status, page, headers=()):
            captured.update(status=status, body=page.encode("utf-8"), headers=headers)
            return status

        handler._html = fake_html
        result = handler.do_POST()
        return captured.get("status", result), None, captured.get("body", b"")

    def login(self):
        return "admin=test-key"

    def test_update_requires_authentication(self):
        status, _cookie, body = self.post("/ota/update", "update_device=424242")
        self.assertEqual(status, 401)
        self.assertIn(b"Log in", body)

    def test_invalid_and_offline_targets_return_clear_failures(self):
        cookie = self.login()
        status, _set_cookie, body = self.post("/ota/update", "update_device=not-a-device", cookie)
        self.assertEqual(status, 400)
        self.assertIn(b"valid numeric device ID", body)
        status, _set_cookie, body = self.post("/ota/update", "update_device=424242", cookie)
        self.assertEqual(status, 400)
        self.assertIn(b"device 424242 is offline", body)

    def test_update_sends_only_target_command_without_arming_downloads(self):
        one, two = FakeSocket(), FakeSocket()
        c1 = self.registry.connect(one, ("192.0.2.10", 40001), connect_body("424242"))
        c2 = self.registry.connect(two, ("192.0.2.11", 40002), connect_body("98765"))
        topic = "device/awair-element/424242/command/ota-upgrade"
        self.registry.subscribe(c1, subscribe_body(1, topic))
        self.registry.subscribe(c2, subscribe_body(2, "device/awair-element/98765/command/led"))
        cookie = self.login()

        status, _set_cookie, body = self.post("/ota/update", "update_device=424242", cookie)

        self.assertEqual(status, 200)
        self.assertIn(b"Sent to device", body)
        self.assertIn(b"device receipt confirmed", body)
        self.assertNotIn(b"Warning", body)
        self.assertEqual(one.sent, [_qos0_publish(topic, b'{"desired_version":"force"}')])
        self.publish_receipt.assert_called_once_with("424242", topic, b'{"desired_version":"force"}', expected_peer=("192.0.2.10", 40001))
        self.assertEqual(two.sent, [])
        self.assertFalse(os.path.exists(os.path.join(self.cfg.AWAIR_STATE_PATH, "ota_targets.json")))

    def test_dashboard_shows_live_status_subscriptions_and_update_button(self):
        sock = FakeSocket()
        client = self.registry.connect(sock, ("192.0.2.10", 40001), connect_body("424242"))
        topic = "device/awair-element/424242/command/ota-upgrade"
        self.registry.subscribe(client, subscribe_body(1, topic))
        handler = object.__new__(admin._make_handler(
            self.cfg, "test-key", logging.getLogger("test")))

        page = handler._dashboard()

        self.assertIn("online", page)
        self.assertIn(topic, page)
        # OTA moved off the dashboard to the device manage page.
        self.assertNotIn('name="update_device"', page)
        self.assertIn('href="/device/424242"', page)

    def test_shared_ip_still_sends_command_only_to_selected_device(self):
        one, two = FakeSocket(), FakeSocket()
        c1 = self.registry.connect(one, ("192.0.2.10", 40001), connect_body("424242"))
        c2 = self.registry.connect(two, ("192.0.2.10", 40002), connect_body("98765"))
        topic = "device/awair-element/424242/command/ota-upgrade"
        self.registry.subscribe(c1, subscribe_body(1, topic))
        cookie = self.login()

        status, _set_cookie, body = self.post("/ota/update", "update_device=424242", cookie)

        self.assertEqual(status, 200)
        self.assertIn(b"Sent to device", body)
        self.assertEqual(one.sent, [_qos0_publish(topic, b'{"desired_version":"force"}')])
        self.publish_receipt.assert_called_once_with("424242", topic, b'{"desired_version":"force"}', expected_peer=("192.0.2.10", 40001))
        self.assertEqual(two.sent, [])

    def test_https_ota_route_serves_public_image_repeatedly(self):
        arm_target_ota(self.cfg, "424242", "192.0.2.10", content_md5(self.image))
        handler_type = make_ota_handler(self.cfg)

        class InProcessHandler(handler_type):
            def __init__(self, peer_ip):
                self.path = "/firmwares/default"
                self.client_address = (peer_ip, 12345)
                self.response = None

            def _send(self, status, body=b"", headers=()):
                self.response = (status, body, dict(headers))

        matching = object.__new__(InProcessHandler)
        matching.__init__("192.0.2.10")
        handler_type.do_GET(matching)
        self.assertEqual(matching.response[0], 200)
        self.assertEqual(matching.response[1], b"firmware image")
        self.assertEqual(matching.response[2]["Content-MD5"], content_md5(self.image))

        retry = object.__new__(InProcessHandler)
        retry.__init__("192.0.2.10")
        handler_type.do_GET(retry)
        self.assertEqual(retry.response[0], 200)
        self.assertEqual(retry.response[1], b"firmware image")

        other = object.__new__(InProcessHandler)
        other.__init__("192.0.2.11")
        handler_type.do_GET(other)
        self.assertEqual(other.response[0], 200)
        self.assertEqual(other.response[1], b"firmware image")


if __name__ == "__main__":
    unittest.main()
