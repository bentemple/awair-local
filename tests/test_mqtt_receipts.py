"""QoS 1 command receipts for the bundled MQTT broker."""
import queue
import socket
import struct
import threading
import time
import unittest
from unittest import mock

from server import mqtt_broker


DEVICE_ID = "123"
TOPIC = "device/awair-element/123/command/led"


def _packet(packet_type, body):
    return bytes([packet_type]) + mqtt_broker.encode_remaining_length(len(body)) + body


def _mqtt_string(value):
    value = value.encode()
    return struct.pack(">H", len(value)) + value


def _connect_packet():
    client_id = b"device-awair-element-123"
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client_id)) + client_id
    return _packet(0x10, body)


def _subscribe_packet(packet_id=7, qos=1):
    return _packet(0x82, struct.pack(">H", packet_id) + _mqtt_string(TOPIC) + bytes([qos]))


def _connected_client(registry, conn, peer=("peer", 1), qos=1):
    client_id = b"device-awair-element-123"
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client_id)) + client_id
    client = registry.connect(conn, peer, body)
    registry.subscribe(client, struct.pack(">H", 1) + _mqtt_string(TOPIC) + bytes([qos]))
    return client


def _published_packet_id(packet):
    self = packet
    remaining, offset, multiplier = 0, 1, 1
    while True:
        digit = self[offset]
        offset += 1
        remaining += (digit & 0x7f) * multiplier
        if digit < 0x80:
            break
        multiplier *= 128
    topic_len = struct.unpack_from(">H", self, offset)[0]
    return struct.unpack_from(">H", self, offset + 2 + topic_len)[0]


class MemoryConn:
    def __init__(self):
        self.sent = []
        self.condition = threading.Condition()

    def sendall(self, data):
        with self.condition:
            self.sent.append(data)
            self.condition.notify_all()

    def wait_sent(self, count):
        deadline = time.monotonic() + 2
        with self.condition:
            while len(self.sent) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError("publisher did not send expected packet")
                self.condition.wait(remaining)


class WireConn(MemoryConn):
    """Blocking input queue so the test can deliver PUBACK after the PUBLISH."""
    def __init__(self):
        super().__init__()
        self.input = queue.Queue()
        self.buffer = bytearray()
        self.condition = threading.Condition()

    def settimeout(self, timeout):
        pass

    def feed(self, data):
        self.input.put(data)

    def recv(self, size):
        while not self.buffer:
            chunk = self.input.get()
            if chunk is None:
                return b""
            self.buffer.extend(chunk)
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result

    def sendall(self, data):
        super().sendall(data)

    def wait_sent(self, count):
        deadline = time.monotonic() + 2
        with self.condition:
            while len(self.sent) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError("broker did not send expected packet")
                self.condition.wait(remaining)


class MqttReceiptTests(unittest.TestCase):
    def test_wire_qos1_publish_and_puback_complete_receipt(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = WireConn()
        conn.feed(_connect_packet() + _subscribe_packet())
        broker_thread = threading.Thread(
            target=mqtt_broker.handle_bundled, args=(conn, ("peer", 1), mock.Mock(), registry)
        )
        broker_thread.start()
        conn.wait_sent(2)  # CONNACK and SUBACK
        self.assertEqual(conn.sent[1], b"\x90\x03\x00\x07\x01")

        result = []
        publish_thread = threading.Thread(
            target=lambda: result.append(registry.publish_with_receipt(DEVICE_ID, TOPIC, b"on", timeout=1))
        )
        publish_thread.start()
        conn.wait_sent(3)
        published = conn.sent[2]
        self.assertEqual(published[0] & 0x06, 0x02)
        packet_id = _published_packet_id(published)
        conn.feed(_packet(0x40, struct.pack(">H", packet_id)))
        publish_thread.join(1)
        self.assertFalse(publish_thread.is_alive())
        self.assertEqual(result, [(True, True, "command acknowledged")])

        conn.feed(_packet(0xE0, b""))
        broker_thread.join(1)
        self.assertFalse(broker_thread.is_alive())

    def test_timeout_is_unknown_and_late_ack_cannot_confirm_later_publish(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = MemoryConn()
        client = _connected_client(registry, conn)
        initial_packet_count = len(conn.sent)
        first = registry.publish_with_receipt(DEVICE_ID, TOPIC, b"first", timeout=0)
        self.assertEqual(first, (True, False, "acknowledgment timed out; command delivery is unknown"))
        self.assertEqual(len(conn.sent), initial_packet_count + 1)
        self.assertEqual(conn.sent[-1][0] & 0x08, 0, "timed-out publish is not marked DUP")
        first_id = _published_packet_id(conn.sent[-1])
        second_result = []
        thread = threading.Thread(target=lambda: second_result.append(
            registry.publish_with_receipt(DEVICE_ID, TOPIC, b"second", timeout=0.5)))
        thread.start()
        conn.wait_sent(2)
        second_id = _published_packet_id(conn.sent[-1])
        self.assertNotEqual(first_id, second_id)
        registry.acknowledge(client, first_id)
        self.assertTrue(thread.is_alive())
        registry.acknowledge(client, second_id)
        thread.join(1)
        self.assertEqual(second_result, [(True, True, "command acknowledged")])

    def test_wrong_connection_ack_is_ignored_and_registry_lock_stays_responsive(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = MemoryConn()
        client = _connected_client(registry, conn)
        result = []
        thread = threading.Thread(target=lambda: result.append(
            registry.publish_with_receipt(DEVICE_ID, TOPIC, b"on", timeout=1)))
        thread.start()
        conn.wait_sent(1)
        packet_id = _published_packet_id(conn.sent[-1])
        other = mqtt_broker.BrokerClient("other", "999", ("other", 2), MemoryConn())
        registry.connect(other.conn, other.peer,
                         b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x05other")
        self.assertIn(DEVICE_ID, registry.status())
        self.assertFalse(registry.acknowledge(client, packet_id + 1))
        self.assertFalse(registry.acknowledge(other, packet_id))
        self.assertTrue(thread.is_alive())
        self.assertTrue(registry.acknowledge(client, packet_id))
        thread.join(1)
        self.assertEqual(result[0][:2], (True, True))

    def test_disconnect_wakes_waiter_and_qos0_grant_has_no_receipt(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = MemoryConn()
        client = _connected_client(registry, conn, qos=0)
        self.assertEqual(registry.publish_with_receipt(DEVICE_ID, TOPIC, b"on", timeout=0.1),
                         (True, False, "command sent; subscriber granted QoS 0, so no receipt is available"))
        client.subscriptions[TOPIC] = 1
        results = []
        thread = threading.Thread(target=lambda: results.append(
            registry.publish_with_receipt(DEVICE_ID, TOPIC, b"again", timeout=2)))
        thread.start()
        conn.wait_sent(2)
        registry.disconnect(client)
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results[0][:2], (True, False))
        self.assertEqual(results[0][2], "device disconnected before acknowledgment")

if __name__ == "__main__":
    unittest.main()
