"""Unit coverage for the shared plaintext/TLS MQTT listener transport choice."""
import socket
import struct
import unittest
from unittest import mock

from server import mqtt_broker


class FakeConn:
    def __init__(self, first_byte):
        self.first_byte = first_byte
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def recv(self, size, flags=0):
        if flags != socket.MSG_PEEK:
            raise AssertionError("transport detection must not consume the first byte")
        return self.first_byte


class FakeWrappedConn:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def cipher(self):
        return ("FAKE-CIPHER", "TLSv1.2", 128)


class FakeTLSContext:
    def __init__(self):
        self.wrapped = FakeWrappedConn()
        self.calls = []

    def wrap_socket(self, conn, server_side):
        self.calls.append((conn, server_side))
        return self.wrapped


class MqttTransportTests(unittest.TestCase):
    def test_plaintext_factory_connect_stays_on_plain_transport(self):
        conn = FakeConn(b"\x10")
        tls = FakeTLSContext()
        result = mqtt_broker._maybe_wrap_tls(conn, tls, mock.Mock(), ("peer", 1))
        self.assertIs(result, conn)
        self.assertEqual(conn.timeouts, [mqtt_broker.TLS_HANDSHAKE_TIMEOUT, None])
        self.assertEqual(tls.calls, [])

    def test_tls_normal_connect_is_wrapped_after_non_consuming_peek(self):
        conn = FakeConn(b"\x16")
        tls = FakeTLSContext()
        result = mqtt_broker._maybe_wrap_tls(conn, tls, mock.Mock(), ("peer", 1))
        self.assertIs(result, tls.wrapped)
        self.assertEqual(tls.calls, [(conn, True)])
        self.assertEqual(tls.wrapped.timeouts, [None])

    def test_transport_detection_can_be_disabled_for_legacy_listener(self):
        conn = FakeConn(b"\x16")
        self.assertIs(mqtt_broker._maybe_wrap_tls(conn, None, mock.Mock(), ("peer", 1)), conn)
        self.assertEqual(conn.timeouts, [])

    def test_enable_keepalive_turns_on_so_keepalive_on_loopback_socket(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client = accepted = None
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            client = socket.create_connection(listener.getsockname())
            accepted, _ = listener.accept()
            mqtt_broker._enable_keepalive(accepted)
            self.assertEqual(accepted.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE), 1)
        finally:
            for s in (accepted, client, listener):
                if s is not None:
                    s.close()


DEVICE_CLIENT_ID = b"device-awair-element-123"
PINGREQ = b"\xc0\x00"


def _connect_packet(keepalive):
    body = (b"\x00\x04MQTT" + bytes([4, 0x02]) + struct.pack(">H", keepalive)
            + struct.pack(">H", len(DEVICE_CLIENT_ID)) + DEVICE_CLIENT_ID)
    return bytes([0x10]) + mqtt_broker.encode_remaining_length(len(body)) + body


class ScriptedConn:
    """Replays scripted bytes; TIMEOUT raises socket.timeout as a silent peer would."""
    TIMEOUT = object()

    def __init__(self, registry, steps):
        self.registry = registry
        self.steps = list(steps)
        self.buf = b""
        self.timeouts = []
        self.sent = []
        self.registered_at_timeout = None

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size, flags=0):
        if not self.buf:
            step = self.steps.pop(0)
            if step is self.TIMEOUT:
                self.registered_at_timeout = "123" in self.registry.status()
                raise socket.timeout("timed out")
            self.buf = step
        out, self.buf = self.buf[:size], self.buf[size:]
        return out


class KeepaliveTests(unittest.TestCase):
    def test_silent_client_is_dropped_from_registry_after_keepalive_timeout(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = ScriptedConn(registry, [_connect_packet(1), ScriptedConn.TIMEOUT])
        mqtt_broker.handle_bundled(conn, ("peer", 1), mock.Mock(), registry)
        self.assertTrue(conn.registered_at_timeout)
        self.assertEqual(registry.status(), {})
        self.assertEqual(conn.timeouts, [mqtt_broker._read_timeout_for_keepalive(1)])

    def test_pingreq_within_window_keeps_client_registered(self):
        registry = mqtt_broker.BrokerRegistry()
        conn = ScriptedConn(registry, [_connect_packet(1), PINGREQ, ScriptedConn.TIMEOUT])
        mqtt_broker.handle_bundled(conn, ("peer", 1), mock.Mock(), registry)
        self.assertEqual(conn.sent[-1], mqtt_broker.PINGRESP)
        self.assertTrue(conn.registered_at_timeout)
        self.assertEqual(registry.status(), {})

    def test_read_timeout_is_grace_factor_with_default_and_cap(self):
        timeout = mqtt_broker._read_timeout_for_keepalive
        self.assertEqual(timeout(60), 90)
        self.assertEqual(timeout(0), 90)
        self.assertEqual(timeout(65535), mqtt_broker.MAX_READ_TIMEOUT_SECONDS)


if __name__ == "__main__":
    unittest.main()
