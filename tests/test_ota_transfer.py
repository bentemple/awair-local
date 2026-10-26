"""Regression coverage for the slow TLS firmware download path."""

import base64
import hashlib
import io
import unittest

from server import http_tls, http_plain


class FakeConnection:
    def __init__(self, timeout=None, fail_after=None):
        self.timeout = timeout
        self.timeouts = []
        self.writes = []
        self.fail_after = fail_after

    def gettimeout(self):
        return self.timeout

    def settimeout(self, timeout):
        self.timeouts.append(timeout)
        self.timeout = timeout

    def do_handshake(self):
        pass

    def cipher(self):
        return ("test-cipher", "TLSv1.2", 128)

    def makefile(self, mode, buffering=None):
        return io.BytesIO()

    def write(self, data):
        if self.fail_after is not None and len(self.writes) >= self.fail_after:
            raise OSError("simulated transfer failure")
        self.writes.append(bytes(data))
        return len(data)


def bare_handler(handler_type, connection):
    handler = object.__new__(handler_type)
    handler.connection = connection
    handler.request = connection
    handler.client_address = ("192.0.2.10", 12345)
    handler.request_version = "HTTP/1.1"
    handler.command = "GET"
    handler.requestline = "GET /firmwares/default HTTP/1.1"
    handler._headers_buffer = []
    handler.wfile = connection
    handler.close_connection = False
    return handler


class OtaTransferTests(unittest.TestCase):
    def test_tls_setup_replaces_handshake_timeout_after_handshake(self):
        class Config:
            pass

        connection = FakeConnection()
        handler_type = http_tls._make_handler(Config())
        handler = bare_handler(handler_type, connection)
        handler.setup()

        self.assertEqual(connection.timeouts, [http_tls.HANDSHAKE_TIMEOUT, http_tls.HTTP_TIMEOUT])
        self.assertEqual(connection.gettimeout(), http_tls.HTTP_TIMEOUT)

    def test_binary_body_uses_bounded_writes_and_preserves_response_bytes(self):
        body = bytes(range(256)) * 1935 + bytes(range(36))
        self.assertEqual(len(body), 495_396)
        digest = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
        connection = FakeConnection(timeout=http_tls.HTTP_TIMEOUT)
        handler = bare_handler(http_plain._make_handler(object()), connection)

        handler._send(200, body, [
            ("Content-Type", "application/octet-stream"),
            ("Content-MD5", digest),
            ("X-CURR-VER", "1.6.1+local.test"),
        ])

        self.assertGreater(len(connection.writes), 2)
        self.assertTrue(all(len(chunk) <= http_plain.WRITE_CHUNK_SIZE for chunk in connection.writes))
        payload = b"".join(connection.writes)
        header, sent_body = payload.split(b"\r\n\r\n", 1)
        self.assertTrue(header.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(b"Content-Length: 495396", header)
        self.assertIn(("Content-MD5: " + digest).encode("ascii"), header)
        self.assertIn(b"Connection: close\r\n", header)
        self.assertEqual(sent_body, body)
        self.assertEqual(connection.timeouts, [http_plain.TRANSFER_TIMEOUT, http_tls.HTTP_TIMEOUT])

    def test_transfer_timeout_is_restored_after_write_error(self):
        connection = FakeConnection(timeout=10, fail_after=1)
        handler = bare_handler(http_plain._make_handler(object()), connection)

        with self.assertRaisesRegex(OSError, "simulated transfer failure"):
            handler._send(200, b"x" * (http_plain.WRITE_CHUNK_SIZE + 1))

        self.assertEqual(connection.timeouts, [http_plain.TRANSFER_TIMEOUT, 10])
        self.assertEqual(connection.gettimeout(), 10)

    def test_short_json_response_keeps_length_and_closes_connection(self):
        body = b'{"utc_in_seconds":1}'
        connection = FakeConnection(timeout=http_tls.HTTP_TIMEOUT)
        handler = bare_handler(http_plain._make_handler(object()), connection)

        handler._send(200, body, [("Content-Type", "application/json")])

        payload = b"".join(connection.writes)
        header, sent_body = payload.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length: 20", header)
        self.assertIn(b"Content-Type: application/json\r\n", header)
        self.assertEqual(sent_body, body)
        self.assertEqual(connection.timeouts, [http_plain.TRANSFER_TIMEOUT, http_tls.HTTP_TIMEOUT])


if __name__ == "__main__":
    unittest.main()
