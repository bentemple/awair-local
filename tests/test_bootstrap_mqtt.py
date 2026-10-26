import socket
import unittest

import bootstrap


class MqttKeepaliveTest(unittest.TestCase):
    def test_connect_and_pingreq_are_answered(self):
        srv, err = bootstrap.start_mqtt_keepalive(0, bind="127.0.0.1")
        self.assertIsNone(err)
        try:
            port = srv.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(b"\x10\x00")
                self.assertEqual(sock.recv(4), b"\x20\x02\x00\x00")
                sock.sendall(b"\xc0\x00")
                self.assertEqual(sock.recv(2), b"\xd0\x00")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_port_in_use_returns_error(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            port = busy.getsockname()[1]
            srv, err = bootstrap.start_mqtt_keepalive(port, bind="127.0.0.1")
            self.assertIsNone(srv)
            self.assertIsInstance(err, OSError)


if __name__ == "__main__":
    unittest.main()
