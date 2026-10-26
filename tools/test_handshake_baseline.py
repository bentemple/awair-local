import unittest
import asyncio
import socket
import tempfile
from pathlib import Path
from types import SimpleNamespace

from handshake_baseline import check_server_hello, may_forward, read_record, serve


def server_hello(version=b"\x03\x03", cipher=b"\xc0\x2f", extensions=b""):
    body = version + b"\x00" * 32 + b"\x00" + cipher + b"\x00"
    if extensions:
        body += len(extensions).to_bytes(2, "big") + extensions
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


class HandshakeBaselineTest(unittest.TestCase):
    def test_application_data_and_unknown_records_cannot_be_forwarded(self):
        self.assertEqual([i for i in range(256) if may_forward(i)], [20, 21, 22])

    def test_only_tls12_server_hello_accepted(self):
        self.assertEqual(check_server_hello(server_hello()), "0xc02f")
        for hello in (server_hello(version=b"\x03\x02"),
                      server_hello(cipher=b"\x13\x01"),
                      server_hello(extensions=b"\x00\x2b\x00\x02\x03\x04")):
            with self.assertRaises(ValueError):
                check_server_hello(hello)


class HandshakeRelayTest(unittest.IsolatedAsyncioTestCase):
    async def check_payload_blocked(self, sender):
        client_hello_body = b"\x03\x03" + b"\x00" * 32 + b"\x00\x00\x02\xc0\x2f\x01\x00"
        message = b"\x01" + len(client_hello_body).to_bytes(3, "big") + client_hello_body
        hello = b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message
        payload = b"firmware must not pass"
        app_record = b"\x17\x03\x03" + len(payload).to_bytes(2, "big") + payload
        received = asyncio.get_running_loop().create_future()

        async def upstream(reader, writer):
            try:
                await read_record(reader)
                writer.write(server_hello())
                if sender == "server":
                    writer.write(app_record)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1000), 1)
                if not received.done():
                    received.set_result(data)
            finally:
                writer.close()

        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as port_picker:
                port_picker.bind(("127.0.0.1", 0))
                port = port_picker.getsockname()[1]
            args = SimpleNamespace(listen="127.0.0.1", port=port, sensor=["127.0.0.1"],
                                   upstream="127.0.0.1", upstream_port=server.sockets[0].getsockname()[1],
                                   duration=0.4, output=Path(tmp))
            relay = asyncio.create_task(serve(args))
            try:
                for _ in range(50):
                    try:
                        reader, writer = await asyncio.open_connection("127.0.0.1", port)
                        break
                    except OSError:
                        await asyncio.sleep(0.005)
                else:
                    self.fail("relay did not start")
                writer.write(hello)
                await writer.drain()
                self.assertEqual(await read_record(reader), server_hello())
                if sender == "client":
                    writer.write(app_record)
                    await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(1000), 1), b"")
                self.assertEqual(await asyncio.wait_for(received, 1), b"")
                writer.close()
                await relay
            finally:
                relay.cancel()
                await asyncio.gather(relay, return_exceptions=True)
                server.close()
                await server.wait_closed()

    async def test_server_firmware_record_is_not_forwarded(self):
        await self.check_payload_blocked("server")

    async def test_client_request_record_is_not_forwarded(self):
        await self.check_payload_blocked("client")


if __name__ == "__main__":
    unittest.main()
