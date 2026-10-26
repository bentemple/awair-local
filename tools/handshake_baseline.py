"""Relay TLS 1.2 handshakes only; never forward application-data records.

Use briefly in place of the sensor proxy to compare genuine-server certificate
acceptance. TLS 1.3 and resumed ClientHello sessions are explicitly rejected.
The fixed upstream is supplied by the operator; this is not a general proxy.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
from datetime import datetime, timezone

from mitmproxy.tls import ClientHello


def check_client_hello(record):
    if record[0] != 22 or record[5] != 1:
        raise ValueError("Expected an initial ClientHello")
    body = record[9:]
    if len(body) != int.from_bytes(record[6:9], "big") or len(body) < 35:
        raise ValueError("Fragmented or malformed ClientHello")
    hello = ClientHello(body)
    if body[:2] != b"\x03\x03" or body[34] != 0:
        raise ValueError("Only fresh TLS 1.2 sessions are allowed")
    for kind, value in hello.extensions:
        if kind in (41, 42) or kind == 35 and value:
            raise ValueError("PSK/early data/session resumption is forbidden")
        if kind == 43 and b"\x03\x04" in value:
            raise ValueError("TLS 1.3 is forbidden")


def check_server_hello(record):
    payload = record[5:]
    if record[0] != 22 or not payload or payload[0] != 2:
        raise ValueError("Expected a TLS 1.2 ServerHello")
    size = int.from_bytes(payload[1:4], "big")
    body = payload[4:4 + size]
    if len(body) != size or len(body) < 38 or body[:2] != b"\x03\x03":
        raise ValueError("Invalid or fragmented ServerHello")
    offset = 35 + body[34]
    if len(body) < offset + 3:
        raise ValueError("Truncated ServerHello")
    cipher = int.from_bytes(body[offset:offset + 2], "big")
    if cipher in (0x1301, 0x1302, 0x1303):
        raise ValueError("TLS 1.3 cipher is forbidden")
    offset += 3
    if offset < len(body):
        if len(body) < offset + 2:
            raise ValueError("Truncated ServerHello extensions")
        end = offset + 2 + int.from_bytes(body[offset:offset + 2], "big")
        offset += 2
        if end != len(body):
            raise ValueError("Invalid ServerHello extension length")
        while offset < end:
            if offset + 4 > end:
                raise ValueError("Truncated ServerHello extension")
            kind = int.from_bytes(body[offset:offset + 2], "big")
            length = int.from_bytes(body[offset + 2:offset + 4], "big")
            value = body[offset + 4:offset + 4 + length]
            if len(value) != length or offset + 4 + length > end:
                raise ValueError("Truncated ServerHello extension value")
            if kind == 43:
                raise ValueError("TLS 1.3 supported_versions is forbidden")
            offset += 4 + length
    return f"0x{cipher:04x}"


def may_forward(record_type):
    # TLS 1.2: change_cipher_spec, alert, handshake. Explicitly excludes
    # application_data (23), heartbeat (24), and every unknown record type.
    return record_type in (20, 21, 22)


async def read_record(reader):
    header = await asyncio.wait_for(reader.readexactly(5), 8)
    size = int.from_bytes(header[3:5], "big")
    if not 0 < size <= 18432 or header[1] != 3:
        raise ValueError("Invalid TLS record")
    return header + await asyncio.wait_for(reader.readexactly(size), 8)


async def serve(args):
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    active = set()

    async def handle(reader, writer):
        task = asyncio.current_task()
        active.add(task)
        peer = writer.get_extra_info("peername")
        result = {"time": datetime.now(timezone.utc).isoformat(), "client": peer,
                  "upstream": args.upstream, "application_records_forwarded": 0}
        upstream_writer = None
        try:
            if not peer or peer[0] not in args.sensor:
                raise ValueError("Source not allowed")
            first = await read_record(reader)
            check_client_hello(first)
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(args.upstream, getattr(args, "upstream_port", 443)), 5)
            upstream_writer.write(first)
            await upstream_writer.drain()

            async def pump(source, target, direction):
                first_server = direction == "server"
                encrypted = False
                while True:
                    record = await read_record(source)
                    record_type = record[0]
                    if not may_forward(record_type):
                        result[direction + "_blocked_record_type"] = record_type
                        return
                    if first_server:
                        if record_type == 21:
                            result["server_alert"] = record[5:].hex()
                        else:
                            result["server_cipher"] = check_server_hello(record)
                        first_server = False
                    if record_type == 20:
                        encrypted = True
                        result[direction + "_change_cipher_spec"] = True
                    elif record_type == 22:
                        if encrypted:
                            result[direction + "_encrypted_handshake"] = True
                        elif direction == "client" and record[5] == 16:
                            result["client_key_exchange"] = True
                    target.write(record)
                    await target.drain()

            tasks = [asyncio.create_task(pump(reader, upstream_writer, "client")),
                     asyncio.create_task(pump(upstream_reader, writer, "server"))]
            try:
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED, timeout=12)
                for completed in done:
                    completed.result()
            finally:
                for pending in tasks:
                    pending.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.IncompleteReadError:
            result["closed"] = "peer disconnected"
        except asyncio.CancelledError:
            result["closed"] = "test ended"
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            writer.close()
            if upstream_writer:
                upstream_writer.close()
            with (args.output / "results.jsonl").open("a") as out:
                out.write(json.dumps(result) + "\n")
            print(json.dumps(result), flush=True)
            active.discard(task)

    async with await asyncio.start_server(handle, args.listen, args.port):
        print(f"Handshake-only TLS1.2 baseline -> {args.upstream}:443; application data blocked in both directions", flush=True)
        await asyncio.sleep(args.duration)
    for task in list(active):
        task.cancel()
    await asyncio.gather(*list(active), return_exceptions=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", required=True)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--sensor", action="append", required=True)
    parser.add_argument("--upstream", choices=["timeserver.awair.is", "ota.awair.is"], required=True)
    parser.add_argument("--duration", type=int, choices=range(1, 301), default=30,
                        help="Stop automatically after 1–300 seconds (longer window for onboarding tests)")
    parser.add_argument("--output", type=Path, required=True)
    asyncio.run(serve(parser.parse_args()))
