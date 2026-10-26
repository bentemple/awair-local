"""Archive HTTP responses without delivering upstream payloads to the device.

Use only behind device-specific isolation rules; this does not filter traffic
which bypasses the proxy. There is deliberately no response pass-through option.
"""

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import ctx, exceptions, http

log = logging.getLogger(__name__)


class Quarantine:
    def load(self, loader):
        loader.add_option("archive_dir", str, "captures", "Private upstream response archive.")
        loader.add_option("sensor_ips", str, "", "Comma-separated allowed sensor IPv4 addresses.")
        loader.add_option("dnat_sni", bool, False, "Recover HTTPS upstream from TLS SNI after remote DNAT.")
        loader.add_option("dnat_http", bool, False, "Recover plain HTTP upstream from Host after remote DNAT.")

    def tls_clienthello(self, data):
        hello = data.client_hello
        log.info("TLS ClientHello from %s: SNI=%r ciphers=%s extensions=%s",
                 data.context.client.peername, hello.sni,
                 [f"0x{value:04x}" for value in hello.cipher_suites],
                 [(kind, value.hex()) for kind, value in hello.extensions])
        if ctx.options.dnat_sni:
            name = data.client_hello.sni
            # Missing SNI fails against the reserved .invalid placeholder; never
            # relay opaque traffic in an attempt to recover its destination.
            data.context.server.address = (name or "missing-sni.invalid", 443)
            data.context.server.sni = name
            log.info("DNAT TLS destination: %s", name or "MISSING (blocked)")

    def configure(self, updated):
        if "stream_large_bodies" in updated and ctx.options.stream_large_bodies is not None:
            raise exceptions.OptionsError("Quarantine requires stream_large_bodies to be unset.")
        if "sensor_ips" in updated and not ctx.options.sensor_ips:
            raise exceptions.OptionsError("Set sensor_ips to the sensor addresses before listening.")

    def client_connected(self, client):
        allowed = {s.strip() for s in ctx.options.sensor_ips.split(",")}
        if not client.peername or client.peername[0] not in allowed:
            client.error = "Client is not in sensor_ips"

    def requestheaders(self, flow: http.HTTPFlow):
        # Do not let an upgrade/CONNECT turn into an unfiltered transport.
        if flow.request.method == "CONNECT" or "upgrade" in flow.request.headers:
            flow.response = self.blocked()
            return
        if ctx.options.dnat_http or ctx.options.dnat_sni and not flow.client_conn.sni:
            # Some embedded clients omit SNI. With lazy upstream connections we
            # can recover the hostname from HTTP only after TLS has succeeded.
            try:
                target = urlsplit("//" + (flow.request.host_header or ""))
                if not target.hostname or target.username or target.password or target.path or target.query or target.fragment:
                    raise ValueError("invalid Host")
                port = 80 if ctx.options.dnat_http else 443
                if target.port not in (None, port):
                    raise ValueError("unexpected upstream port")
                flow.request.host = target.hostname
                flow.request.port = port
                flow.request.scheme = "http" if ctx.options.dnat_http else "https"
                log.info("DNAT HTTP destination recovered from Host: %s", target.hostname)
            except ValueError:
                flow.response = self.blocked()

    def responseheaders(self, flow: http.HTTPFlow):
        # Buffer the entire response before the response hook is called.
        flow.response.stream = False
        if flow.response.status_code == 101:
            flow.response = self.blocked()

    @staticmethod
    def blocked():
        return http.Response.make(
            503,
            b"Awair research quarantine: upstream response withheld.\n",
            {"Content-Type": "text/plain", "Cache-Control": "no-store", "Connection": "close"},
        )

    def response(self, flow: http.HTTPFlow):
        # Replace first, so an archival failure cannot forward the firmware.
        upstream = flow.response
        flow.response = self.blocked()
        try:
            root = Path(ctx.options.archive_dir)
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
            raw = upstream.raw_content
            record = {
                "time": datetime.now(timezone.utc).isoformat(),
                "flow_id": flow.id,
                "client": flow.client_conn.peername,
                "method": flow.request.method,
                "url": flow.request.pretty_url,
                "request_headers": list(flow.request.headers.items(multi=True)),
                "request_body": self.save(root, flow.request.raw_content)
                if flow.request.raw_content is not None else None,
                "status": upstream.status_code,
                "locally_blocked": bool(flow.metadata.get("awair_locally_blocked", False)),
                "headers": list(upstream.headers.items(multi=True)),
                "content_range": upstream.headers.get("content-range"),
                "partial": upstream.status_code == 206,
                "raw_body": self.save(root, raw) if raw is not None else None,
            }
            try:
                decoded = upstream.get_content(strict=True)
                record["decoded_body"] = self.save(root, decoded) if decoded is not None else None
            except ValueError as exc:
                record["decode_error"] = str(exc)
            with (root / "responses.jsonl").open("a", encoding="utf-8") as out:
                out.write(json.dumps(record) + "\n")
            log.info("Quarantined %s %s (%s bytes)", upstream.status_code, flow.request.pretty_url,
                     len(raw) if raw is not None else "missing")
        except Exception:
            log.exception("Archival failed; response remains blocked")

    @staticmethod
    def save(root, body):
        digest = hashlib.sha256(body).hexdigest()
        path = root / (digest + ".body")
        if not path.exists():
            with path.open("xb") as out:
                out.write(body)
        return {"file": path.name, "size": len(body), "sha256": digest}

    def tcp_start(self, flow):
        # MQTT/custom binary protocols are not allowed to relay an OTA command
        # or firmware payload. Capture them passively with tcpdump instead.
        flow.kill()

    def tcp_message(self, flow):
        flow.messages[-1].content = b""
        flow.kill()

    def udp_start(self, flow):
        flow.kill()

    def udp_message(self, flow):
        flow.messages[-1].content = b""
        flow.kill()


addons = [Quarantine()]
