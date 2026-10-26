"""Record sensor TLS capabilities and failure stages without forwarding data."""

import hashlib
import json
import logging
from pathlib import Path

from mitmproxy import ctx

log = logging.getLogger(__name__)


class TlsDiagnostics:
    def load(self, loader):
        loader.add_option("tls_diag_dir", str, "", "Private TLS handshake diagnostic directory.")

    def tls_clienthello(self, data):
        if not ctx.options.tls_diag_dir:
            return
        root = Path(ctx.options.tls_diag_dir)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = data.client_hello.raw_bytes()
        name = hashlib.sha256(raw).hexdigest()
        (root / (name + ".clienthello.tls")).write_bytes(raw)
        hello = data.client_hello
        record = {"client": data.context.client.peername,
                  "client_hello_version": hello.raw_bytes(False)[:2].hex(),
                  "sni": hello.sni, "cipher_suites": hello.cipher_suites,
                  "extensions": [(kind, body.hex()) for kind, body in hello.extensions]}
        (root / (name + ".json")).write_text(json.dumps(record) + "\n")

    def describe(self, data, result):
        details = {"client": data.context.client.peername, "result": result,
                   "error": data.conn.error}
        if data.ssl_conn is not None:
            details.update(state=data.ssl_conn.get_state_string().decode("ascii", "replace"),
                           cipher=data.ssl_conn.get_cipher_name(),
                           protocol=data.ssl_conn.get_protocol_version_name())
        log.info("Sensor TLS result: %s", json.dumps(details))
        if ctx.options.tls_diag_dir:
            root = Path(ctx.options.tls_diag_dir)
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            with (root / "results.jsonl").open("a") as out:
                out.write(json.dumps(details) + "\n")

    def tls_failed_client(self, data):
        self.describe(data, "failed")

    def tls_established_client(self, data):
        self.describe(data, "established")


addons = [TlsDiagnostics()]
