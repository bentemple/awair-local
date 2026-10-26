"""Awair app capture: permit metadata reads, block writes and binary delivery."""

import logging
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from mitmproxy import http

from quarantine import Quarantine

log = logging.getLogger(__name__)


def is_awair(host):
    return any(host == domain or host.endswith("." + domain)
               for domain in ("awair.is", "getawair.com"))


class PhoneCapture(Quarantine):
    def load(self, loader):
        os.umask(0o077)
        super().load(loader)

    def running(self):
        from mitmproxy import ctx
        root = Path(ctx.options.archive_dir)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root.chmod(0o700)

    def requestheaders(self, flow):
        if not is_awair(flow.request.host):
            return
        path = urlsplit(flow.request.url).path.lower()
        # Capture the sensor-supplied secureCode before rejecting registration.
        # With request streaming disabled, mitmproxy waits for request() before
        # forwarding HTTP data. Other writes retain the early header rejection.
        registration = (flow.request.host == "internal.awair.is"
                        and flow.request.method == "POST"
                        and re.fullmatch(r"/v1(?:\.2)?/users/[^/]+/register-device", path))
        diagnostics = (flow.request.host in ("b2c-mobile-app.awair.is", "mobile-app.awair.is")
                       and flow.request.method == "POST"
                       and path == "/v1alpha1/users/self:logonboardingevents")
        if registration or diagnostics:
            flow.request.stream = False
            flow.metadata["awair_capture_registration_body"] = True
            flow.metadata["awair_blocked_body_kind"] = "registration" if registration else "onboarding diagnostics"
            flow.metadata["awair_locally_blocked"] = True
            return
        command = re.search(r"(?:^|/)(?:commands?|ota-upgrade|upgrade|update)(?:/|$)", path)
        if flow.request.method not in ("GET", "HEAD", "OPTIONS") or command or "upgrade" in flow.request.headers:
            flow.metadata["awair_locally_blocked"] = True
            log.warning("Withheld app command: %s %s", flow.request.method, flow.request.pretty_url)
            flow.response = http.Response.make(
                403, b"Awair capture: write/upgrade command withheld for review.\n",
                {"Content-Type": "text/plain", "Cache-Control": "no-store"})

    def request(self, flow):
        if flow.metadata.get("awair_capture_registration_body"):
            kind = flow.metadata["awair_blocked_body_kind"]
            flow.response = http.Response.make(
                403, f"Awair capture: {kind} withheld; request captured for review.\n".encode(),
                {"Content-Type": "text/plain", "Cache-Control": "no-store"})
            log.warning("Withheld %s after buffering request body", kind)

    def response(self, flow):
        if not is_awair(flow.request.host):
            return
        original = flow.response
        # Archive both original response and request before choosing whether the
        # phone may see it. Quarantine.response always installs a 503 first.
        super().response(flow)
        content_type = original.headers.get("content-type", "").lower()
        path = urlsplit(flow.request.url).path.lower()
        binary_path = re.search(r"\.(?:bin|ota|hex|elf|img|zip|gz|tar|tgz)(?:$|/)", path)
        metadata = "json" in content_type or content_type.startswith("text/")
        if metadata and not binary_path and original.status_code != 101:
            flow.response = original
            log.info("App metadata: %s %s", original.status_code, flow.request.pretty_url)
        else:
            log.warning("App response body withheld: %s %s", original.status_code, flow.request.pretty_url)


addons = [PhoneCapture()]
