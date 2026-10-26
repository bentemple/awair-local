"""Bounded GET-only firmware lookup guesses against ota.awair.is.

The CLI sends no credentials, commands, redirects, or traffic to sensors. Raw results are
private; public reports contain request patterns, response shapes and hashes.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import time
from urllib.error import HTTPError
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler, Request

from build_request_map import shape

BASE = "https://ota.awair.is"
VERSION = "1.6.1.ota"
MODEL = "awair-element"
IDENTIFIER = MODEL + ":" + VERSION


def candidates():
    artifact = quote(IDENTIFIER, safe="")
    listing = urlencode({"device_type": MODEL})
    checks = urlencode({"device_type": MODEL, "version": VERSION})
    patterns = [
        ("/v1/firmwares/" + artifact, "v1 resource lookup by exact target identifier"),
        ("/v1/firmwares/" + artifact + ":download", "resource custom method, matching app's colon-action convention"),
        ("/v1/firmwares/" + artifact + "/download", "resource download subpath"),
        ("/v1/firmware/" + artifact, "singular resource lookup"),
        ("/v1/firmware/" + artifact + ":download", "singular resource download"),
        (f"/v1/firmwares/{MODEL}/{VERSION}", "model/version resource segments"),
        (f"/v1/firmware/{MODEL}/{VERSION}", "singular model/version segments"),
        ("/v1/firmwares?" + listing, "model-filtered release list"),
        ("/v1/firmware?" + checks, "snake_case lookup fields seen in app model serialization"),
        ("/v1/firmware?" + urlencode({"deviceType": MODEL, "version": VERSION}), "camelCase query convention used by the app"),
        ("/v1/versions/" + artifact, "version resource lookup"),
        ("/v1/versions?" + listing, "model-filtered version list"),
        ("/v1/download/" + artifact, "explicit download namespace"),
        (f"/v1/download/{MODEL}/{VERSION}", "download by model and filename"),
        ("/download/" + artifact, "non-versioned download namespace"),
        ("/firmware/" + artifact, "non-versioned firmware lookup"),
        ("/firmwares/" + artifact, "non-versioned plural resource"),
        (f"/firmware/{MODEL}/{VERSION}", "non-versioned model/filename"),
        ("/v1/ota/firmwares/" + artifact, "OTA namespaced artifact resource"),
        ("/v1/firmwares/" + IDENTIFIER, "raw colon variant of exact identifier"),
    ]
    return [{"method": "GET", "url": BASE + path, "reason": reason} for path, reason in patterns]


def second_round_candidates():
    """Finite alternatives for metadata checks versus artifact retrieval.

    Rewair documents periodic stock OTA checks, but supplies no HTTP route.
    These paths remain hypotheses based on that check/download distinction,
    the APK's CheckUpgradeResponse, and its exact target-version identifier.
    """
    artifact = quote(IDENTIFIER, safe="")
    patterns = []
    for prefix in ("/v1", "/v1/ota"):
        for resource in ("releases", "images", "artifacts"):
            patterns.append((f"{prefix}/{resource}/{artifact}", "artifact lookup by app target identifier"))
            patterns.append((f"{prefix}/{resource}/{MODEL}/{VERSION}", "artifact lookup by model and filename"))
        for resource in ("firmware", "firmwares"):
            for suffix in ("latest", "check"):
                patterns.append((f"{prefix}/{resource}/{MODEL}/{suffix}", "read-only release metadata hypothesis"))
        patterns.append((f"{prefix}/devices/{MODEL}/firmware", "device-type firmware metadata hypothesis"))
        patterns.append((f"{prefix}/device-types/{MODEL}/firmwares/{VERSION}", "device-type scoped artifact hypothesis"))
        patterns.append((f"{prefix}/check?" + urlencode({"device_type": MODEL, "firmware_version": "1.4.1"}),
                         "periodic check hypothesis using current installed version"))
    patterns.extend([
        ("/" + artifact, "exact target identifier as root artifact key"),
        (f"/{MODEL}/{VERSION}", "model and filename as root artifact key"),
        (f"/v1/{MODEL}/{VERSION}", "versioned root artifact key"),
        (f"/v1/firmwares/{MODEL}/1.6.1", "release version without transport suffix"),
        (f"/v1/firmwares/{MODEL}/versions/{VERSION}", "nested version resource"),
        ("/v1/firmwares/" + artifact + "/file", "artifact file subresource"),
    ])
    return [{"method": "GET", "url": BASE + path, "reason": reason} for path, reason in patterns]


def third_round_candidates():
    artifact = quote(IDENTIFIER, safe="")
    paths = ["/discovery/v1/apis", "/_ah/api/discovery/v1/apis",
             "/_ah/api/discovery/v1/apis/ota/v1/rest", "/discovery/v1/apis/ota/v1/rest",
             "/swagger.json", "/swagger.yaml", "/openapi.yaml", "/api-docs", "/v2/api-docs"]
    result = [{"method": "GET", "url": BASE + path, "reason": "public API discovery document hypothesis"}
              for path in paths]
    for prefix in ("/v1/ota", "/_ah/api/ota/v1", "/api/v1"):
        for tail in ("/" + artifact, f"/{MODEL}/{VERSION}", "/firmwares/" + artifact,
                     f"/firmware/{MODEL}/{VERSION}", f"/firmwares/{MODEL}/{VERSION}/download"):
            result.append({"method": "GET", "url": BASE + prefix + tail,
                           "reason": "legacy Cloud Endpoints or OTA-root artifact layout hypothesis"})
    return result


def validate_target(url):
    target = urlsplit(url)
    if target.scheme != "https" or target.hostname != "ota.awair.is" or target.port not in (None, 443):
        raise ValueError("Only HTTPS OTA-service requests are allowed")
    if target.username or target.password or target.fragment:
        raise ValueError("Credentials and fragments are forbidden")
    pieces = set(re.split(r"[/?:]", unquote(target.path).lower()))
    forbidden = {"command", "commands", "event", "events", "upgrade", "ota-upgrade",
                 "update", "register", "states", "onboarding"}
    if pieces & forbidden:
        raise ValueError("Command/state/upgrade routes are forbidden")
    allowed_query = {"device_type", "deviceType", "type", "model", "version", "firmware_version", "firmwareVersion", "name"}
    if any(key not in allowed_query for key, _ in parse_qsl(target.query)):
        raise ValueError("Only model/version lookup parameters are allowed")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def classify(status, body, content_type):
    try:
        data = json.loads(body)
    except (ValueError, UnicodeError):
        data = None
    if isinstance(data, dict) and data.get("code") == 5 and data.get("message") == "Method does not exist.":
        return "route_not_registered", data
    if status in (401, 403):
        return "authentication_or_gateway_restriction", data
    if 300 <= status < 400:
        return "redirect_for_review", data
    if status == 400:
        return "bad_request_route_uncertain", data
    if status == 204:
        return "no_content", data
    if 200 <= status < 300:
        if data is not None:
            return "metadata_response", data
        if "html" in content_type or "text/" in content_type:
            return "text_response", None
        return "possible_binary_image", None
    return "other_response", data


def probe(entry, output, context, *, authorization=None):
    validate_target(entry["url"])
    result = dict(entry)
    result["authentication"] = "Bearer" if authorization else "none"
    digest = hashlib.sha256(entry["url"].encode()).hexdigest()[:16]
    filename = output / (digest + ".body")
    opener = build_opener(HTTPSHandler(context=context), NoRedirect())
    headers = {"User-Agent": "Awair-firmware-research/1.0", "Accept": "*/*"}
    if authorization:
        if not authorization.startswith("Bearer ") or any(c in authorization for c in "\r\n"):
            raise ValueError("Expected a Bearer token without line breaks")
        headers["Authorization"] = authorization
    request = Request(entry["url"], method="GET", headers=headers)
    started = time.monotonic()
    try:
        try:
            response = opener.open(request, timeout=8)
        except HTTPError as exc:
            response = exc
        preview, size, hasher = bytearray(), 0, hashlib.sha256()
        with response, filename.open("wb") as file:
            result.update(status=response.status, content_type=response.headers.get("content-type", ""),
                          content_range=response.headers.get("content-range"),
                          partial=response.status == 206)
            if location := response.headers.get("location"):
                (output / (digest + ".redirect.txt")).write_text(location + "\n")
                target = urlsplit(location)
                result["redirect_redacted"] = target.scheme + "://" + target.netloc + target.path
            while chunk := response.read(65536):
                size += len(chunk)
                if size > 256 * 1024 * 1024:
                    raise ValueError("Response exceeds 256 MiB limit; saved file is incomplete")
                file.write(chunk)
                hasher.update(chunk)
                if len(preview) < 2_000_000:
                    preview.extend(chunk[:2_000_000 - len(preview)])
        kind, data = classify(result["status"], preview, result["content_type"])
        result.update(classification=kind, body_size=size, body_sha256=hasher.hexdigest(),
                      complete=True, archive=str(filename))
        if data is not None:
            result["response_shape"] = shape(data)
            if isinstance(data, dict):
                result["rpc_code"] = data.get("code")
                # Preserve only the common public gateway message, not arbitrary
                # server strings that might contain a signed download URL.
                if data.get("message") == "Method does not exist.":
                    result["rpc_message"] = data["message"]
    except Exception as exc:
        result.update(classification="request_failed", error=type(exc).__name__, complete=False)
    result["seconds"] = round(time.monotonic() - started, 3)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Execute the finite GET-only plan after writing it.")
    parser.add_argument("--round", choices=("1", "2", "3"), default="1", help="Candidate set; reports from each round are retained.")
    args = parser.parse_args()
    os.umask(0o077)
    output = Path("captures/ota-probes" + ("" if args.round == "1" else "-round" + args.round))
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    plan = {"1": candidates, "2": second_round_candidates, "3": third_round_candidates}[args.round]()
    suffix = "" if args.round == "1" else "-round" + args.round
    for item in plan:
        validate_target(item["url"])
    (output / f"ota-probe-plan{suffix}.json").write_text(json.dumps(plan, indent=2) + "\n")
    if not args.run:
        print(f"Wrote {len(plan)} read-only candidates; use --run to execute")
        return
    context = ssl.create_default_context(cafile="state/ota-legacy-root.pem")
    context.load_verify_locations(cafile="state/ota-intermediate.pem")
    results = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for index in range(0, len(plan), 2):
            batch = list(pool.map(lambda item: probe(item, output, context), plan[index:index + 2]))
            results.extend(batch)
            for result in batch:
                print(result.get("status", "ERROR"), result["classification"], result["url"], flush=True)
            if any(r["classification"] == "possible_binary_image" for r in batch):
                break
    (output / f"ota-probe-results{suffix}.json").write_text(json.dumps(results, indent=2) + "\n")
    lines = ["# Read-only OTA probe results", "", "All requests were GETs to `ota.awair.is`, without credentials or redirect following.",
             "These are inferred candidates, not captured device requests. No command or upgrade-trigger routes were requested.",
             "", "| Status | Result | Request |", "| --- | --- | --- |"]
    for row in results:
        lines.append(f"| {row.get('status', 'error')} | {row['classification']} | `{row['url']}` |")
    (output / f"ota-probes{suffix}.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
