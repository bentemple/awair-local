"""Download exact, catalogued Awair support releases from the OTA service.

The input catalog must map each official support release to a verified OTA
product slug. This tool performs bounded GETs only and does not follow redirects.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
from urllib.parse import quote

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from probe_ota import BASE, probe  # noqa: E402

SUPPORT_LISTING_URL = "https://support.getawair.com/hc/en-us/articles/360039236613-Updating-Awair-Firmware"
OFFICIAL_RELEASES = {
    "Element": "1.4.1",
    "Omni 1MB": "2.2.1",
    "Omni 0.5MB": "1.8.1",
    "Surface Mount": "1.4.2",
    "2nd Edition": "1.2.0",
    "Glow C": "1.1.4.hf6",
    "Glow": "1.2.5",
    "Mint": "1.8.1",
    "Baby": "55.70",
    "Awair Original": "55.70",
}
VERSION_RE = re.compile(r"\A(?:\d+\.)*\d+(?:\.hf\d+)?\Z")
SLUG_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,79}\Z")
MAX_WORKERS = 3


def validate_catalog(catalog):
    """Validate an exact mapping for all ten listed releases; reject extras."""
    if isinstance(catalog, dict):
        products = catalog.get("products")
        listing = catalog.get("support_listing_url", SUPPORT_LISTING_URL)
    else:
        products, listing = catalog, SUPPORT_LISTING_URL
    if not isinstance(products, list) or not isinstance(listing, str) or listing != SUPPORT_LISTING_URL:
        raise ValueError("Catalog must include the official support listing URL and products list")
    by_name = {}
    for row in products:
        if not isinstance(row, dict):
            raise ValueError("Each product entry must be an object")
        name, version, slug = row.get("product"), row.get("version"), row.get("slug")
        if name not in OFFICIAL_RELEASES or name in by_name:
            raise ValueError("Catalog contains an unknown or duplicate support product")
        if version != OFFICIAL_RELEASES[name] or not isinstance(version, str) or not VERSION_RE.fullmatch(version):
            raise ValueError("Catalog version does not match the official listed release")
        if version == "55.70":
            components = row.get("components")
            if not isinstance(components, list) or len(components) != 2:
                raise ValueError("55.70 releases need explicit wifi and main component mappings")
            normalized = []
            for component in components:
                if not isinstance(component, dict):
                    raise ValueError("Each firmware component must be an object")
                kind, component_version, component_slug = (component.get("component"),
                    component.get("version"), component.get("slug"))
                if kind not in ("wifi", "main") or any(item["component"] == kind for item in normalized):
                    raise ValueError("55.70 components must contain wifi and main exactly once")
                if component_version not in ("55", "70"):
                    raise ValueError("55.70 components may use only the listed versions 55 and 70")
                if not isinstance(component_slug, str) or not SLUG_RE.fullmatch(component_slug):
                    raise ValueError("Each component needs a URL-safe OTA slug")
                evidence = component.get("mapping_evidence")
                verified = component.get("mapping_verified")
                if not isinstance(evidence, str) or not evidence.strip() or not isinstance(verified, bool):
                    raise ValueError("Each component needs explicit mapping evidence and verification status")
                normalized.append({"component": kind, "version": component_version, "slug": component_slug,
                                   "mapping_evidence": evidence, "mapping_verified": verified})
            if ({item["component"] for item in normalized} != {"wifi", "main"} or
                    {item["version"] for item in normalized} != {"55", "70"}):
                raise ValueError("55.70 components must map wifi/main once each to versions 55 and 70")
            by_name[name] = {"product": name, "version": version, "components": normalized}
        else:
            if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
                raise ValueError("Each product needs a verified, URL-safe OTA slug")
            evidence = row.get("mapping_evidence", "not supplied")
            verified = row.get("mapping_verified", False)
            if not isinstance(evidence, str) or not evidence.strip() or not isinstance(verified, bool):
                raise ValueError("Each product mapping needs evidence text and a verification status")
            by_name[name] = {"product": name, "version": version,
                             "components": [{"component": "firmware", "version": version, "slug": slug,
                                             "mapping_evidence": evidence,
                                             "mapping_verified": verified}]}
    if set(by_name) != set(OFFICIAL_RELEASES):
        raise ValueError("Catalog must map all ten official support releases exactly once")
    return [by_name[name] for name in OFFICIAL_RELEASES]


def artifact_format(body):
    if body.startswith(b"\x7fELF"):
        if len(body) < 20 or body[4] != 1 or body[5] != 1 or body[18:20] != b"\x28\x00":
            return None
        return "elf"
    if body.startswith((b"\xe9", b"\xea")):
        return "bin"
    if body:
        return "ota"
    return None


def _download_one(row, tempdir, context, authorization):
    url = f"{BASE}/v2/firmwares/{quote(row['slug'], safe='')}/{quote(row['version'], safe='')}"
    result = {**row, "url": url, "method": "GET", "listing_url": SUPPORT_LISTING_URL}
    response = probe({"method": "GET", "url": url, "reason": "exact official support-listed product release"},
                     tempdir, context, authorization=authorization)
    result.update({k: v for k, v in response.items() if k not in ("url", "method", "reason", "archive")})
    archived = Path(response["archive"]) if response.get("archive") else None
    if not response.get("complete") or response.get("status") != 200:
        result.update(success=False, artifact_format=None, complete=False)
        return result, None
    content_type = response.get("content_type", "").lower()
    body = archived.read_bytes() if archived and archived.exists() else b""
    prefix = body.lstrip()[:32].lower()
    looks_like_document = prefix.startswith((b"<", b"{", b"["))
    looks_like_error = prefix.startswith((b"error", b"not found", b"unauthorized", b"forbidden"))
    if not body or looks_like_document or looks_like_error or any(kind in content_type for kind in ("text/", "html", "json", "xml")):
        result.update(success=False, classification="not_a_firmware_image", artifact_format=None)
        return result, None
    kind = artifact_format(body)
    if kind is None:
        result.update(success=False, classification="invalid_elf_image", artifact_format=None)
        return result, None
    result.update(success=True, classification="firmware_image", artifact_format=kind,
                  body_size=len(body), body_sha256=hashlib.sha256(body).hexdigest(), complete=True)
    return result, (archived, kind)


def _safe_download_one(row, tempdir, context, authorization):
    try:
        return _download_one(row, tempdir, context, authorization)
    except Exception as exc:
        return ({**row, "url": f"{BASE}/v2/firmwares/{quote(row['slug'], safe='')}/{quote(row['version'], safe='')}",
                 "method": "GET", "listing_url": SUPPORT_LISTING_URL, "success": False,
                 "complete": False, "classification": "request_failed", "error": type(exc).__name__}, None)


def download_catalog(catalog, output_root="captures/firmware", *, context=None, authorization=None,
                     max_workers=MAX_WORKERS):
    """Download each exact catalog entry and write a separate scoped manifest."""
    entries = validate_catalog(catalog)
    if not 1 <= max_workers <= MAX_WORKERS:
        raise ValueError(f"max_workers must be from 1 to {MAX_WORKERS}")
    if authorization is not None and (not authorization.startswith("Bearer ") or "\n" in authorization or "\r" in authorization):
        raise ValueError("authorization must be a Bearer value without line breaks")
    context = context or ssl.create_default_context()
    output_root = Path(output_root)
    output_root.mkdir(parents=True, exist_ok=True)
    product_root = output_root / "by-product"
    work_root = Path(tempfile.mkdtemp(prefix=".support-release-download-", dir=output_root))
    unique = {}
    for product in entries:
        for component in product["components"]:
            key = (component["slug"], component["version"])
            unique.setdefault(key, {"product": product["product"], "version": component["version"],
                                    "slug": component["slug"], "component": component["component"]})
    jobs = {}
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            for index, (key, row) in enumerate(unique.items()):
                tempdir = work_root / str(index)
                tempdir.mkdir(mode=0o700)
                jobs[key] = pool.submit(_safe_download_one, row, tempdir, context, authorization)
            results = {key: job.result() for key, job in jobs.items()}
        for key, (result, saved) in results.items():
            if saved is None:
                continue
            source, suffix = saved
            destination = product_root / key[0] / f"{key[1]}.{suffix}"
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(source, destination)
            result["artifact"] = str(destination)
    finally:
        import shutil
        shutil.rmtree(work_root)
    product_results = []
    for product in entries:
        component_results = []
        for component in product["components"]:
            key = (component["slug"], component["version"])
            if key not in results:
                component_results.append({**component, "success": False, "complete": False,
                                          "classification": "unverified_component_mapping"})
                continue
            captured, saved = results[key]
            item = {**captured, **component}
            item["mapping_verified"] = component["mapping_verified"]
            if not component["mapping_verified"]:
                item["request_success"] = bool(captured.get("success"))
                item["success"] = False
                item["mapping_status"] = "unverified"
            component_results.append(item)
        composite = len(component_results) > 1
        product_result = {"product": product["product"], "version": product["version"],
                           "success": all(c.get("success") and c.get("complete") and c.get("mapping_verified")
                                          for c in component_results),
                           "complete": all(c.get("success") and c.get("complete") and c.get("mapping_verified")
                                           for c in component_results)}
        if composite:
            product_result["classification"] = ("firmware_components_complete"
                                                  if product_result["success"]
                                                  else "firmware_components_incomplete")
            product_result["components"] = component_results
        elif component_results:
            product_result.update(component_results[0])
            product_result["product"] = product["product"]
            product_result["version"] = product["version"]
        product_results.append(product_result)
    manifest = {
        "support_listing_url": SUPPORT_LISTING_URL,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "endpoint_template": f"{BASE}/v2/firmwares/{{slug}}/{{version}}",
        "requested": len(product_results),
        "successful": sum(bool(result.get("success")) for result in product_results),
        "complete": all(result.get("success") and result.get("complete") for result in product_results),
        "products": product_results,
    }
    manifest_path = output_root / "support-releases" / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def authorization_from_token_json(path):
    """Load the device_token field from a saved device credential JSON file."""
    payload = json.loads(Path(path).read_text())
    token = payload.get("device_token") if isinstance(payload, dict) else None
    if not isinstance(token, str):
        raise ValueError("Credential JSON must contain a device_token string")
    token = token.strip()
    if not token or any(ord(char) < 32 or ord(char) == 127 for char in token):
        raise ValueError("device_token must be nonempty and safe for an HTTP header")
    return "Bearer " + token


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="JSON catalog with official products, versions, and verified slugs")
    parser.add_argument("--output-root", type=Path, default=Path("captures/firmware"))
    parser.add_argument("--token-file", type=Path, help="Device credential JSON containing device_token")
    parser.add_argument("--ca-cert", type=Path, action="append", help="Additional trusted CA PEM file; may be repeated")
    args = parser.parse_args(argv)
    os.umask(0o077)
    catalog = json.loads(args.catalog.read_text())
    authorization = None
    if args.token_file:
        authorization = authorization_from_token_json(args.token_file)
    context = ssl.create_default_context()
    ca_files = args.ca_cert or [path for path in (Path("state/ota-legacy-root.pem"),
                                                   Path("state/ota-intermediate.pem")) if path.is_file()]
    for ca_file in ca_files:
        context.load_verify_locations(cafile=ca_file)
    manifest = download_catalog(catalog, args.output_root, authorization=authorization, context=context)
    print(json.dumps({"requested": manifest["requested"], "successful": manifest["successful"],
                      "complete": manifest["complete"], "manifest": str(args.output_root / "support-releases" / "manifest.json")}))
    return 0 if manifest["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
