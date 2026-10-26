"""Build a credential-free request inventory from captured traffic and APK annotations.

APK inspection uses androguard in an isolated uv environment. Capture bodies
and headers stay in ignored private archives; reports contain shapes and names.
"""

import argparse
import hashlib
import json
import re
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


def shape(value, depth=0):
    if value is None:
        return "null"
    if isinstance(value, dict):
        if depth >= 5:
            return "object"
        return {key: shape(child, depth + 1) for key, child in value.items()}
    if isinstance(value, list):
        return [shape(value[0], depth + 1)] if value else []
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (float, int)):
        return "number"
    return "string"


def normalize_path(path):
    path = re.sub(r"awair-(?:element|r2|omni|glow(?:-c)?)_\d+", "{deviceUuid}", path)
    path = re.sub(r"(/users/)\d+(?=/|$)", r"\1{userId}", path)
    return re.sub(r"(/devices/)(awair-[^/]+)/(\d+)(?=/|$)", r"\1{deviceType}/{deviceId}", path)


def read_shape(root, info):
    if not info or info["size"] > 2_000_000:
        return None
    try:
        return shape(json.loads((root / info["file"]).read_bytes()))
    except (ValueError, OSError):
        return None


def observed_map(manifest):
    grouped = {}
    for line in manifest.read_text().splitlines():
        row = json.loads(line)
        url = urlsplit(row["url"])
        key = (row["method"], url.netloc, normalize_path(url.path))
        entry = grouped.setdefault(key, {
            "method": key[0], "host": key[1], "path": key[2], "count": 0,
            "query_names": set(), "request_header_names": set(), "auth_schemes": set(),
            "response_header_names": set(), "response_content_types": set(),
            "statuses": set(), "request_shapes": [], "response_shapes": [],
            "locally_blocked": False, "evidence": "captured",
        })
        entry["count"] += 1
        entry["query_names"].update(k for k, _ in parse_qsl(url.query))
        entry["statuses"].add(row["status"])
        for name, value in row.get("headers", []):
            entry["response_header_names"].add(name.lower())
            if name.lower() == "content-type":
                entry["response_content_types"].add(value.split(";", 1)[0].strip())
        for name, value in row["request_headers"]:
            entry["request_header_names"].add(name.lower())
            if name.lower() == "authorization":
                scheme = value.split(" ", 1)[0]
                entry["auth_schemes"].add(scheme if scheme.lower() in ("bearer", "basic", "token") else "present")
        for field, target in (("request_body", "request_shapes"), ("decoded_body", "response_shapes")):
            schema = read_shape(manifest.parent, row.get(field))
            if schema is not None and schema not in entry[target]:
                entry[target].append(schema)
        info = row.get("decoded_body")
        if info and info["size"] < 1024:
            content = (manifest.parent / info["file"]).read_bytes()
            if content.startswith(b"Awair capture: write/upgrade command withheld"):
                entry["locally_blocked"] = True
        entry["locally_blocked"] |= bool(row.get("locally_blocked"))
    result = []
    for entry in grouped.values():
        for key, value in list(entry.items()):
            if isinstance(value, set):
                entry[key] = sorted(value)
        result.append(entry)
    return sorted(result, key=lambda e: (e["host"], e["path"], e["method"]))


def encoded_value(value):
    value = value.get_value()
    if hasattr(value, "get_values"):
        return [encoded_value(child) for child in value.get_values()]
    if isinstance(value, (str, bool, int, float)) or value is None:
        return value
    return str(value)


def annotation_set(cm, offset):
    if not offset:
        return []
    result = []
    for item in cm.get_annotation_set_item(offset).get_annotation_off_item():
        annotation = item.get_annotation_item().get_annotation()
        result.append({"type": cm.get_type(annotation.get_type_idx()),
                       "values": {cm.get_string(e.get_name_idx()): encoded_value(e.get_value())
                                  for e in annotation.get_elements()}})
    return result


def apk_map(apk):
    from loguru import logger
    logger.remove()
    from androguard.core.dex import DEX
    endpoints, factories, models, evidence = [], [], [], []
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if not name.endswith(".dex"):
                continue
            dex = DEX(archive.read(name))
            cm = dex.CM
            for cls in dex.get_classes():
                class_name = cls.get_name()
                if not class_name.startswith("Lco/bitfinder/awair/"):
                    continue
                directory = cls.annotations_directory_item
                method_annotations, parameters = {}, {}
                if directory:
                    method_annotations = {a.get_method_idx(): annotation_set(cm, a.get_annotations_off())
                                          for a in directory.get_method_annotations()}
                    for a in directory.get_parameter_annotations():
                        refs = cm.get_obj_by_offset(a.get_annotations_off()).get_list()
                        parameters[a.get_method_idx()] = [annotation_set(cm, ref.get_annotations_off()) for ref in refs]
                for idx, annotations in method_annotations.items():
                    method = cm.get_method_ref(idx)
                    for annotation in annotations:
                        typ = annotation["type"]
                        if not typ.startswith("Lretrofit2/http/"):
                            continue
                        verb = typ.split("/")[-1].rstrip(";")
                        if verb not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "HTTP"):
                            continue
                        args = annotation["values"]
                        endpoint = {"service": class_name, "method_name": method.get_name(),
                                    "java_signature": method.get_descriptor(),
                                    "http_method": args.get("method", verb),
                                    "path": args.get("value", args.get("path", "")),
                                    "parameters": [], "evidence": "APK Retrofit annotation", "dex": name}
                        for position, param in enumerate(parameters.get(idx, [])):
                            for item in param:
                                if item["type"].startswith("Lretrofit2/http/"):
                                    role = item["type"].split("/")[-1].rstrip(";")
                                    values = item["values"]
                                    endpoint["parameters"].append({"position": position, "role": role,
                                                                   "name": values.get("value"),
                                                                   "encoded": values.get("encoded", False)})
                        for a in annotations:
                            if a["type"] == "Ldalvik/annotation/Signature;":
                                endpoint["generic_signature"] = "".join(a["values"].get("value", []))
                        endpoints.append(endpoint)
                if "/api/model/" in class_name or "/api/request/" in class_name or "/api/response/" in class_name:
                    if any(word in class_name.lower() for word in ("firmware", "/ota/", "checkupgrade")):
                        fields = []
                        field_annotations = {}
                        if directory:
                            field_annotations = {a.get_field_idx(): annotation_set(cm, a.get_annotations_off())
                                                 for a in directory.get_field_annotations()}
                        for field in cls.get_fields():
                            item = {"field": field.get_name(), "java_type": field.get_descriptor()}
                            for a in field_annotations.get(field.get_field_idx(), []):
                                if a["type"] == "Lcom/google/gson/annotations/SerializedName;":
                                    item["json_name"] = a["values"].get("value")
                            fields.append(item)
                        models.append({"class": class_name, "fields": fields})
                for method in cls.get_methods():
                    if not method.get_code():
                        continue
                    if "/dagger/module/" in class_name:
                        output = [ins.get_output() for ins in method.get_instructions()]
                        urls = sorted({match.group() for item in output for match in
                                       re.finditer(r"https?://[A-Za-z0-9._/-]+", item)
                                       if "awair" in match.group()})
                        annotations = method_annotations.get(method.get_method_idx(), [])
                        qualifiers = [a["type"] for a in annotations if "/qualifier/" in a["type"]]
                        provider_params = parameters.get(method.get_method_idx(), [])
                        parameter_qualifiers = [a["type"] for param in provider_params for a in param if "/qualifier/" in a["type"]]
                        classes = [ins.get_output() for ins in method.get_instructions() if ins.get_name() == "const-class"]
                        if urls or qualifiers or any("Retrofit;->create" in item for item in output):
                            factories.append({"class": class_name, "method": method.get_name(),
                                              "signature": method.get_descriptor(), "url_literals": urls,
                                              "qualifiers": qualifiers, "parameter_qualifiers": parameter_qualifiers,
                                              "service_class_literals": classes})
                    if class_name.endswith("/FirmwareUpdatePresenter;") or class_name.endswith("/PostCommandUseCase;") or class_name.endswith("/MqttCommandType;"):
                        evidence.append({"class": class_name, "method": method.get_name(),
                                         "instructions": [ins.get_name() + " " + ins.get_output()
                                                          for ins in method.get_instructions()]})
    return {"apk_sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
            "endpoints": endpoints, "factories": factories, "firmware_models": models,
            "firmware_call_evidence": evidence}


def markdown(report):
    lines = ["# Awair app request map", "", "Observed traffic and static APK declarations are separate evidence.",
             "Credentials, account values, device IDs, and timestamps are omitted. Full private captures remain under `captures/`.",
             "", "## Observed requests", "", "| Method | Host | Path | Query keys | Status |", "| --- | --- | --- | --- | --- |"]
    for entry in report["observed"]:
        status = ", ".join(map(str, entry["statuses"])) + (" (local guard)" if entry["locally_blocked"] else "")
        lines.append(f"| {entry['method']} | `{entry['host']}` | `{entry['path']}` | {', '.join(entry['query_names'])} | {status} |")
    lines += ["", "## Firmware facts", "", "The captured Element sensor reports firmware `1.4.1`. Its settings response names target `awair-element:1.6.1.ota`.",
              "The app's `FirmwareUpdatePresenter.upgradeFirmware` creates an `OTA_UPGRADE` command with `payload.desired_version`.",
              "The app does not download the blob in that code path. No update control was pressed.",
              "", "Reconstructed from APK declarations and the presenter (not sent):", "", "```http",
              "POST https://internal.awair.is/v1/devices/awair-element/{deviceId}/commands/ota-upgrade",
              "Authorization: Bearer <redacted>", "Content-Type: application/json", "",
              '{"payload":{"desired_version":"awair-element:1.6.1.ota"}}', "```",
              "", "The host comes from `provideInternalRetrofit`; the path from `InternalService.postCommand`;",
              "`ota-upgrade` from `MqttCommandType.OTA_UPGRADE`; and the JSON keys from the request models.",
              "The body is reconstructed statically. The Authorization scheme was observed on this host's read requests.",
              "", "`provideOtaRetrofit` configures `https://ota.awair.is/`, but no OTA-bound Retrofit endpoint appears among the extracted declarations.",
              "The retained `CheckUpgradeResponse` model has `target_version` and `upgrade_available`; it suggests a check response shape, not a proven device route.",
              "", "## Static Retrofit declarations", "", "These routes are APK evidence, not proof that the device firmware uses them.",
              "Host bindings are recorded separately in `request-map.json` under `apk.factories`; unproven bindings are not assigned here.",
              "", "| Service / method | Verb | Path | Parameters |", "| --- | --- | --- | --- |"]
    for entry in report["apk"]["endpoints"]:
        params = ", ".join(p["role"] + (":" + str(p["name"]) if p["name"] else "") for p in entry["parameters"])
        service = entry["service"].split("/")[-1].rstrip(";")
        lines.append(f"| `{service}.{entry['method_name']}` | {entry['http_method']} | `{entry['path']}` | {params} |")
    lines += ["", "## Firmware model fields", ""]
    for model in report["apk"]["firmware_models"]:
        lines += [f"- `{model['class']}`: " + ", ".join(f"`{f.get('json_name', f['field'])}`" for f in model["fields"])]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("captures/phone/responses.jsonl"))
    parser.add_argument("--apk", type=Path, default=Path("captures/phone-apk/base.apk"))
    parser.add_argument("--output", type=Path, default=Path("captures/research-maps"))
    args = parser.parse_args()
    report = {"generated": datetime.now(timezone.utc).isoformat(),
              "observed": observed_map(args.manifest), "apk": apk_map(args.apk)}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "request-map.json").write_text(json.dumps(report, indent=2) + "\n")
    (args.output / "request-map.md").write_text(markdown(report))
    print(f"Mapped {len(report['observed'])} observed routes and {len(report['apk']['endpoints'])} APK declarations")


if __name__ == "__main__":
    main()
