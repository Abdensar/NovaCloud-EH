#!/usr/bin/env python3
"""Exporter les evenements CloudTrail livres dans S3 (LocalStack) vers un dossier local.

Usage :
  _exporter_cloudtrail.py BUCKET TRAIL DOSSIER PHASE [--start ISO] [--end ISO]

Les objets sources sont lus dans un dossier temporaire, filtres, puis les champs
sensibles des identifiants temporaires (accessKeyId, secretAccessKey, sessionToken)
sont retires. Seuls des fichiers expurges sont conserves.
Aucun secret n'est affiche ni ecrit dans le dossier de sortie.
"""
import argparse
import csv
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

FIELDS = [
    "eventTime", "eventID", "eventName", "eventSource", "eventCategory",
    "managementEvent", "readOnly", "awsRegion", "sourceIPAddress", "userAgent",
    "userIdentityType", "userIdentityArn", "userIdentityAccountId",
    "userIdentityPrincipalId", "userIdentityAccessKeyId", "userIdentityUserName",
    "userIdentitySessionContext", "errorCode", "errorMessage", "requestId",
    "bucketName", "objectKey", "requestParameters", "responseElements",
    "resources", "sourceFile",
]
SENSITIVE_KEYS = {"accesskeyid", "secretaccesskey", "sessiontoken"}


def parse_time(value):
    text = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def as_json(value):
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def redact(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                continue
            cleaned[key] = redact(item)
        return cleaned
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bucket")
    parser.add_argument("trail")
    parser.add_argument("export_root")
    parser.add_argument("phase")
    parser.add_argument("--start", default="")
    parser.add_argument("--end", default="")
    args = parser.parse_args()

    if bool(args.start) != bool(args.end):
        parser.error("--start et --end doivent etre fournis ensemble")

    start = parse_time(args.start) if args.start else None
    end = parse_time(args.end) if args.end else None

    export_root = Path(args.export_root)
    export_root.mkdir(parents=True, exist_ok=True)

    def in_window(record):
        if start is None or end is None:
            return True
        value = record.get("eventTime", "")
        try:
            moment = parse_time(value)
        except Exception:
            return False
        return start <= moment <= end

    selected_records = []
    source_objects_total = 0
    source_objects_selected = 0
    with tempfile.TemporaryDirectory(prefix="novacloud-export-") as tmp_name:
        tmp_all = Path(tmp_name) / "all"
        cmd = ["aws", "s3", "sync", f"s3://{args.bucket}", str(tmp_all), "--only-show-errors"]
        subprocess.run(cmd, check=True)
        gz_files = sorted(tmp_all.rglob("*.json.gz")) if tmp_all.exists() else []
        source_objects_total = len(gz_files)
        for src in gz_files:
            with gzip.open(src, "rt", encoding="utf-8") as handle:
                payload = json.load(handle)
            records = payload.get("Records", []) if isinstance(payload, dict) else []
            chosen = [record for record in records if in_window(record)]
            if not chosen:
                continue
            source_objects_selected += 1
            rel = src.relative_to(tmp_all)
            for record in chosen:
                item = dict(record)
                item["_source_file"] = str(rel).replace("\\", "/")
                selected_records.append(item)

    records = []
    for item in selected_records:
        records.append(redact(item))
    records.sort(key=lambda item: (item.get("eventTime", ""), item.get("eventID", "")))

    with (export_root / "cloudtrail.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    with (export_root / "cloudtrail-normalized.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        for record in records:
            identity = record.get("userIdentity") or {}
            if not isinstance(identity, dict):
                identity = {}
            params = record.get("requestParameters") or {}
            if isinstance(params, str):
                try:
                    params = json.loads(params)
                except ValueError:
                    params = {}
            if not isinstance(params, dict):
                params = {}
            writer.writerow({
                "eventTime": record.get("eventTime", ""),
                "eventID": record.get("eventID", ""),
                "eventName": record.get("eventName", ""),
                "eventSource": record.get("eventSource", ""),
                "eventCategory": record.get("eventCategory", ""),
                "managementEvent": record.get("managementEvent", ""),
                "readOnly": record.get("readOnly", ""),
                "awsRegion": record.get("awsRegion", ""),
                "sourceIPAddress": record.get("sourceIPAddress", ""),
                "userAgent": record.get("userAgent", ""),
                "userIdentityType": identity.get("type", ""),
                "userIdentityArn": identity.get("arn", ""),
                "userIdentityAccountId": identity.get("accountId", ""),
                "userIdentityPrincipalId": identity.get("principalId", ""),
                "userIdentityAccessKeyId": identity.get("accessKeyId", ""),
                "userIdentityUserName": identity.get("userName", ""),
                "userIdentitySessionContext": as_json(identity.get("sessionContext")),
                "errorCode": record.get("errorCode", ""),
                "errorMessage": record.get("errorMessage", ""),
                "requestId": record.get("requestId", "") or record.get("requestID", ""),
                "bucketName": params.get("bucketName") or params.get("bucket") or "",
                "objectKey": params.get("key") or params.get("objectKey") or "",
                "requestParameters": as_json(params),
                "responseElements": as_json(record.get("responseElements")),
                "resources": as_json(record.get("resources")),
                "sourceFile": record.get("_source_file", ""),
            })

    event_names = Counter(record.get("eventName", "") for record in records)
    event_categories = Counter(record.get("eventCategory", "") for record in records)
    data_events = sum(1 for record in records if record.get("eventCategory") == "Data")
    management_events = sum(1 for record in records if record.get("eventCategory") == "Management")
    s3_data_events = sum(
        1 for record in records
        if record.get("eventCategory") == "Data" and record.get("eventSource") == "s3.amazonaws.com"
    )
    event_times = [record.get("eventTime", "") for record in records if record.get("eventTime")]
    exported_at = datetime.now(timezone.utc).isoformat()

    summary = {
        "exported_at_utc": exported_at,
        "phase": args.phase,
        "source_bucket": args.bucket,
        "source_trail": args.trail,
        "window_start_utc": args.start,
        "window_end_utc": args.end,
        "source_objects_total": source_objects_total,
        "source_objects_selected": source_objects_selected,
        "redacted_fields": ["accessKeyId", "secretAccessKey", "sessionToken"],
        "records": len(records),
        "data_events": data_events,
        "management_events": management_events,
        "s3_data_events": s3_data_events,
        "first_event_time": min(event_times) if event_times else "",
        "last_event_time": max(event_times) if event_times else "",
        "event_names": dict(sorted(event_names.items())),
        "event_categories": dict(sorted(event_categories.items())),
    }
    (export_root / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    window_line = (
        f"- Fenetre : `{args.start}` a `{args.end}`\n" if args.start else "- Fenetre : tous les objets livres\n"
    )
    notes = f"""# Export CloudTrail - {args.phase}

- Source : `s3://{args.bucket}` (trail `{args.trail}`, emulation LocalStack)
{window_line}- Objets sources : {source_objects_total} ; objets retenus : {source_objects_selected}
- Enregistrements retenus : {len(records)}
- Evenements de donnees : {data_events} ; evenements de gestion : {management_events}
- Premier evenement : {summary['first_event_time']}
- Dernier evenement : {summary['last_event_time']}

Les identifiants temporaires contenus dans les evenements AssumeRole (`accessKeyId`,
`secretAccessKey`, `sessionToken`) sont retires des exports. Les objets S3 bruts ne
sont pas conserves dans ce dossier. Les evenements sont dans `cloudtrail.jsonl` et un
tableau lisible est fourni dans `cloudtrail-normalized.csv`. Les empreintes sont dans
`manifest.tsv` et `SHA256SUMS`.

Limite : CloudTrail est emule par LocalStack ; les objets S3 livres sont la source de
reference pour les evenements de donnees S3.
"""
    (export_root / "LISEZ-MOI_EXPORT.md").write_text(notes, encoding="utf-8")

    files = [
        export_root / "cloudtrail.jsonl",
        export_root / "cloudtrail-normalized.csv",
        export_root / "summary.json",
        export_root / "LISEZ-MOI_EXPORT.md",
    ]
    manifest_rows = []
    for path in files:
        rel = path.name
        manifest_rows.append({
            "path": rel,
            "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "captured_at_utc": exported_at,
            "source": f"s3://{args.bucket} (expurge)",
        })
    with (export_root / "manifest.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["path", "bytes", "sha256", "captured_at_utc", "source"],
            delimiter="\t",
        )
        writer.writeheader()
        writer.writerows(manifest_rows)
    with (export_root / "SHA256SUMS").open("w", encoding="utf-8", newline="\n") as handle:
        for row in manifest_rows:
            handle.write(f"{row['sha256']}  {row['path']}\n")

    print(
        f"Export CloudTrail ({args.phase}) : {len(records)} enregistrements "
        f"({data_events} donnees, {management_events} gestion), "
        f"{source_objects_selected} objet(s) source(s) retenu(s), champs sensibles expurges"
    )


if __name__ == "__main__":
    main()
