#!/usr/bin/env python3
"""Verifier que la ligne de base CloudTrail ne contient que l'activite nova-app."""
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

export = Path(sys.argv[1])
out_json = Path(sys.argv[2])

records = [
    json.loads(line)
    for line in (export / "cloudtrail.jsonl").open(encoding="utf-8")
    if line.strip()
]
summary = json.load((export / "summary.json").open(encoding="utf-8"))

harness_names = {"StartLogging", "StopLogging", "GetTrailStatus"}
harness_root = []
app_events = []
unexpected = []
private_access = []
assume_role = []
dev_identity = []

for record in records:
    name = record.get("eventName", "")
    identity = record.get("userIdentity") or {}
    if not isinstance(identity, dict):
        identity = {}
    arn = identity.get("arn", "") or ""
    user = identity.get("userName", "") or ""
    params = record.get("requestParameters") or {}
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except ValueError:
            params = {}
    if not isinstance(params, dict):
        params = {}
    bucket = params.get("bucketName") or params.get("bucket") or ""
    principal = f"{arn} {user}"

    if "nova-dev-1" in principal:
        dev_identity.append(name)
    if name == "AssumeRole" or "AssumeRole" in name:
        assume_role.append(name)
    if "nova-private-data" in bucket:
        private_access.append(name)
    if record.get("errorCode"):
        unexpected.append(f"{name}:{record.get('errorCode')}")

    if "nova-app" in principal:
        app_events.append(record)
        continue
    if "root" in arn.lower() and name in harness_names:
        harness_root.append(record)
        continue
    unexpected.append(f"{name}:{principal or 'unknown-principal'}")

data_events = [r for r in app_events if r.get("eventCategory") == "Data"]
data_names = Counter(r.get("eventName", "") for r in data_events)
data_buckets = Counter()
for record in data_events:
    params = record.get("requestParameters") or {}
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except ValueError:
            params = {}
    if isinstance(params, dict):
        data_buckets[params.get("bucketName") or params.get("bucket") or ""] += 1

allowed_buckets = {"nova-app-data", "nova-public-docs"}
unexpected_buckets = sorted(set(data_buckets) - allowed_buckets)

checks = {
    "records_present": len(records) > 0,
    "s3_data_events_at_least_80": summary.get("s3_data_events", 0) >= 80,
    "app_data_events_at_least_80": len(data_events) >= 80,
    "no_assume_role": not assume_role,
    "no_nova_dev_identity": not dev_identity,
    "no_private_data_access": not private_access,
    "no_unexpected_principals_or_errors": not unexpected,
    "only_expected_data_buckets": not unexpected_buckets,
    "put_and_get_and_list_present": all(
        data_names.get(n, 0) > 0 for n in ("PutObject", "GetObject", "ListObjects")
    ),
}
report = {
    "utc": datetime.now(timezone.utc).isoformat(),
    "summary": summary,
    "counts": {
        "records": len(records),
        "app_events": len(app_events),
        "app_data_events": len(data_events),
        "harness_root_events": len(harness_root),
        "data_event_names": dict(sorted(data_names.items())),
        "data_event_buckets": dict(sorted(data_buckets.items())),
    },
    "violations": {
        "assume_role": assume_role,
        "nova_dev_identity": dev_identity,
        "private_data_access": private_access,
        "unexpected": unexpected,
        "unexpected_data_buckets": unexpected_buckets,
    },
    "checks": checks,
    "verdict": "PASS" if all(checks.values()) else "FAIL",
}
out_json.parent.mkdir(parents=True, exist_ok=True)
out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

print(f"Ligne de base : {len(records)} enregistrements "
      f"({len(data_events)} evenements de donnees applicatifs, {len(harness_root)} evenements techniques)")
print("Evenements S3 : " + ", ".join(f"{k}={v}" for k, v in sorted(data_names.items())))
for key, passed in checks.items():
    print(f"  [{'OK' if passed else 'ECHEC'}] {key}")
if report["verdict"] != "PASS":
    print("Details des ecarts : " + json.dumps(report["violations"], ensure_ascii=False))
    print("VERIFICATION_LIGNE_DE_BASE=ECHEC")
    sys.exit(1)
print("VERIFICATION_LIGNE_DE_BASE=REUSSIE")
