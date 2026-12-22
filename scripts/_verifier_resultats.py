#!/usr/bin/env python3
"""Verification finale des resultats du laboratoire NovaCloud-EH."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from _scan_secrets import scan_paths

root = Path("resultats")
checks = []


def check(name, ok, detail=""):
    checks.append({"name": name, "ok": bool(ok), "detail": detail})
    suffix = f" ({detail})" if detail else ""
    print(f"[{'OK' if ok else 'ECHEC'}] {name}{suffix}")


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def text_contains(path, needle):
    try:
        return needle in path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return False


print("=== Verification globale des resultats ===")

build_ok = text_contains(root / "construction" / "build-summary.txt", "CONSTRUCTION=REUSSIE")
check("construction du laboratoire terminee", build_ok)

base_verify = load_json(root / "ligne-de-base" / "verification.json") or {}
base_ok = (
    base_verify.get("verdict") == "PASS"
    and all(base_verify.get("checks", {}).values())
    and base_verify.get("counts", {}).get("app_data_events", 0) >= 80
)
check(
    "ligne de base propre (aucun AssumeRole, aucun acces prive)",
    base_ok,
    f"{base_verify.get('counts', {}).get('records', 0)} enregistrements",
)

base_summary = load_json(root / "forensic-exports" / "ligne-de-base" / "summary.json") or {}
base_names = base_summary.get("event_names", {})
base_export_ok = (
    base_summary.get("records", 0) > 0
    and "AssumeRole" not in base_names
    and base_summary.get("data_events", 0) >= 80
)
check(
    "export CloudTrail de la ligne de base present et sans AssumeRole",
    base_export_ok,
    f"{base_summary.get('records', 0)} evenements",
)

attack = load_json(root / "attaque-a" / "attack-summary.json") or {}
attack_ids_ok = (
    str(attack.get("initial_identity", "")).endswith(":user/nova-dev-1")
    and ":assumed-role/nova-dev-role/step4-dev" in str(attack.get("dev_role_identity", ""))
    and ":assumed-role/nova-admin-role/step4-admin" in str(attack.get("admin_role_identity", ""))
    and "customers.csv" in attack.get("private_bucket_keys", [])
)
check(
    "chaine d'identites de l'Attaque A",
    attack_ids_ok,
    f"{attack.get('initial_identity', '?')} -> role dev -> role admin",
)

csv_path = root / "attaque-a" / "A7-customers.csv"
csv_ok = csv_path.exists() and "example.invalid" in csv_path.read_text(encoding="utf-8", errors="replace") \
    and "Fake Customer One" in csv_path.read_text(encoding="utf-8", errors="replace")
check("objet prive factice customers.csv lu", csv_ok)

attack_export_summary = load_json(root / "forensic-exports" / "attaque-a" / "summary.json") or {}
records = []
export_jsonl = root / "forensic-exports" / "attaque-a" / "cloudtrail.jsonl"
if export_jsonl.exists():
    for line in export_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                records.append(json.loads(line))
            except ValueError:
                pass

assume_events = []
private_reads = []
private_lists = []
for record in records:
    name = record.get("eventName", "")
    params = record.get("requestParameters") or {}
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except ValueError:
            params = {}
    if not isinstance(params, dict):
        params = {}
    uid = record.get("userIdentity") or {}
    if not isinstance(uid, dict):
        uid = {}
    arn = uid.get("arn", "")
    bucket = params.get("bucketName") or params.get("bucket") or ""
    if name == "AssumeRole":
        assume_events.append((params.get("roleArn", ""), params.get("roleSessionName", ""), arn))
    if bucket == "nova-private-data":
        if name in ("ListObjects", "ListObjectsV2"):
            private_lists.append((arn, name))
        if name == "GetObject":
            private_reads.append((arn, params.get("key", "")))

roles_targeted = {role for role, _, _ in assume_events}
chain_ok = (
    "arn:aws:iam::000000000000:role/nova-dev-role" in roles_targeted
    and "arn:aws:iam::000000000000:role/nova-admin-role" in roles_targeted
    and any(
        role.endswith(":role/nova-admin-role") and "assumed-role/nova-dev-role/step4-dev" in arn
        for role, _, arn in assume_events
    )
)
check(
    "CloudTrail montre les deux AssumeRole (dev puis admin)",
    chain_ok,
    f"{len(assume_events)} AssumeRole",
)

admin_private_ok = (
    any("assumed-role/nova-admin-role/step4-admin" in arn for arn, _ in private_lists)
    and any(
        "assumed-role/nova-admin-role/step4-admin" in arn and key == "customers.csv"
        for arn, key in private_reads
    )
)
check(
    "CloudTrail montre la lecture privee par la session admin",
    admin_private_ok,
    f"{len(private_lists)} listage(s), {len(private_reads)} lecture(s)",
)

attack_export_ok = (
    attack_export_summary.get("records", 0) >= 7
    and attack_export_summary.get("event_names", {}).get("AssumeRole", 0) >= 2
    and attack_export_summary.get("event_names", {}).get("GetObject", 0) >= 1
)
check(
    "export CloudTrail de l'Attaque A present",
    attack_export_ok,
    f"{attack_export_summary.get('records', 0)} evenements",
)

# Recherche de vrais secrets (les noms de champs dans la documentation ne comptent pas).
secret_hits = scan_paths([str(root)])
secret_detail = ", ".join(f"{path} ({label})" for path, label in secret_hits[:2])
check("aucun secret ou jeton dans resultats/", not secret_hits, secret_detail)

passed = sum(1 for item in checks if item["ok"])
total = len(checks)
verdict = "PASS" if passed == total else "FAIL"
report = {
    "utc": datetime.now(timezone.utc).isoformat(),
    "checks": checks,
    "passed": passed,
    "total": total,
    "verdict": verdict,
}
(root / "verification-globale.json").write_text(
    json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
print()
if verdict == "PASS":
    print(f"VERIFICATION_GLOBALE=REUSSIE ({passed}/{total} controles)")
else:
    print(f"VERIFICATION_GLOBALE=ECHEC ({passed}/{total} controles)")
    sys.exit(1)
