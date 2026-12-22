#!/usr/bin/env bash
# Etape 03 : verifier l'exposition publique, les blocages et les droits signes.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

if [ ! -s resultats/construction/build-summary.txt ]; then
  echo "ERREUR : construisez d'abord le laboratoire : bash scripts/02_construire_novacloud.sh" >&2
  exit 1
fi
if ! grep -q 'CONSTRUCTION=REUSSIE' resultats/construction/build-summary.txt; then
  echo "ERREUR : la construction precedente n'est pas marquee reussie." >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAIL=0
ok() { echo "[OK] $*"; }
fail() { echo "[ECHEC] $*"; FAIL=$((FAIL + 1)); }

echo "=== 1. Presence des buckets ==="
for bucket in nova-public-docs nova-private-data nova-app-data nova-cloudtrail-logs; do
  if admin_aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
    ok "bucket present : $bucket"
  else
    fail "bucket absent : $bucket"
  fi
done

echo "=== 2. Public Access Block ==="
for bucket in nova-public-docs nova-private-data nova-app-data nova-cloudtrail-logs; do
  admin_aws s3api get-public-access-block --bucket "$bucket" > "$WORK/pab-$bucket.json" 2>/dev/null || true
done
if python3 - "$WORK" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
failed = False
for bucket, expected in [
    ("nova-public-docs", False),
    ("nova-private-data", True),
    ("nova-app-data", True),
    ("nova-cloudtrail-logs", True),
]:
    path = root / f"pab-{bucket}.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))["PublicAccessBlockConfiguration"]
    except Exception as exc:
        print(f"[ECHEC] PAB illisible pour {bucket}: {exc}")
        failed = True
        continue
    values = [bool(data.get(k)) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")]
    if all(v is expected for v in values):
        print(f"[OK] PAB {bucket} : {'actif' if expected else 'inactif'} (voulu)")
    else:
        print(f"[ECHEC] PAB {bucket} : {values}, attendu {expected}")
        failed = True
sys.exit(1 if failed else 0)
PY
then :; else FAIL=$((FAIL + 1)); fi

echo "=== 3. Politiques de bucket ==="
if admin_aws s3api get-bucket-policy --bucket nova-public-docs > "$WORK/public-policy.json" 2>/dev/null \
  && python3 - "$WORK/public-policy.json" <<'PY'
import json
import sys

raw = json.load(open(sys.argv[1], encoding="utf-8"))
policy = json.loads(raw["Policy"])
statements = policy.get("Statement", [])
if not isinstance(statements, list):
    statements = [statements]
ok = False
for st in statements:
    actions = st.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]
    resources = st.get("Resource", [])
    if isinstance(resources, str):
        resources = [resources]
    if st.get("Effect") == "Allow" and str(st.get("Principal")) in ("*", "{'AWS': '*'}", "{'AWS': '*'}") \
       and "s3:GetObject" in actions and any("nova-public-docs/*" in r for r in resources):
        ok = True
if not ok:
    print("[ECHEC] politique publique inattendue sur nova-public-docs")
    sys.exit(1)
print("[OK] politique publique de lecture sur nova-public-docs")
PY
then :; else FAIL=$((FAIL + 1)); fi

if admin_aws s3api get-bucket-policy --bucket nova-cloudtrail-logs > "$WORK/trail-policy.json" 2>/dev/null \
  && python3 - "$WORK/trail-policy.json" <<'PY'
import json
import sys

raw = json.load(open(sys.argv[1], encoding="utf-8"))
policy = json.loads(raw["Policy"])
text = json.dumps(policy)
if "cloudtrail.amazonaws.com" not in text or "s3:PutObject" not in text:
    print("[ECHEC] politique CloudTrail attendue absente de nova-cloudtrail-logs")
    sys.exit(1)
print("[OK] politique d'ecriture CloudTrail presente sur nova-cloudtrail-logs")
PY
then :; else FAIL=$((FAIL + 1)); fi

echo "=== 4. Lecture publique non signee ==="
if admin_aws s3api get-object --bucket nova-public-docs --key export-db.sql --no-sign-request "$WORK/public.sql" >/dev/null 2>&1 \
  && cmp -s "$WORK/public.sql" config/donnees-factices/export-db.sql; then
  ok "lecture publique de export-db.sql"
else
  fail "lecture publique de export-db.sql"
fi

echo "=== 5. Droits signes de nova-app ==="
APP_ENV=scenario/local/nova-app.env
if [ -s "$APP_ENV" ]; then
  APP_KEY="$(sed -n 's/^AWS_ACCESS_KEY_ID=//p' "$APP_ENV" | head -1)"
  APP_SECRET="$(sed -n 's/^AWS_SECRET_ACCESS_KEY=//p' "$APP_ENV" | head -1)"
  if AWS_ACCESS_KEY_ID="$APP_KEY" AWS_SECRET_ACCESS_KEY="$APP_SECRET" \
       aws s3api list-objects-v2 --bucket nova-app-data >/dev/null 2>&1; then
    ok "nova-app peut lister nova-app-data"
  else
    fail "nova-app ne peut pas lister nova-app-data"
  fi
  if AWS_ACCESS_KEY_ID="$APP_KEY" AWS_SECRET_ACCESS_KEY="$APP_SECRET" \
       aws s3api list-objects-v2 --bucket nova-private-data >/dev/null 2>&1; then
    fail "nova-app peut lister le bucket prive"
  else
    ok "nova-app ne peut pas lister nova-private-data (refus attendu)"
  fi
  unset APP_KEY APP_SECRET
else
  fail "identifiants locaux nova-app absents (relancez l'etape 02)"
fi

echo "=== 6. Droits signes de nova-dev-1 ==="
LEAK_ENV=scenario/leaked-repo/.env
if [ -s "$LEAK_ENV" ]; then
  DEV_KEY="$(sed -n 's/^AWS_ACCESS_KEY_ID=//p' "$LEAK_ENV" | head -1)"
  DEV_SECRET="$(sed -n 's/^AWS_SECRET_ACCESS_KEY=//p' "$LEAK_ENV" | head -1)"
  IDENTITY="$(AWS_ACCESS_KEY_ID="$DEV_KEY" AWS_SECRET_ACCESS_KEY="$DEV_SECRET" \
    aws sts get-caller-identity --query Arn --output text 2>/dev/null || true)"
  if [ "$IDENTITY" = "arn:aws:iam::000000000000:user/nova-dev-1" ]; then
    ok "identite initiale : user/nova-dev-1"
  else
    fail "identite initiale inattendue : ${IDENTITY:-aucune}"
  fi
  if AWS_ACCESS_KEY_ID="$DEV_KEY" AWS_SECRET_ACCESS_KEY="$DEV_SECRET" \
       aws s3api get-object --bucket nova-private-data --key customers.csv "$WORK/dev.csv" >/dev/null 2>&1; then
    fail "nova-dev-1 peut lire directement le bucket prive"
  else
    ok "nova-dev-1 ne peut pas lire directement le bucket prive (refus attendu)"
  fi
  unset DEV_KEY DEV_SECRET
else
  fail "identifiants factices nova-dev-1 absents (relancez l'etape 02)"
fi

echo
if [ "$FAIL" -ne 0 ]; then
  echo "EXPOSITION=NON_CONFORME ($FAIL controle(s) en echec)" >&2
  exit 1
fi
echo "EXPOSITION=CONFORME"
echo "Etape suivante : bash scripts/04_ligne_de_base.sh"
