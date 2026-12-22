#!/usr/bin/env bash
# Etape 02 : construire le laboratoire NovaCloud vulnerable (S3, IAM, CloudTrail).
# Aucune attaque n'est executee ici et aucun secret n'est affiche.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

if ! curl -fsS --max-time 3 "$AWS_ENDPOINT_URL/_localstack/health" >/dev/null 2>&1; then
  echo "ERREUR : LocalStack ne repond pas. Lancez d'abord : bash scripts/01_demarrer_localstack.sh" >&2
  exit 1
fi

if [ -f resultats/ligne-de-base/verification.json ] || [ -f resultats/attaque-a/attack-summary.json ]; then
  echo "ERREUR : une campagne de preuves existe deja dans resultats/." >&2
  echo "Pour eviter de melanger deux campagnes, reinitialisez le laboratoire :" >&2
  cleanup_message >&2
  echo "  puis relancez 02, 03, 04, 05 et 06." >&2
  exit 1
fi

ACCOUNT=000000000000
EVID=resultats/construction
SCENARIO=scenario/leaked-repo
APP_ENV=scenario/local/nova-app.env
LEAK_ENV="$SCENARIO/.env"
DATA=config/donnees-factices
mkdir -p "$EVID/bucket-policies" "$SCENARIO" scenario/local
chmod 700 scenario scenario/local "$SCENARIO"

note() { printf '\n=== %s ===\n' "$*"; }

ensure_bucket() {
  local bucket="$1"
  if ! admin_aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
    admin_aws s3api create-bucket --bucket "$bucket" >/dev/null
  fi
}

ensure_user() {
  local user="$1"
  if ! admin_aws iam get-user --user-name "$user" >/dev/null 2>&1; then
    admin_aws iam create-user --user-name "$user" >/dev/null
  fi
}

ensure_role() {
  local role="$1" trust="$2"
  if ! admin_aws iam get-role --role-name "$role" >/dev/null 2>&1; then
    admin_aws iam create-role --role-name "$role" --assume-role-policy-document "file://$trust" >/dev/null
  else
    admin_aws iam update-assume-role-policy --role-name "$role" --policy-document "file://$trust" >/dev/null
  fi
}

write_creds() {
  local user="$1" file="$2"
  if [ -s "$file" ]; then
    chmod 600 "$file" 2>/dev/null || true
    echo "$user : identifiants factices deja presents (conserves)"
    return 0
  fi
  local tmp keys key
  tmp="$(mktemp)"
  chmod 600 "$tmp"
  keys="$(admin_aws iam list-access-keys --user-name "$user" --query 'AccessKeyMetadata[].AccessKeyId' --output text)"
  for key in $keys; do
    admin_aws iam delete-access-key --user-name "$user" --access-key-id "$key" >/dev/null
  done
  admin_aws iam create-access-key --user-name "$user" --output json > "$tmp"
  python3 - "$tmp" "$file" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))["AccessKey"]
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
    handle.write(f"AWS_ACCESS_KEY_ID={data['AccessKeyId']}\n")
    handle.write(f"AWS_SECRET_ACCESS_KEY={data['SecretAccessKey']}\n")
    handle.write("AWS_DEFAULT_REGION=us-east-1\n")
PY
  rm -f "$tmp"
  chmod 600 "$file" 2>/dev/null || true
  echo "$user : identifiants factices generes (fichier local, mode 600)"
}

upload() {
  local bucket="$1" key="$2" file="$3" ctype="$4"
  admin_aws s3api put-object --bucket "$bucket" --key "$key" \
    --body "$file" --content-type "$ctype" >/dev/null
}

note "1. Buckets, exposition publique et blocage public"
ensure_bucket nova-public-docs
ensure_bucket nova-private-data
ensure_bucket nova-app-data
ensure_bucket nova-cloudtrail-logs

admin_aws s3api put-public-access-block --bucket nova-public-docs \
  --public-access-block-configuration \
  'BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false'
for bucket in nova-private-data nova-app-data nova-cloudtrail-logs; do
  admin_aws s3api put-public-access-block --bucket "$bucket" \
    --public-access-block-configuration \
    'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'
done

admin_aws s3api put-bucket-policy --bucket nova-public-docs \
  --policy "file://$ROOT/config/buckets/nova-public-docs-policy.json"
admin_aws s3api put-bucket-policy --bucket nova-cloudtrail-logs \
  --policy "file://$ROOT/config/buckets/nova-cloudtrail-logs-policy.json"

note "2. Donnees factices"
upload nova-public-docs README.md "$ROOT/$DATA/README.md" text/markdown
upload nova-public-docs export-db.sql "$ROOT/$DATA/export-db.sql" application/sql
upload nova-private-data customers.csv "$ROOT/$DATA/customers.csv" text/csv
upload nova-app-data app/config.json "$ROOT/$DATA/config.json" application/json
upload nova-app-data app/events.jsonl "$ROOT/$DATA/events.jsonl" application/x-ndjson

: > "$EVID/s3-objects.sha256"
for spec in \
  "nova-public-docs|README.md|README.md" \
  "nova-public-docs|export-db.sql|export-db.sql" \
  "nova-private-data|customers.csv|customers.csv" \
  "nova-app-data|app/config.json|config.json" \
  "nova-app-data|app/events.jsonl|events.jsonl"; do
  IFS='|' read -r bucket key local_name <<< "$spec"
  tmp="$(mktemp)"
  admin_aws s3api get-object --bucket "$bucket" --key "$key" "$tmp" >/dev/null
  original="$ROOT/$DATA/$local_name"
  printf '%s/%s\t%s\n' "$bucket" "$key" "$(sha256sum "$tmp" | cut -d' ' -f1)" >> "$EVID/s3-objects.sha256"
  if ! cmp -s "$tmp" "$original"; then
    echo "ERREUR : objet S3 different du fichier source : $bucket/$key" >&2
    rm -f "$tmp"
    exit 1
  fi
  rm -f "$tmp"
done

note "3. Utilisateurs, roles et politiques IAM"
ensure_user nova-app
ensure_user nova-dev-1
ensure_role nova-dev-role "$ROOT/config/iam/nova-dev-role-trust.json"
ensure_role nova-admin-role "$ROOT/config/iam/nova-admin-role-trust.json"

admin_aws iam put-user-policy --user-name nova-app \
  --policy-name nova-app-s3 --policy-document "file://$ROOT/config/iam/nova-app-policy.json"
admin_aws iam put-user-policy --user-name nova-dev-1 \
  --policy-name nova-dev-assume-dev-role --policy-document "file://$ROOT/config/iam/nova-dev-1-policy.json"
admin_aws iam put-role-policy --role-name nova-dev-role \
  --policy-name nova-dev-role-permissions --policy-document "file://$ROOT/config/iam/nova-dev-role-policy.json"
admin_aws iam put-role-policy --role-name nova-admin-role \
  --policy-name nova-admin-full-access --policy-document "file://$ROOT/config/iam/nova-admin-role-policy.json"

write_creds nova-app "$APP_ENV"
write_creds nova-dev-1 "$LEAK_ENV"

python3 - "$LEAK_ENV" "$EVID/leaked-env.redacted.txt" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
text = re.sub(r"(?m)^(AWS_SECRET_ACCESS_KEY=).*$", r"\1[EXPIRE]", text)
text = re.sub(r"(?m)^(AWS_SESSION_TOKEN=).*$", r"\1[EXPIRE]", text)
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as handle:
    handle.write("# Copie expurgee du faux fichier .env retrouve dans le depot factice\n")
    handle.write(text)
PY
chmod 644 "$EVID/leaked-env.redacted.txt" 2>/dev/null || true

cat > "$SCENARIO/README.md" <<'EOF'
# NovaShop (faux depot public)

Un developpeur a laisse fuiter un fichier `.env` avant que le depot ne devienne prive.
Les identifiants sont factices et n'existent que dans le laboratoire LocalStack autorise.
EOF
cat > "$SCENARIO/app.py" <<'EOF'
# Fichier d'application factice pour le scenario du depot fuit.
print("NovaShop lab application")
EOF
chmod 644 "$SCENARIO/README.md" "$SCENARIO/app.py" 2>/dev/null || true

note "4. Trail CloudTrail (journalisation volontairement arretee)"
admin_aws cloudtrail stop-logging --name nova-trail >/dev/null 2>&1 || true
if ! admin_aws cloudtrail get-trail --name nova-trail >/dev/null 2>&1; then
  if ! admin_aws cloudtrail create-trail --name nova-trail \
    --s3-bucket-name nova-cloudtrail-logs --is-multi-region-trail \
    >/dev/null 2>"$EVID/cloudtrail-create.err"; then
    echo "ERREUR : impossible de creer le trail CloudTrail." >&2
    echo "  Le plan LocalStack doit inclure CloudTrail (essai Ultimate ou plan Student)." >&2
    sed -n '1,3p' "$EVID/cloudtrail-create.err" >&2 || true
    exit 1
  fi
  rm -f "$EVID/cloudtrail-create.err"
else
  admin_aws cloudtrail update-trail --name nova-trail \
    --s3-bucket-name nova-cloudtrail-logs --is-multi-region-trail >/dev/null
fi
SELECTORS='[{"ReadWriteType":"All","IncludeManagementEvents":true,"DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::nova-public-docs/","arn:aws:s3:::nova-private-data/","arn:aws:s3:::nova-app-data/"]}]}]'
admin_aws cloudtrail put-event-selectors --trail-name nova-trail \
  --event-selectors "$SELECTORS" >/dev/null
admin_aws cloudtrail get-trail --name nova-trail > "$EVID/cloudtrail-trail.json"
admin_aws cloudtrail get-event-selectors --trail-name nova-trail > "$EVID/cloudtrail-event-selectors.json"
admin_aws cloudtrail get-trail-status --name nova-trail > "$EVID/cloudtrail-status.json"

note "5. Verification de l'exposition publique et privee"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
set +e
admin_aws s3api get-object --bucket nova-public-docs --key export-db.sql \
  --no-sign-request "$WORK/public-test.sql" > "$EVID/public-read.json" 2>&1
PUBLIC_RC=$?
admin_aws s3api get-object --bucket nova-private-data --key customers.csv \
  --no-sign-request "$WORK/private-test.csv" > "$EVID/private-read.out" 2>&1
PRIVATE_RC=$?
set -e
PRIVATE_UNSIGNED_ALLOWED=false
if [ "$PRIVATE_RC" -eq 0 ]; then
  PRIVATE_UNSIGNED_ALLOWED=true
fi
{
  printf 'public_unsigned_get_rc=%s\n' "$PUBLIC_RC"
  printf 'private_unsigned_get_rc=%s\n' "$PRIVATE_RC"
  printf 'private_unsigned_read_allowed_by_localstack=%s\n' "$PRIVATE_UNSIGNED_ALLOWED"
  printf 'note=LocalStack peut accepter une lecture S3 non signee ; les controles IAM signes font foi.\n'
} > "$EVID/access-check.txt"
if [ "$PUBLIC_RC" -ne 0 ]; then
  echo "ERREUR : l'objet public export-db.sql n'est pas lisible publiquement." >&2
  exit 1
fi
if [ "$PRIVATE_UNSIGNED_ALLOWED" = true ]; then
  echo "AVERTISSEMENT : LocalStack accepte une lecture non signee du bucket prive (limite de l'emulateur)."
  echo "  Les controles signes ci-dessous restent la reference."
fi

note "6. Verification des droits signes"
APP_KEY="$(sed -n 's/^AWS_ACCESS_KEY_ID=//p' "$APP_ENV" | head -1)"
APP_SECRET="$(sed -n 's/^AWS_SECRET_ACCESS_KEY=//p' "$APP_ENV" | head -1)"
[ -n "$APP_KEY" ] && [ -n "$APP_SECRET" ] || { echo "ERREUR : identifiants nova-app incomplets." >&2; exit 1; }

set +e
AWS_ACCESS_KEY_ID="$APP_KEY" AWS_SECRET_ACCESS_KEY="$APP_SECRET" \
  aws s3api list-objects-v2 --bucket nova-app-data > "$EVID/nova-app-list-app.json" 2>&1
APP_RC=$?
AWS_ACCESS_KEY_ID="$APP_KEY" AWS_SECRET_ACCESS_KEY="$APP_SECRET" \
  aws s3api list-objects-v2 --bucket nova-private-data > "$EVID/nova-app-private-denied.out" 2>&1
APP_PRIVATE_RC=$?
set -e
printf 'nova_app_app_list_rc=%s\nnova_app_private_list_rc=%s\n' "$APP_RC" "$APP_PRIVATE_RC" \
  > "$EVID/nova-app-access-check.txt"
if [ "$APP_RC" -ne 0 ]; then
  echo "ERREUR : nova-app ne peut pas lister son propre bucket." >&2
  exit 1
fi
if [ "$APP_PRIVATE_RC" -eq 0 ]; then
  echo "ERREUR : nova-app peut lister le bucket prive." >&2
  exit 1
fi

DEV_KEY="$(sed -n 's/^AWS_ACCESS_KEY_ID=//p' "$LEAK_ENV" | head -1)"
DEV_SECRET="$(sed -n 's/^AWS_SECRET_ACCESS_KEY=//p' "$LEAK_ENV" | head -1)"
[ -n "$DEV_KEY" ] && [ -n "$DEV_SECRET" ] || { echo "ERREUR : identifiants nova-dev-1 incomplets." >&2; exit 1; }

set +e
AWS_ACCESS_KEY_ID="$DEV_KEY" AWS_SECRET_ACCESS_KEY="$DEV_SECRET" \
  aws s3api get-object --bucket nova-private-data --key customers.csv "$WORK/dev-direct.csv" \
  > "$EVID/nova-dev-1-private-denied.out" 2>&1
DEV_PRIVATE_RC=$?
set -e
printf 'nova_dev_1_private_get_rc=%s\n' "$DEV_PRIVATE_RC" > "$EVID/nova-dev-1-access-check.txt"
if [ "$DEV_PRIVATE_RC" -eq 0 ]; then
  echo "ERREUR : nova-dev-1 peut lire directement le bucket prive." >&2
  exit 1
fi
unset APP_KEY APP_SECRET DEV_KEY DEV_SECRET

note "7. Inventaire"
admin_aws s3api list-buckets > "$EVID/list-buckets.json"
admin_aws iam list-users > "$EVID/list-users.json"
admin_aws iam list-roles > "$EVID/list-roles.json"
admin_aws cloudtrail describe-trails > "$EVID/describe-trails.json"
for bucket in nova-public-docs nova-private-data nova-app-data nova-cloudtrail-logs; do
  admin_aws s3api get-public-access-block --bucket "$bucket" \
    > "$EVID/bucket-policies/${bucket}-public-access-block.json" 2>&1 || true
  admin_aws s3api get-bucket-policy --bucket "$bucket" \
    > "$EVID/bucket-policies/${bucket}-policy.json" 2>&1 || true
done
for role in nova-dev-role nova-admin-role; do
  admin_aws iam get-role --role-name "$role" > "$EVID/${role}.json"
  admin_aws iam list-role-policies --role-name "$role" > "$EVID/${role}-policies.json"
done
admin_aws iam list-user-policies --user-name nova-app > "$EVID/nova-app-policies.json"
admin_aws iam get-user-policy --user-name nova-app --policy-name nova-app-s3 > "$EVID/nova-app-inline.json"
admin_aws iam list-user-policies --user-name nova-dev-1 > "$EVID/nova-dev-1-policies.json"
admin_aws iam get-user-policy --user-name nova-dev-1 --policy-name nova-dev-assume-dev-role > "$EVID/nova-dev-1-inline.json"
chmod 600 "$APP_ENV" "$LEAK_ENV" 2>/dev/null || true
find scenario -maxdepth 2 -printf '%M %p\n' 2>/dev/null | sort > "$EVID/scenario-files.txt" || true

cat > "$EVID/build-summary.txt" <<EOF
NovaCloud - construction du laboratoire
UTC: $(date -u +%FT%TZ)
Compte factice: $ACCOUNT
Buckets: nova-public-docs (public), nova-private-data (prive), nova-app-data (prive), nova-cloudtrail-logs
Utilisateurs: nova-app (acces limite), nova-dev-1 (peut assumer nova-dev-role)
Roles: nova-dev-role (s3:* + assumer le role admin), nova-admin-role (confiance * + admin)
Trail: nova-trail (journalisation arretee avant la ligne de base)
Fuite factice: scenario/leaked-repo/.env (mode 600, copie expurgee dans resultats/construction)
Controles signes: nova-app ne lit pas le bucket prive ; nova-dev-1 ne lit pas directement le bucket prive
Limite emulateur: LocalStack peut accepter une lecture S3 non signee ; les controles signes font foi
CONSTRUCTION=REUSSIE
EOF
chmod 644 "$EVID/build-summary.txt"

echo
cat "$EVID/build-summary.txt"
echo
echo "CONSTRUCTION=REUSSIE"
echo "Etape suivante : bash scripts/03_verifier_exposition.sh"
