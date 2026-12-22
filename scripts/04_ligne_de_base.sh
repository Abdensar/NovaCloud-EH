#!/usr/bin/env bash
# Etape 04 : capturer une ligne de base propre avec la seule identite nova-app,
# exporter les journaux CloudTrail, verifier l'absence d'anomalie, puis reactiver
# la journalisation pour l'attaque.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

if [ ! -s resultats/construction/build-summary.txt ] || ! grep -q 'CONSTRUCTION=REUSSIE' resultats/construction/build-summary.txt; then
  echo "ERREUR : construisez d'abord le laboratoire (bash scripts/02_construire_novacloud.sh)." >&2
  exit 1
fi
if [ -e resultats/ligne-de-base ] || [ -e resultats/forensic-exports/ligne-de-base ]; then
  echo "ERREUR : une ligne de base existe deja dans resultats/." >&2
  echo "Pour rejouer proprement, reinitialisez le laboratoire :" >&2
  cleanup_message >&2
  exit 1
fi

APP_ENV=scenario/local/nova-app.env
OUT=resultats/ligne-de-base
EXPORT=resultats/forensic-exports/ligne-de-base
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT" "$EXPORT"

[ -s "$APP_ENV" ] || { echo "ERREUR : $APP_ENV absent (relancez l'etape 02)." >&2; exit 1; }
chmod 600 "$APP_ENV" 2>/dev/null || true
APP_KEY="$(sed -n 's/^AWS_ACCESS_KEY_ID=//p' "$APP_ENV" | head -1)"
APP_SECRET="$(sed -n 's/^AWS_SECRET_ACCESS_KEY=//p' "$APP_ENV" | head -1)"
[ -n "$APP_KEY" ] && [ -n "$APP_SECRET" ] || { echo "ERREUR : identifiants nova-app incomplets." >&2; exit 1; }
app_aws() {
  AWS_ACCESS_KEY_ID="$APP_KEY" AWS_SECRET_ACCESS_KEY="$APP_SECRET" \
    AWS_SESSION_TOKEN= AWS_SECURITY_TOKEN= aws "$@"
}

echo "=== 1. Preconditions ==="
BEFORE_COUNT="$(count_trail_logs)"
echo "objets_cloudtrail_avant=$BEFORE_COUNT"
if [ "$BEFORE_COUNT" -ne 0 ]; then
  echo "ERREUR : le bucket nova-cloudtrail-logs contient deja des journaux." >&2
  echo "Pour ne pas melanger deux campagnes, reinitialisez le laboratoire :" >&2
  cleanup_message >&2
  exit 1
fi
admin_aws cloudtrail stop-logging --name nova-trail >/dev/null 2>&1 || true
admin_aws cloudtrail get-trail-status --name nova-trail > "$OUT/trail-status-before.json"

echo "=== 2. Demarrage de CloudTrail ==="
admin_aws cloudtrail start-logging --name nova-trail
if ! wait_logging_active; then
  echo "ERREUR : CloudTrail n'a pas demarre." >&2
  exit 1
fi
BASELINE_START="$(date -u +%FT%TZ)"
echo "debut_ligne_de_base_utc=$BASELINE_START"

echo "=== 3. Activite normale de nova-app (25 cycles) ==="
app_aws sts get-caller-identity > "$OUT/app-identity.json"
for i in $(seq 1 25); do
  app_aws s3api list-objects-v2 --bucket nova-app-data --query 'Contents[].Key' --output text >/dev/null
  printf '{"cycle":%s,"source":"nova-app-baseline","status":"ok"}\n' "$i" > "$WORK/cycle.json"
  app_aws s3api put-object --bucket nova-app-data --key "baseline/cycle-$i.json" --body "$WORK/cycle.json" >/dev/null
  app_aws s3api get-object --bucket nova-app-data --key "baseline/cycle-$i.json" "$WORK/out-$i.json" >/dev/null
  app_aws s3api head-object --bucket nova-app-data --key "baseline/cycle-$i.json" >/dev/null
  app_aws s3api list-objects-v2 --bucket nova-public-docs --query 'Contents[].Key' --output text >/dev/null
  app_aws s3api get-object --bucket nova-public-docs --key export-db.sql "$WORK/public-$i.sql" >/dev/null
  sleep 0.2
done
BASELINE_END="$(date -u +%FT%TZ)"
echo "fin_ligne_de_base_utc=$BASELINE_END"
printf 'debut_ligne_de_base_utc=%s\nfin_ligne_de_base_utc=%s\ncycles=25\nprincipal=nova-app\nacces_donnees_privees=aucun\nassume_role=aucun\n' \
  "$BASELINE_START" "$BASELINE_END" > "$OUT/baseline-times.txt"

echo "=== 4. Arret de la journalisation et attente de livraison ==="
admin_aws cloudtrail stop-logging --name nova-trail
set +e
DELIVERED_COUNT="$(wait_logs_stable -1 1)"
stable_rc=$?
set -e
if [ "$stable_rc" -ne 0 ] || [ "${DELIVERED_COUNT:-0}" -lt 1 ]; then
  echo "ERREUR : aucun journal CloudTrail n'a ete livre dans le bucket." >&2
  echo "  Verifiez que le plan LocalStack inclut CloudTrail (essai Ultimate ou Student)." >&2
  exit 1
fi
echo "objets_cloudtrail_apres_attente=$DELIVERED_COUNT"
admin_aws cloudtrail get-trail-status --name nova-trail > "$OUT/trail-status-after.json"

echo "=== 5. Export des journaux ==="
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
  python3 scripts/_exporter_cloudtrail.py \
  nova-cloudtrail-logs nova-trail "$EXPORT" "Ligne de base"

echo "=== 6. Verification de la ligne de base ==="
set +e
python3 scripts/_verifier_ligne_de_base.py "$EXPORT" "$OUT/verification.json" | tee "$OUT/verification-console.txt"
verify_rc=${PIPESTATUS[0]}
set -e
if [ "$verify_rc" -ne 0 ]; then
  echo "ERREUR : la ligne de base contient une anomalie (voir ci-dessus)." >&2
  exit 1
fi

echo "=== 7. Reactivation de CloudTrail pour l'attaque ==="
admin_aws cloudtrail start-logging --name nova-trail
if ! wait_logging_active; then
  echo "ERREUR : impossible de reactiver CloudTrail avant l'attaque." >&2
  exit 1
fi
admin_aws cloudtrail get-trail-status --name nova-trail > "$OUT/trail-status-restarted.json"
printf 'journalisation_reactivee_utc=%s\n' "$(date -u +%FT%TZ)" >> "$OUT/baseline-times.txt"
unset APP_KEY APP_SECRET

echo
echo "Ligne de base propre : aucun AssumeRole, aucun nova-dev-1, aucun acces a nova-private-data."
echo "LIGNE_DE_BASE=REUSSIE"
echo "Etape suivante : bash scripts/05_attaque_a.sh"
