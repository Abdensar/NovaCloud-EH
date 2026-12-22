#!/usr/bin/env bash
# Etape 01 : demarrer LocalStack et verifier que la licence est active.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

check_env_token
mkdir -p resultats

echo "=== Demarrage de LocalStack (image 2026.11.2) ==="
docker compose up -d

echo "=== Attente de l'API LocalStack ==="
ready=0
for _ in $(seq 1 45); do
  if curl -fsS --max-time 3 "$AWS_ENDPOINT_URL/_localstack/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done

if [ "$ready" -ne 1 ]; then
  echo "ERREUR : LocalStack n'a pas repondu dans le delai imparti." >&2
  echo "Verifiez 'docker compose ps' puis 'docker compose logs --tail=40 localstack'." >&2
  echo "Verifiez aussi que le port 4566 est libre et que le jeton dans .env est correct." >&2
  exit 1
fi

curl -fsS --max-time 5 "$AWS_ENDPOINT_URL/_localstack/info" > resultats/localstack-info.json

set +e
python3 - resultats/localstack-info.json <<'PY'
import json
import sys

info = json.load(open(sys.argv[1], encoding="utf-8"))
version = info.get("version", "inconnue")
edition = info.get("edition", "inconnue")
active = bool(info.get("is_license_activated"))
print(f"version={version}")
print(f"edition={edition}")
print(f"licence_active={active}")
if not active:
    print("ERREUR : la licence LocalStack n'est pas active.", file=sys.stderr)
    print("  Verifiez votre jeton dans .env et le plan associe a votre compte LocalStack.", file=sys.stderr)
    print("  Le laboratoire a besoin de l'application IAM et de CloudTrail :", file=sys.stderr)
    print("  utilisez un essai Ultimate ou le plan Student (Hobby/Base ne suffisent pas).", file=sys.stderr)
    sys.exit(1)
PY
license_rc=$?
set -e
if [ "$license_rc" -ne 0 ]; then
  exit 1
fi

if ! admin_aws cloudtrail describe-trails >/dev/null 2>resultats/cloudtrail-check.err; then
  echo "ERREUR : le service CloudTrail n'est pas disponible avec ce plan LocalStack." >&2
  echo "  Le laboratoire a besoin d'un essai Ultimate ou du plan Student." >&2
  echo "  Detail : $(head -1 resultats/cloudtrail-check.err 2>/dev/null || true)" >&2
  exit 1
fi
rm -f resultats/cloudtrail-check.err

image="$(docker inspect novacloud-eh-localstack --format '{{.Config.Image}}' 2>/dev/null || true)"
echo "image=$image"
echo
echo "LOCALSTACK=PRET"
echo "Etape suivante : bash scripts/02_construire_novacloud.sh"
