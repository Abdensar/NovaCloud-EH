#!/usr/bin/env bash
# Etape 00 : verifier les outils, Docker et le jeton LocalStack.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

echo "=== Verification des prerequis NovaCloud-EH ==="

missing=0
for cmd in docker aws curl python3; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "[OK] commande presente : $cmd"
  else
    echo "[MANQUANT] $cmd"
    missing=1
  fi
done

if [ "$missing" -ne 0 ]; then
  echo
  echo "Installez les commandes manquantes (WSL2 Ubuntu, AWS CLI v2, Docker Desktop, curl, python3)."
  exit 1
fi

if docker compose version >/dev/null 2>&1; then
  echo "[OK] Docker Compose : $(docker compose version --short 2>/dev/null || echo present)"
else
  echo "[MANQUANT] plugin Docker Compose (commande 'docker compose')"
  exit 1
fi

if docker info >/dev/null 2>&1; then
  echo "[OK] moteur Docker demarre"
else
  echo "[ERREUR] Docker ne repond pas."
  echo "  Demarrez Docker Desktop et activez l'integration WSL2 (Settings > Resources > WSL integration)."
  exit 1
fi

if aws --version 2>&1 | grep -q 'aws-cli/2\.'; then
  echo "[OK] AWS CLI v2"
else
  echo "[ERREUR] AWS CLI v2 est requis (version detectee : $(aws --version 2>&1 | head -1))."
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 8):
    print("[ERREUR] Python 3.8 ou plus est requis.")
    sys.exit(1)
print(f"[OK] Python {sys.version.split()[0]}")
PY

check_env_token
if [ -f .env ] && ! grep -q '^LOCALSTACK_AUTH_TOKEN=' .env; then
  echo "[ERREUR] LOCALSTACK_AUTH_TOKEN absent de .env"
  exit 1
fi
echo "[OK] .env present et jeton renseigne (valeur non affichee)"

if curl -fsS --max-time 3 "$AWS_ENDPOINT_URL/_localstack/health" >/dev/null 2>&1; then
  echo "[INFO] LocalStack repond deja sur $AWS_ENDPOINT_URL"
else
  echo "[INFO] LocalStack n'est pas encore demarre (normal avant l'etape 01)"
fi

echo
echo "PREREQUIS=OK"
echo "Etape suivante : bash scripts/01_demarrer_localstack.sh"
