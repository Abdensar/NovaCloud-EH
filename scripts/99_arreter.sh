#!/usr/bin/env bash
# Etape 99 : arreter LocalStack.
#   bash scripts/99_arreter.sh                 -> arret, resultats conserves
#   bash scripts/99_arreter.sh --reinitialiser -> supprime conteneur, volume et fichiers generes
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

if [ "${1:-}" = "--reinitialiser" ]; then
  if [ -f "$ROOT/.env" ]; then
    docker compose down -v
  else
    docker rm -f novacloud-eh-localstack >/dev/null 2>&1 || true
    docker volume rm novacloud-eh-data >/dev/null 2>&1 || true
  fi
  rm -rf "$ROOT/resultats" "$ROOT/scenario"
  echo "Laboratoire reinitialise (conteneur, volume et fichiers generes supprimes)."
  echo "Vous pouvez relancer : bash scripts/01_demarrer_localstack.sh"
else
  if [ -f "$ROOT/.env" ]; then
    docker compose down
  else
    docker rm -f novacloud-eh-localstack >/dev/null 2>&1 || true
  fi
  echo "LocalStack arrete. Les resultats restent dans resultats/."
fi
