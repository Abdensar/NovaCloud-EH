#!/usr/bin/env bash
# Fonctions communes aux scripts NovaCloud-EH.
# Le jeton LocalStack reste dans .env et n'est jamais affiche.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Isolement : ignorer les profils et identifiants AWS reels de l'utilisateur.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE
unset AWS_ENDPOINT_URL AWS_ENDPOINT_URL_S3 AWS_ENDPOINT_URL_STS AWS_ENDPOINT_URL_IAM AWS_ENDPOINT_URL_CLOUDTRAIL
export AWS_ENDPOINT_URL="http://localhost:4566"
export AWS_DEFAULT_REGION="us-east-1"
export AWS_PAGER=""
export AWS_EC2_METADATA_DISABLED=true
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null

# Identifiants administrateurs factices fournis par LocalStack (test/test).
admin_aws() {
  AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test \
    AWS_SESSION_TOKEN= AWS_SECURITY_TOKEN= aws "$@"
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERREUR : commande introuvable : $1" >&2
    return 1
  fi
}

check_env_token() {
  if [ ! -f "$ROOT/.env" ]; then
    echo "ERREUR : fichier .env absent." >&2
    echo "  cp .env.example .env" >&2
    echo "  puis remplacez REMPLACEZ_MOI par votre jeton LocalStack personnel." >&2
    return 1
  fi
  if grep -q $'\r' "$ROOT/.env"; then
    echo "ERREUR : .env contient des fins de ligne Windows (CRLF)." >&2
    echo "  Utilisez un editeur en mode LF (par exemple nano dans WSL)." >&2
    return 1
  fi
  if ! grep -Eq '^LOCALSTACK_AUTH_TOKEN=.+' "$ROOT/.env"; then
    echo "ERREUR : LOCALSTACK_AUTH_TOKEN est vide ou absent dans .env." >&2
    return 1
  fi
  if grep -E '^LOCALSTACK_AUTH_TOKEN=' "$ROOT/.env" | grep -qi 'REMPLACEZ_MOI'; then
    echo "ERREUR : remplacez encore REMPLACEZ_MOI par votre jeton LocalStack dans .env." >&2
    return 1
  fi
  chmod 600 "$ROOT/.env" 2>/dev/null || true
}

cleanup_message() {
  echo "  Pour repartir de zero : docker compose down -v && rm -rf resultats scenario"
}

count_trail_logs() {
  admin_aws s3 ls s3://nova-cloudtrail-logs --recursive 2>/dev/null | grep -c '\.json\.gz$' || true
}

wait_logging_active() {
  local i
  for i in $(seq 1 30); do
    if admin_aws cloudtrail get-trail-status --name nova-trail --query IsLogging --output text 2>/dev/null | grep -qi '^true$'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_logs_stable() {
  local previous="${1:--1}" needed="${2:-1}"
  local i count stable=0
  for i in $(seq 1 45); do
    count="$(count_trail_logs)"
    if [ "$count" -ge "$needed" ] && [ "$count" -eq "$previous" ]; then
      stable=$((stable + 1))
    else
      stable=0
    fi
    previous="$count"
    if [ "$stable" -ge 2 ]; then
      echo "$count"
      return 0
    fi
    sleep 3
  done
  count="$(count_trail_logs)"
  echo "$count"
  [ "$count" -ge "$needed" ]
}
