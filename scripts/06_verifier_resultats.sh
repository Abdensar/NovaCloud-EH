#!/usr/bin/env bash
# Etape 06 : relire et verifier l'ensemble des resultats produits.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_common.sh"

if [ ! -d resultats/attaque-a ] || [ ! -d resultats/ligne-de-base ]; then
  echo "ERREUR : resultats incomplets. Executez les etapes 02 a 05." >&2
  exit 1
fi

python3 scripts/_verifier_resultats.py
echo
echo "Vous pouvez maintenant lire docs/verification.md pour interpreter les preuves."
