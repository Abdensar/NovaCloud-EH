#!/usr/bin/env python3
"""Detecter des secrets apparents dans des fichiers de preuves.

Usage : python3 scripts/_scan_secrets.py [fichier_ou_dossier ...]
Par defaut : resultats/

Les valeurs detectees ne sont jamais affichees : seuls le fichier et le type de
probleme sont signales. Code retour 0 si aucun secret, 1 sinon.
"""
import re
import sys
from pathlib import Path

SKIP_SUFFIXES = {
    ".gz", ".zip", ".png", ".jpg", ".jpeg", ".pdf", ".pptx", ".pyc",
}
PLACEHOLDERS = re.compile(r"^\[?(?:EXPIRE|EXPURGE|REDACTED|MASQUE|REMPLACEZ_MOI)\]?$", re.IGNORECASE)

PATTERNS = [
    (
        "secret-json",
        re.compile(r"""(?i)["']?(?:secretAccessKey|sessionToken)["']?\s*:\s*["']([^"']{8,})["']"""),
    ),
    (
        "secret-env",
        re.compile(r"(?m)^AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)=(?!\[?(?:EXPIRE|EXPURGE|REDACTED)\]?\s*$).+$"),
    ),
    (
        "jeton-localstack",
        re.compile(r"(?m)^LOCALSTACK_AUTH_TOKEN=.+$"),
    ),
]


def scan_text(text):
    """Retourner la liste des types de secrets trouves dans un texte."""
    found = []
    for label, pattern in PATTERNS:
        for match in pattern.finditer(text):
            if label == "secret-json" and PLACEHOLDERS.match(match.group(1).strip()):
                continue
            found.append(label)
            break
    return found


def scan_paths(paths):
    """Retourner une liste de couples (chemin, type) sans afficher de valeur."""
    hits = []
    for raw in paths:
        base = Path(raw)
        if not base.exists():
            continue
        files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for path in files:
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            if path.name == ".env" or path.name.startswith(".env."):
                hits.append((str(path), "fichier-env"))
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for label in scan_text(text):
                hits.append((str(path), label))
    return hits


def main(argv):
    paths = argv[1:] or ["resultats"]
    hits = scan_paths(paths)
    for path, label in hits:
        print(f"[SECRET] {path} ({label})", file=sys.stderr)
    if hits:
        return 1
    print("Aucun secret ou jeton detecte.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
