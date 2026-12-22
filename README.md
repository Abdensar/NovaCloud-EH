# Projet 7 — Hacking éthique d’une plateforme Cloud

**Équipe PurpleCloud** — Abdessamad Adansar, Annas Messka, Mohamed Amin Znady  
Module « Piratage éthique » — Année universitaire 2026–2027

Laboratoire **NovaCloud** : un petit cloud factice construit avec LocalStack pour un audit de sécurité offensif autorisé. Toutes les données et tous les identifiants sont inventés.

## Comprendre en 5 minutes

NovaCloud contient quatre buckets S3, deux utilisateurs IAM (`nova-app`, `nova-dev-1`), deux rôles IAM (`nova-dev-role`, `nova-admin-role`) et un journal CloudTrail (`nova-trail`).

Trois problèmes principaux ont été trouvés :

| # | Problème | Conséquence |
|---|---|---|
| V1 | Le bucket `nova-public-docs` est public | n’importe qui peut lire `export-db.sql` |
| V2 | Le rôle `nova-dev-role` a des droits S3 trop larges et peut assumer le rôle administrateur | il donne le chemin vers l’administration |
| V3 | Le rôle `nova-admin-role` fait confiance à n’importe quel principal et a tous les droits | un attaquant peut devenir administrateur |

Chaîne prouvée par l’**Attaque A**, en lecture seule :

`clé fuitée de nova-dev-1` → `nova-dev-role` → `nova-admin-role` → `lecture de customers.csv dans le bucket privé nova-private-data`

Avant l’attaque, une **ligne de base** capture 25 cycles normaux de l’application `nova-app` : 150 appels S3 + 1 appel d’identité, soit **151 événements**, sans aucun `AssumeRole` et sans accès au bucket privé. L’attaque ajoute **8 événements CloudTrail** : 2 `AssumeRole`, 1 `ListObjects`, 1 `GetObject` et 4 `GetCallerIdentity` (dont le dernier est un petit artefact de LocalStack).

## Prérequis pour rejouer

- Docker Desktop démarré, avec l’intégration WSL2 activée (ou Docker Engine sur Linux/macOS).
- Un terminal bash : WSL2 Ubuntu sous Windows, ou Linux/macOS.
- Dans ce terminal : `aws` (AWS CLI v2), `curl`, `python3` et `docker compose`.
- Un **compte LocalStack** avec un jeton personnel. Le laboratoire a besoin de l’application des droits IAM et de CloudTrail : utilisez un essai **Ultimate** ou l’offre **Student**. Les offres Hobby et Base ne suffisent pas.

Le jeton reste dans un fichier `.env` local, ignoré par Git. Ne le publiez jamais.

## Rejouer le laboratoire

Toutes les commandes se lancent depuis le dossier `NovaCloud-EH/`.

### 1. Préparer le jeton

```bash
cp .env.example .env
nano .env          # remplacez REMPLACEZ_MOI par votre jeton LocalStack
bash scripts/00_verifier_prerequis.sh
```

Résultat attendu : des lignes `[OK]`, puis `PREREQUIS=OK`.

### 2. Démarrer LocalStack

```bash
bash scripts/01_demarrer_localstack.sh
```

Résultat attendu : `edition=pro`, `licence_active=True`, puis `LOCALSTACK=PRET`.

### 3. Construire NovaCloud

```bash
bash scripts/02_construire_novacloud.sh
bash scripts/03_verifier_exposition.sh
```

Résultat attendu : `CONSTRUCTION=REUSSIE`, puis `EXPOSITION=CONFORME`.  
Le script crée les buckets, les rôles, les politiques, les données factices et le faux fichier `.env` fuité. Les identifiants factices générés restent en local (mode 600).

### 4. Capturer la ligne de base

```bash
bash scripts/04_ligne_de_base.sh
```

Résultat attendu : environ **151 enregistrements** (150 événements de données, 1 événement de gestion), puis `VERIFICATION_LIGNE_DE_BASE=REUSSIE` et `LIGNE_DE_BASE=REUSSIE`.  
À ce stade : aucun `AssumeRole`, aucun `nova-dev-1`, aucun accès à `nova-private-data`.

### 5. Exécuter l’Attaque A (lecture seule)

```bash
bash scripts/05_attaque_a.sh
```

Résultat attendu : `Export CloudTrail (Attaque A) : 8 enregistrements (2 donnees, 6 gestion)`, puis `ATTAQUE_A=REUSSIE`.  
La chaîne d’identités est `nova-dev-1` → `nova-dev-role` → `nova-admin-role`, suivie de la lecture de `customers.csv`. Aucune politique, aucun bucket et aucun objet ne sont modifiés.

### 6. Vérifier tous les résultats

```bash
bash scripts/06_verifier_resultats.sh
```

Résultat attendu : 9 lignes `[OK]`, puis `VERIFICATION_GLOBALE=REUSSIE (9/9 controles)`.

Compter environ 5 à 8 minutes pour l’ensemble. Pour relancer une campagne propre :

```bash
bash scripts/99_arreter.sh --reinitialiser
```

Pour simplement arrêter LocalStack en gardant les résultats : `bash scripts/99_arreter.sh`.

## Lire les résultats

- `resultats/construction/` : résumé de construction, politiques, inventaire.
- `resultats/ligne-de-base/verification.json` : contrôle de la ligne de base.
- `resultats/attaque-a/` : preuves A1 à A8 et `attack-summary.json`.
- `resultats/forensic-exports/` : journaux CloudTrail exportés pour la ligne de base et pour l’attaque.
- `resultats/verification-globale.json` : contrôle final.

Exemple de lecture de l’attaque :

```bash
cat resultats/attaque-a/attack-summary.json
cat resultats/forensic-exports/attaque-a/summary.json
```

Le détail des contrôles et de leur interprétation est dans [`docs/verification.md`](docs/verification.md).

## Outils classiques et modèle local (optionnel)

Le rapport présente aussi des outils classiques (Prowler, PMapper, Cloudsplaining, ScoutSuite) et une comparaison avec un modèle local Ollama (`qwen2.5-coder:7b`, sur `127.0.0.1:11434`). Cette partie est documentée dans le rapport ; elle n’est pas nécessaire pour rejouer le laboratoire, et aucun service d’IA en ligne n’est utilisé.

## Contenu du dépôt

```text
NovaCloud-EH/
├── README.md
├── docker-compose.yml        # LocalStack 2026.11.2, port 4566 en boucle locale
├── .env.example              # modèle de fichier .env (sans jeton)
├── .gitignore
├── .gitattributes            # fins de ligne LF et fichiers binaires
├── config/
│   ├── buckets/              # politiques des buckets public et journaux
│   ├── iam/                  # politiques et relations de confiance
│   └── donnees-factices/     # données synthétiques du laboratoire
├── scripts/                  # étapes 00 à 06, arrêt 99, outils Python
├── docs/verification.md      # grille de lecture des preuves
└── rapport/                  # rapport PDF, soutenance PPTX et PDF, figures
```

Les fiches individuelles sont confidentielles et ne font pas partie de ce dépôt.

## Limites et cadre

- LocalStack est un émulateur : les constats valident le laboratoire, pas un compte AWS de production.
- LocalStack peut accepter une lecture S3 non signée sur un bucket privé ; les contrôles **signés** font foi. Ce comportement est signalé comme artefact A1.
- CloudTrail est émulé et ses journaux sont lus dans les objets livrés dans S3 ; l’API `lookup-events` peut omettre certains événements S3.
- Les horodatages, identifiants de requête et nombre d’objets journaux varient à chaque rejeu. La chaîne d’identités et les refus attendus, eux, ne changent pas.
- N’utilisez ce laboratoire que sur votre machine, avec un jeton LocalStack personnel et des données factices. Ne versionnez jamais `.env`, `scenario/` ni `resultats/`.
