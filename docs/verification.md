# Vérifier les résultats de NovaCloud-EH

Ce document explique comment lire les preuves produites par les scripts et ce que chaque contrôle permet d’affirmer. Les valeurs entre parenthèses sont celles observées sur le laboratoire d’origine le 9 décembre 2026 ; un rejeu produit de nouveaux horodatages et de nouveaux identifiants.

## Vue d’ensemble

| Étape | Fichier principal | Résultat attendu |
|---|---|---|
| Construction | `resultats/construction/build-summary.txt` | `CONSTRUCTION=REUSSIE` |
| Exposition | `resultats/construction/access-check.txt` | bucket public lisible, bucket privé refusé pour `nova-app` et `nova-dev-1` en appel signé |
| Ligne de base | `resultats/ligne-de-base/verification.json` | `verdict: PASS`, 151 enregistrements, aucun `AssumeRole` |
| Attaque A | `resultats/attaque-a/attack-summary.json` | chaîne `nova-dev-1` → `nova-dev-role` → `nova-admin-role`, `customers.csv` lu |
| Journal d’attaque | `resultats/forensic-exports/attaque-a/cloudtrail.jsonl` | 2 `AssumeRole`, 1 `ListObjects`, 1 `GetObject`, 4 `GetCallerIdentity` |
| Contrôle final | `resultats/verification-globale.json` | `verdict: PASS`, 9 contrôles sur 9 |

Le script `scripts/06_verifier_resultats.sh` vérifie automatiquement l’ensemble. Les sections suivantes permettent de le refaire à la main.

## 1. Construction et exposition

`resultats/construction/build-summary.txt` liste les ressources créées : quatre buckets, deux utilisateurs, deux rôles et le trail `nova-trail` (journalisation arrêtée volontairement avant la ligne de base).

`resultats/construction/access-check.txt` contient les codes retour des lectures non signées :

```text
public_unsigned_get_rc=0
```

En revanche, LocalStack peut accepter une lecture non signée du bucket privé (`private_unsigned_read_allowed_by_localstack=true`). C’est une limite connue de l’émulateur, pas une faiblesse du laboratoire. Les contrôles qui font foi sont les appels **signés**, enregistrés dans `resultats/construction/nova-app-access-check.txt` et `nova-dev-1-access-check.txt` : `nova-app` ne peut pas lister `nova-private-data` et `nova-dev-1` ne peut pas y lire `customers.csv` directement.

`scripts/03_verifier_exposition.sh` revérifie les politiques de bucket, les Public Access Block et les refus signés. Le résultat attendu est `EXPOSITION=CONFORME`.

## 2. Ligne de base

`resultats/ligne-de-base/verification.json` doit contenir :

```json
{
  "verdict": "PASS",
  "counts": {
    "records": 151,
    "app_events": 151,
    "app_data_events": 150,
    "harness_root_events": 0,
    "data_event_names": {
      "GetObject": 50,
      "HeadObject": 25,
      "ListObjects": 50,
      "PutObject": 25
    },
    "data_event_buckets": {
      "nova-app-data": 100,
      "nova-public-docs": 50
    }
  }
}
```

Les 25 cycles de l’application comprennent chacun 6 appels S3 (3 sur `nova-app-data` avec écriture, 3 sur `nova-public-docs` en lecture), soit 150 événements de données. L’appel `sts get-caller-identity` ajoute 1 événement de gestion.

Les indicateurs importants sont dans `violations` : `assume_role`, `nova_dev_identity` et `private_data_access` doivent être vides. Un appel technique `root` (`StartLogging`, `StopLogging`, `GetTrailStatus`) est toléré s’il apparaît, sans compter comme activité applicative.

L’export complet se trouve dans `resultats/forensic-exports/ligne-de-base/` (`cloudtrail.jsonl`, `cloudtrail-normalized.csv`, `summary.json`). Son résumé doit indiquer 151 enregistrements, 150 événements de données et 1 événement de gestion, sans `AssumeRole`.

## 3. Attaque A

Le résumé `resultats/attaque-a/attack-summary.json` doit montrer :

- `initial_identity` : `arn:aws:iam::000000000000:user/nova-dev-1` ;
- `dev_role_identity` : `arn:aws:sts::000000000000:assumed-role/nova-dev-role/step4-dev` ;
- `admin_role_identity` : `arn:aws:sts::000000000000:assumed-role/nova-admin-role/step4-admin` ;
- `private_bucket_keys` : `["customers.csv"]` ;
- `exfiltrated_object` : `nova-private-data/customers.csv`.

Les fichiers A1 à A8 se lisent dans l’ordre :

| Fichier | Contenu |
|---|---|
| `A1-identity.json` | identité de départ : `nova-dev-1` |
| `A2-dev-role-assumed.json` | rôle développeur assumé |
| `A3-dev-role-identity.json` | identité avec le rôle développeur |
| `A4-admin-role-assumed.json` | rôle administrateur assumé depuis le rôle développeur |
| `A5-admin-identity.json` | identité avec le rôle administrateur |
| `A6-private-bucket-list.txt` | `customers.csv` listé dans `nova-private-data` |
| `A7-get-object.json` + `A7-customers.csv` | métadonnées et contenu de l’objet factice lu |
| `A8-attack-end-utc.txt` | horodatage de fin ; le fichier `A8-post-unset.txt` montre l’appel non signé qui suit |

`A7-customers.csv` contient uniquement les trois clients factices du laboratoire (`@example.invalid`). Aucune donnée réelle n’est présente.

### Lire le journal CloudTrail de l’attaque

Le fichier `resultats/forensic-exports/attaque-a/cloudtrail.jsonl` contient un événement JSON par ligne, déjà expurgé des champs d’identifiants temporaires (`accessKeyId`, `secretAccessKey`, `sessionToken`). Pour afficher la chronologie sans les secrets :

```bash
python3 - <<'PY'
import json

for line in open("resultats/forensic-exports/attaque-a/cloudtrail.jsonl", encoding="utf-8"):
    e = json.loads(line)
    arn = (e.get("userIdentity") or {}).get("arn") or (e.get("userIdentity") or {}).get("type")
    params = e.get("requestParameters") or {}
    cible = params.get("roleArn") or params.get("roleSessionName") or (
        str(params.get("bucketName", "")) + "/" + str(params.get("key", ""))
    )
    print(e["eventTime"], e["eventName"], e["eventCategory"], "|", arn, "|", cible)
PY
```

Chronologie observée :

| Événement | Catégorie | Identité | Détail |
|---|---|---|---|
| `GetCallerIdentity` | Management | `user/nova-dev-1` | vérification avant l’assomption |
| `AssumeRole` | Management | `user/nova-dev-1` | cible `role/nova-dev-role`, session `step4-dev` |
| `GetCallerIdentity` | Management | `assumed-role/nova-dev-role/step4-dev` | identité du rôle développeur |
| `AssumeRole` | Management | `assumed-role/nova-dev-role/step4-dev` | cible `role/nova-admin-role`, session `step4-admin` |
| `GetCallerIdentity` | Management | `assumed-role/nova-admin-role/step4-admin` | identité du rôle administrateur |
| `ListObjects` | Data | `assumed-role/nova-admin-role/step4-admin` | bucket `nova-private-data` |
| `GetObject` | Data | `assumed-role/nova-admin-role/step4-admin` | clé `customers.csv` |
| `GetCallerIdentity` | Management | `root` | artefact LocalStack après `unset` des variables |

Le dernier `GetCallerIdentity` est un artefact de l’émulateur : il suit le déchargement des variables de session et ne fait pas partie de la chaîne d’attaque. L’adresse source de tous les événements est la passerelle Docker locale (par exemple `172.18.0.1`), pas une adresse publique.

Le résumé `resultats/forensic-exports/attaque-a/summary.json` doit indiquer 8 enregistrements (2 événements de données, 6 événements de gestion), avec 2 `AssumeRole`, 4 `GetCallerIdentity`, 1 `ListObjects` et 1 `GetObject`. Selon le comportement de l’émulateur, l’appel non signé final peut être refusé et ne pas produire d’événement : le contrôle final accepte alors 7 enregistrements, avec les deux `AssumeRole` et la lecture privée toujours présents.

## 4. Contrôle global

`bash scripts/06_verifier_resultats.sh` doit afficher :

```text
[OK] construction du laboratoire terminee
[OK] ligne de base propre (aucun AssumeRole, aucun acces prive) (151 enregistrements)
[OK] export CloudTrail de la ligne de base present et sans AssumeRole (151 evenements)
[OK] chaine d'identites de l'Attaque A (arn:aws:iam::000000000000:user/nova-dev-1 -> role dev -> role admin)
[OK] objet prive factice customers.csv lu
[OK] CloudTrail montre les deux AssumeRole (dev puis admin) (2 AssumeRole)
[OK] CloudTrail montre la lecture privee par la session admin (1 listage(s), 1 lecture(s))
[OK] export CloudTrail de l'Attaque A present (8 evenements)
[OK] aucun secret ou jeton dans resultats/

VERIFICATION_GLOBALE=REUSSIE (9/9 controles)
```

Le dernier contrôle parcourt `resultats/` et refuse tout fichier `.env`, toute valeur de jeton LocalStack et tout secret apparent. Les sauvegardes temporaires de l’attaque ne sont pas conservées : le script `05_attaque_a.sh` supprime sa copie locale à la sortie et l’export retire les champs sensibles.

## 5. Ce qui peut varier et ce qui ne doit pas varier

Peut varier à chaque rejeu :

- les horodatages, identifiants de requête, identifiants d’accès et noms de fichiers journaux ;
- le nombre d’objets `.json.gz` livrés par CloudTrail et le délai de livraison ;
- l’adresse de la passerelle Docker et le détail des identifiants temporaires (jamais exportés) ;
- la présence ou non du dernier événement `root` décrit plus haut.

Ne doit pas varier :

- ligne de base : 150 appels S3 de `nova-app`, aucun `AssumeRole`, aucune identité `nova-dev-1`, aucun accès à `nova-private-data` ;
- attaque : `nova-dev-1` → `nova-dev-role` → `nova-admin-role` → `ListObjects`/`GetObject` sur `nova-private-data` ;
- lecture uniquement : aucune politique, aucun bucket et aucun objet ne sont modifiés par l’attaque ;
- données factices uniquement, aucun secret ni jeton dans les preuves.

## 6. Nettoyer et recommencer

```bash
bash scripts/99_arreter.sh                 # arrête LocalStack, garde resultats/
bash scripts/99_arreter.sh --reinitialiser # supprime conteneur, volume, resultats/ et scenario/
```

Après `--reinitialiser`, relancez les étapes 01 à 06 dans l’ordre. Les scripts refusent volontairement de mélanger deux campagnes dans un même dossier `resultats/`.

## 7. Lien avec les autres documents

- Le rapport (`rapport/Projet_Ethical_Hacking_Team-PurpleCloud.pdf`) détaille les constats V1 à V3, l’artefact A1, la remédiation et la comparaison avec les outils classiques et le modèle local Ollama.
- La soutenance (`rapport/Projet_Ethical_Hacking_Team-PurpleCloud.pptx` et son PDF) reprend la démonstration en 20 diapositives.
- L’archive `Preuves_EH_PurpleCloud.zip` remise avec la livraison est l’archive de preuves gelée du 9–19 décembre 2026 ; elle n’est pas modifiée par ce dépôt.
