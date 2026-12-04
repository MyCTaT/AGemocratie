# Publier les discussions modérées

Cette version ajoute les discussions aux sujets et des comptes modérateurs distincts. Elle conserve les comptes administrateurs, les codes, les votes, les horaires et les corrections d’affichage mobile existants.

## Avant la publication

Tester la copie locale et examiner le rapport d’audit privé. Valider les règles de modération, les personnes habilitées et le cadre de traitement des messages, notamment lorsqu’ils expriment des opinions politiques ou syndicales. Les tests techniques ne constituent pas une certification RGPD.

Ne transférer aucun `.env`, `.dev.vars`, fichier d’identifiants, base locale, dossier `.apercu_local`, `node_modules` ou compte de démonstration. La configuration Cloudflare de production et ses secrets existants sont conservés.

## Sauvegarder la base hors du dépôt

Depuis la racine du dépôt, dans PowerShell :

```powershell
$backupDir = Join-Path $env:LOCALAPPDATA 'AGemocratie\sauvegardes'
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$backupFile = Join-Path $backupDir ('avant-chat-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.sql')
npx --yes wrangler@4.169.1 d1 export agemocratie-db --remote --config cloudflare/wrangler.jsonc --output $backupFile
```

Si la sauvegarde échoue, arrêter la publication. Le fichier contient des données de production et doit rester privé.

## Appliquer uniquement la nouvelle migration

```powershell
npx --yes wrangler@4.169.1 d1 execute agemocratie-db --remote --config cloudflare/wrangler.jsonc --file cloudflare/migrations/011_chat_modere.sql
```

La migration est rejouable. Elle crée `moderateurs`, `chat_pseudos`, `chat_messages`, `chat_decisions`, leurs index et le contrôle de modification du journal. Elle ne reconstruit pas `administrateurs` et ne modifie aucun vote existant. Ne pas rejouer les anciennes migrations.

## Publier le code sur main

La branche préparée est `preparation-chat-modere`. Après validation de la sauvegarde et de la migration :

```powershell
git switch preparation-chat-modere
git fetch origin
git merge-base --is-ancestor origin/main HEAD
```

Si la dernière commande échoue, arrêter : il faut intégrer et retester les nouvelles modifications de `main`. Sinon :

```powershell
git push origin HEAD:main
```

Attendre la réussite du build Cloudflare, puis vérifier le site. Aucun nouveau secret Cloudflare n’est requis. Les secrets d’authentification des modérateurs sont dérivés à l’exécution, avec un domaine de signature distinct des sessions administrateur.

## Vérifier après publication

Se connecter avec le compte principal et ouvrir « Comptes modérateurs ». Créer les comptes réels ; les comptes locaux ne sont pas transférés. Leur connexion est `/moderation/login`, et leur journal commun est `/moderation`.

Avec un compte participant, ouvrir une AG puis « Discussion modérée » à côté d’un sujet. Vérifier qu’un envoi reste privé avant validation, qu’il apparaît avec « Inconnu + nombre » après validation, et qu’un autre modérateur peut consulter la décision et retirer le message avec un motif. Vérifier aussi qu’un modérateur ne peut pas ouvrir l’administration des AG.

La suppression automatique des AG trente jours après leur dernière fin prévue reste active. Elle supprime également leurs discussions et journaux. Le retrait d’un message masque sa publication ; il ne l’efface pas immédiatement de l’historique privé. Les demandes d’effacement doivent être traitées par le responsable du service.

## En cas de retour arrière

Les nouvelles tables peuvent rester présentes si l’ancien Worker doit être rétabli. Ne pas restaurer une vieille sauvegarde de la base sans examiner les votes et messages arrivés depuis cette sauvegarde. Un retour arrière du code n’exige pas de supprimer les données existantes.
