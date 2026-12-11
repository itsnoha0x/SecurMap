# Contrats de données et décisions

Source de vérité : `backend/app/schemas/`. Version de tous les contrats : `schema_version = "1.0"`.

## Règles

- Un seul modèle par objet, importé par tous : pas de copie locale.
- `snake_case`, dates ISO 8601 UTC (`2026-11-27T10:00:00Z`), identifiants UUID.
- Champs inconnus refusés (`extra="forbid"`).
- Modifier un contrat : discussion + accord des 3 membres + PR relue, avant toute utilisation.
- Ajout d'un champ facultatif : compatible. Renommage, suppression ou changement de type
  d'un champ obligatoire : nouvelle version majeure documentée.

## Les objets

| Objet | Fichier | Produit par |
|---|---|---|
| Asset, AssetType | `asset.py` | Membre 1 |
| Observation | `observation.py` | Membre 1 |
| Scan | `scan.py` | Membre 2 (orchestration) |
| Finding, VulnerabilityInfo | `finding.py` | Membre 2 |
| ChangeEvent | `change_event.py` | Membre 2 |
| Alert | `alert.py` | Membre 2 |
| Target | `target.py` | requête `POST /targets` |
| Source | `common.py` | tous |
| Severity, FindingStatus, ScanStatus, AlertStatus, EventType | `enums.py` | tous |

Dates : `first_seen` / `last_seen` = vu par SecurMap ; `observed_at` = vu par la source ;
`collected_at` = récupéré par SecurMap. Ne jamais mettre `last_seen` à jour avec une donnée
source ancienne sans tenir compte de `observed_at`.

## Décisions prises (à relire en équipe)

1. **Observations avec les assets.** `discover()` renvoie assets **et** observations en un seul
   appel (un appel réseau par source et domaine autorisé). `collect_observations(assets, sources)` du cahier des
   charges n'est pas exposée séparément. Le Membre 2 consomme `DiscoveryResult.observations`.
2. **Relation nom -> IP.** Portée par l'observation `dns_record` (`data["resolves_to"]`).
   Le Membre 3 la transforme en relation `RESOLVES_TO` dans Neo4j.
3. **Technologies.** Observation `observation_type="technology"`, `data` :
   `product`, `version` (facultatif), `cpe` (facultatif), `port` (facultatif), `evidence`.
   Sans version, aucune recherche de CVE sur une version supposée.
4. **`confidence`.** Champ facultatif de l'observation (0 à 1) ; il n'est pas défini pour
   les observations Discovery, car aucune méthode calibrée n'existe. Les étapes
   d'enrichissement qui le renseignent utilisent encore des valeurs heuristiques, pas des
   probabilités.
5. **Target.** `Target` contient une liste non vide `authorized_domains`, fournie
   explicitement. Les noms découverts ne sont pas ajoutés automatiquement à cette liste.
6. **Source partielle.** Un scan est `partial` si une source échoue et qu'au moins une réussit ;
   `failed` si toutes échouent.
7. **Alert.** Doit référencer un `finding_id` ou un `event_id`.
8. **Target.** `organization_id` est attribué par le serveur ; le modèle de requête
   (sans `organization_id`) reste à définir par le Membre 3.

## Points encore ouverts (cahier des charges, section 12)

Authentification, canal de notification externe, politique d'absence et durée de conservation,
hébergement final, accès aux clés Shodan/NVD.
