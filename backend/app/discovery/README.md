# Module Discovery (Membre 1)

Découverte **passive** des actifs externes d'une organisation. Aucune connexion
directe à la cible : seules des sources tierces sont interrogées.

## Interface publique

```python
from app.discovery.service import discover, discover_assets

result = discover(target, ["crt_sh", "shodan"], scan_id)
result.assets            # list[Asset], fusionnés et dédupliqués
result.observations      # list[Observation], avec provenance
result.sources_failed    # {"shodan@example.com": "clé API Shodan invalide"}
result.status            # "completed" | "partial" | "failed"
```

`discover_assets(target, sources)` renvoie uniquement la liste d'assets.

`Target` est défini dans `app.schemas.target` et contient `target_id`,
`organization_id`, `name` et `authorized_domains`. La liste non vide
`authorized_domains` est fournie explicitement. Chaque source passive est appelée
une fois par domaine autorisé ; les états de source identifient l'exécution sous la
forme `source@domaine`. Les noms découverts restent des résultats, ils n'ajoutent
pas de domaines autorisés.

## Sources supportées

| Source | Fournit | Clé API |
|---|---|---|
| `crt_sh` | sous-domaines issus des certificats (Certificate Transparency) | non |
| `shodan` | enregistrements DNS A/AAAA, IP associées, ports signalés | oui |

## Variables d'environnement

| Variable | Rôle |
|---|---|
| `SHODAN_API_KEY` | clé API Shodan. Sans elle, la source `shodan` échoue proprement. |

Le connecteur charge automatiquement le fichier `.env` trouvé depuis le projet. Ajoutez
une ligne `SHODAN_API_KEY=votre_cle` (sans préfixe `export`) ou définissez la variable
dans l'environnement du processus. Une variable déjà définie dans l'environnement est
prioritaire. Ne jamais committer de clé ; `.env` est ignoré par Git.

## Limites connues

- Les observations Discovery n'attribuent pas de `confidence` : SecurMap n'a pas de
  méthode calibrée pour produire cette mesure.
- Les données publiques ne garantissent ni fraîcheur ni exhaustivité.
- Une absence dans une source n'est jamais une preuve de disparition (relève du Membre 2).
- Shodan : l'accès à l'API DNS dépend du plan du compte.
- Amass passif : non implémenté.

## Sources passives : ce que chacune apporte et ses limites

> Les capacités des fournisseurs dépendent de leur plan, de leurs quotas et de leurs
> conditions d'utilisation. Elles sont à revérifier au moment du développement.

| Donnée recherchée | crt.sh | Shodan | Amass passif |
|---|---|---|---|
| Sous-domaines | oui (noms des certificats) | oui (DNS) | oui (agrège plusieurs sources) |
| Adresses IP associées | non | oui | selon les sources |
| Certificats (émetteur, dates) | oui | non | non |
| Services / ports exposés | non | ports signalés | non |
| Technologies et versions | non | via les bannières (hors endpoint DNS) | non |
| Netblock / ASN / organisation réseau | non | DNS/IP et ports signalés | netblock, ASN et organisation associés à certaines IP |

### Limites générales

- **Fraîcheur** : une donnée publique peut dater de plusieurs mois. On conserve donc
  toujours `observed_at` (date de la source) et `collected_at` (date de collecte).
- **Exhaustivité** : aucune source ne garantit de tout voir. L'absence dans une source
  ne prouve pas qu'un asset a disparu.
- **Noms de certificats** : un certificat peut citer un nom qui ne pointe plus vers rien,
  ou un wildcard (`*.example.com`) qui ne dit rien des sous-domaines réels.
- **Technologies et versions** : ces champs sont souvent absents. Quand ils existent, ils
  viennent de bannières déjà collectées par la source et peuvent être périmés.
  Toute corrélation CVE faite dessus reste `potential` ou `unverified`.
- **Attribution réseau** : les informations ASN et organisation décrivent le réseau
  rapporté par la source ; elles ne prouvent pas la propriété de l'actif par le client.
- **Quotas et conditions d'utilisation** : chaque connecteur applique timeout et retries
  limités, et doit respecter les règles du fournisseur.

### Proposition de contrat pour les technologies (à valider avec le Membre 2)

Quand une source fournit un produit et une version, l'observation attendue est :

```json
{
  "observation_type": "technology",
  "data": {
    "product": "nginx",
    "version": "1.18.0",
    "cpe": "cpe:2.3:a:f5:nginx:1.18.0",
    "port": 443,
    "evidence": "bannière signalée par la source"
  }
}
```

`version` et `cpe` sont facultatifs. Si la version est absente, le Membre 2 ne doit pas
chercher de CVE sur une version supposée.

## Tests

```bash
cd backend
python -m pytest -v
```
Les tests n'utilisent aucun réseau (réponses simulées).
