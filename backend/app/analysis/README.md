# Module Analysis (Membre 2)

Corrélation CVE, comparaison d'états, alertes. Voir `docs/architecture.md` et `docs/data-contract.md`.

À produire : `enrich_assets`, `correlate_vulnerabilities` (-> `Finding`), `compare_snapshots`
(-> `ChangeEvent`), `generate_alerts` (-> `Alert`). Entrée principale : `DiscoveryResult` du module discovery.
Une CVE issue d'une source passive reste `potential` ou `unverified`.
