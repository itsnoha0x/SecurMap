# Politique de sécurité

## Principe : reconnaissance passive uniquement

SecurMap n'effectue **aucun test direct** sur les actifs surveillés : pas de scan de ports,
pas de récupération de bannières par connexion, pas de handshake TLS, pas de requête de
vérification, aucune exploitation. Seules des sources
tierces (Certificate Transparency, Shodan, Amass en mode passif, NVD) sont interrogées.

## Autorisation et attribution

- Les domaines fournis dans `authorized_domains` sont les cibles explicites de la découverte.
- La relation à une cible (`target_association`) ne prouve pas que l'organisation contrôle
  l'infrastructure.
- L'éligibilité à l'évaluation des vulnérabilités repose sur les résultats d'attribution :
  l'infrastructure tierce est exclue, un contrôle organisationnel explicitement approuvé
  peut être éligible, et les cas inconnus ou en attente nécessitent une revue.
- Les cibles de démonstration doivent être contrôlées par l'équipe ou couvertes par un programme
  dont l'autorisation a été vérifiée.

## Secrets

- Ne jamais committer de clé API (Shodan, NVD) ni de mot de passe (Neo4j).
- Le fichier `.env` est ignoré par Git ; seul `.env.example` (valeurs fictives) est versionné.
- Limiter les permissions et quotas des clés. Aucune donnée personnelle dans les fixtures et tests.
- Contrôles automatiques recommandés : Gitleaks, Bandit, pip-audit, Trivy.

## Signaler une vulnérabilité

Ouvrir une *issue* privée ou contacter directement les responsables du dépôt, sans publier
de détails exploitables avant correction.
