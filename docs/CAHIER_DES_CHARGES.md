# Cahier des charges — TELECOM DEFFENDER
*Projet réalisé par **Sabir MGALLES***

## 1. Contexte et problématique
Les opérateurs télécoms gèrent des centaines de sites (relais, nœuds, datacenters) répartis géographiquement, exposés à des cyberattaques (DDoS, injection, intrusion). Les outils existants (SIEM, NMS, cartes de couverture) sont séparés : l'opérateur ne voit pas **où** est l'attaque ni **quel site** est le plus à risque.
**Problématique :** comment fournir une vue unique, géographique et temps réel de la sécurité d'un réseau télécom, avec priorisation automatique des risques ?

## 2. Objectifs
1. Cartographier les sites et leur état (Secure / Suspicious / Under Attack / Offline).
2. Afficher par site : KPI, trafic, utilisateurs, vulnérabilités, historique d'attaques, score de risque.
3. Détecter automatiquement les comportements anormaux (IA statistique) sur la télémétrie.
4. Notifier en temps réel les opérateurs et tracer toute action (audit).
5. Contrôler l'accès par authentification et rôles.

## 3. Acteurs
| Acteur | Droits |
|---|---|
| Observateur (viewer) | Consultation, génération de rapport |
| Opérateur | + isoler / remettre en ligne un site |
| Administrateur | + ajouter/supprimer des sites, gérer les rôles |
| Système externe (SIEM/NMS) | Pousse événements et télémétrie via clé API |

## 4. Exigences fonctionnelles
- RF1 Inscription / connexion par e-mail et mot de passe ; RF2 gestion des rôles ; RF3 carte géographique interactive ;
- RF4 fiche détaillée d'un site ; RF5 isolation d'un site ; RF6 CRUD des sites (admin) ; RF7 flux d'événements temps réel ;
- RF8 détection d'anomalies sur trafic/latence/requêtes ; RF9 score de risque ; RF10 export de rapport ; RF11 API d'ingestion de données réelles.

## 5. Exigences non fonctionnelles
- **Sécurité** : hachage bcrypt, cookie httpOnly/SameSite, rate-limiting, CSP, requêtes préparées, contrôle des rôles côté serveur.
- **Performance** : mise à jour temps réel < 1 s (WebSocket). **Fiabilité** : persistance SQLite (WAL), healthcheck.
- **Qualité** : tests automatisés (11 tests), CI GitHub Actions. **Portabilité** : Docker. **Ergonomie** : interface sombre, responsive.

## 6. Périmètre et limites assumées
Mode simulation par défaut (événements marqués `[SIM]`) ; la production se branche via `/api/ingest` et `/api/telemetry`. Le score de risque est un moteur de règles ; la détection d'anomalies est statistique (non supervisée), sans apprentissage profond.

## 7. Planning type
Analyse (1 sem.) → Conception BD/API (1 sem.) → Backend + sécurité (2 sem.) → Frontend (2 sem.) → IA + tests (1 sem.) → Déploiement + rapport (1 sem.).
