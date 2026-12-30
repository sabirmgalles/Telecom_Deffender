# Guide de soutenance (10–12 min)

## Plan
1. **Problème (1 min)** : outils séparés, pas de vue géographique ni de priorisation.
2. **Solution (1 min)** : une plateforme unique GIS + Télécom + Cybersécurité + IA.
3. **Architecture (2 min)** : schéma de `docs/ARCHITECTURE.md`, justification de chaque choix.
4. **Démo live (4 min)** — scénario ci-dessous.
5. **Sécurité et qualité (2 min)** : tableau des mesures, 11 tests, CI, Docker.
6. **Limites et perspectives (1 min).**

## Scénario de démo
1. Créer un compte → devient **Administrateur** (expliquer le 1er compte).
2. Ouvrir un 2e navigateur (navigation privée), créer un 2e compte → **Observateur** : montrer que « Isoler » est grisé.
3. Retour admin : *Utilisateurs* → passer le 2e compte **Opérateur** (rôle appliqué côté serveur).
4. Cliquer **Bizerte** : vulnérabilités critiques, historique, score de risque élevé.
5. Attendre/forcer une anomalie : `curl -X POST localhost:3000/api/telemetry -H "x-api-key: CLE" -H "Content-Type: application/json" -d '{"site_id":"TUN-01","traffic":3000,"latency":6,"reqs":9000}'` (2 fois) → flash rouge, événement « Anomalie IA », site passe *Under Attack*, courbe avec points rouges.
6. Dans le 2e navigateur (opérateur) : **Isoler** un site → le changement apparaît **instantanément chez l'admin** (temps réel).
7. Générer un rapport. Lancer `npm test` : 11 tests verts.

## Questions probables et réponses
- **Pourquoi pas de vrai modèle de machine learning ?** Contrainte temps réel, pas de jeu de données étiquetées ; l'EWMA+z-score est non supervisé, explicable et validé par test (<1 % de faux positifs). Perspective : Isolation Forest / LSTM sur données opérateur.
- **Les données sont-elles réelles ?** La simulation est signalée `[SIM]` et passe par **les mêmes fonctions** que les données réelles ; `/api/ingest` et `/api/telemetry` permettent de brancher un SIEM.
- **Pourquoi JWT en cookie ?** Protégé contre le vol par XSS, SameSite contre CSRF.
- **Que se passe-t-il à 10 000 sites ?** Passer à PostgreSQL, regrouper les marqueurs (clustering Leaflet), diffuser des deltas plutôt que l'état complet.
- **Comment sont protégés les mots de passe ?** bcrypt coût 12 (sel intégré), jamais stockés ni renvoyés.
- **Limites ?** Pas de MFA ni de réinitialisation de mot de passe par e-mail (prévus), score de risque à base de règles.
