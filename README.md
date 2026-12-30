# TELECOM DEFFENDER
GIS + Telecom + Cybersecurity — centre de contrôle temps réel. **Créé par Sabir MGALLES.**

## Lancer
1. Installer Node.js 18+ (https://nodejs.org)
2. Dans ce dossier :  `npm install`  puis  `npm start`
3. Ouvrir http://localhost:3000 → onglet INSCRIPTION. **Le premier compte créé est Administrateur.**

## Qualité
- `npm test` : 11 tests automatiques (authentification, rôles, injection SQL, ingestion, anomalies IA)
- CI GitHub Actions (`.github/workflows/ci.yml`), Docker (`Dockerfile`), déploiement Render (`render.yaml`)
- Documentation : `docs/CAHIER_DES_CHARGES.md`, `docs/ARCHITECTURE.md` (schémas Mermaid), `docs/SOUTENANCE.md`

## Déploiement en ligne
`docker build -t deffender . && docker run -p 3000:3000 -v deffender-data:/data -e COOKIE_SECURE=false deffender` — ou pousser sur GitHub et créer un service Render à partir de `render.yaml` (HTTPS automatique ; garder un disque persistant pour la base SQLite).

## Architecture
- **Backend** : Node.js + Express, SQLite (`data/deffender.db`), Socket.IO (temps réel)
- **Sécurité** : bcrypt (coût 12), JWT en cookie httpOnly + SameSite strict, rate-limit sur login/inscription, Helmet (CSP), requêtes SQL préparées, échappement XSS, rôles (admin / operator / viewer) vérifiés côté serveur
- **Frontend** : HTML/CSS/JS, Leaflet (carte réelle), canvas cinématique, WebSocket
- **Détection d'anomalies IA** : EWMA + z-score en flux sur trafic/latence/requêtes (`anomaly.js`), points d'entrée `/api/telemetry`
- **Score de risque** : moteur de règles transparent (vulnérabilités + statut + événements récents), calculé côté serveur

## Données réelles
Mode simulation actif par défaut (événements marqués `[SIM]`). Pour production : `SIMULATE=false npm start`, puis pousser vos événements :
```
curl -X POST http://localhost:3000/api/ingest -H "x-api-key: <clé affichée au démarrage>" \
  -H "Content-Type: application/json" -d '{"site_id":"BIZ-01","text":"Alerte SIEM","sev":"attack"}'
```
## Production
Derrière HTTPS : `COOKIE_SECURE=true`. Variables : `PORT`, `JWT_SECRET`, `INGEST_KEY`, `SIMULATE`.
