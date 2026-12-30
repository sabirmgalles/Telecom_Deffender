# Architecture et conception — TELECOM DEFFENDER

## 1. Vue d'ensemble
```mermaid
flowchart LR
  subgraph Client[Navigateur]
    UI[Frontend HTML/JS + Leaflet] <-->|WebSocket| WS
    UI -->|HTTPS REST + cookie JWT| API
  end
  subgraph Serveur[Node.js / Express]
    API[API REST + Auth + RBAC]
    WS[Socket.IO]
    RISK[Moteur de risque]
    AI[Détecteur d'anomalies EWMA+z-score]
    API --> RISK
    API --> AI
    AI --> WS
  end
  DB[(SQLite)]
  API <--> DB
  EXT[SIEM / NMS / scripts] -->|x-api-key| API
```

## 2. Modèle de données
```mermaid
erDiagram
  USERS { int id PK; text email UK; text hash; text role; int created }
  SITES { text id PK; text name; real lat; real lon; text status; text traffic; text users; text latency; text uptime }
  VULNS { int id PK; text site_id FK; text name; text cve; text sev }
  EVENTS { int id PK; text site_id FK; text text; text sev; int ts }
  METRICS { int id PK; text site_id FK; int ts; real traffic; real latency; real reqs; real z }
  SITES ||--o{ VULNS : possède
  SITES ||--o{ EVENTS : génère
  SITES ||--o{ METRICS : mesure
```

## 3. Cas d'utilisation
```mermaid
flowchart LR
  V((Observateur)) --> C1[Consulter la carte et les sites]
  V --> C2[Générer un rapport]
  O((Opérateur)) --> C3[Isoler / remettre en ligne]
  A((Administrateur)) --> C4[Gérer sites]
  A --> C5[Gérer rôles utilisateurs]
  S((SIEM/NMS)) --> C6[Envoyer événements et télémétrie]
  O -. hérite de .-> V
  A -. hérite de .-> O
```

## 4. Séquence : authentification
```mermaid
sequenceDiagram
  participant U as Utilisateur
  participant F as Frontend
  participant B as Backend
  participant D as SQLite
  U->>F: e-mail + mot de passe
  F->>B: POST /api/auth/login
  B->>D: SELECT user par e-mail
  B->>B: bcrypt.compare (temps constant)
  B-->>F: Set-Cookie JWT httpOnly + SameSite=Strict
  F->>B: WebSocket (cookie vérifié)
  B-->>F: état des sites en temps réel
```

## 5. Séquence : détection d'anomalie
```mermaid
sequenceDiagram
  participant S as Source (simulateur ou SIEM)
  participant B as Backend
  participant A as Détecteur
  participant C as Opérateurs connectés
  S->>B: télémétrie (trafic, latence, req/s)
  B->>A: update(site:métrique, valeur)
  A-->>B: z-score, anomalie confirmée (2 points)
  B->>B: événement + statut du site + score de risque
  B-->>C: WebSocket « event » + « sites » (flash rouge)
```

## 6. Algorithmes
**Détection d'anomalies (EWMA + z-score).** Pour chaque site et métrique : moyenne mobile exponentielle `μ ← μ + α(x−μ)` (α=0,15), variance exponentielle, `z = (x−μ)/σ` avec plancher σ ≥ 2 % de μ. Une anomalie est levée si |z| > 3,5 sur 2 points consécutifs (limite les faux positifs). Les points anormaux n'empoisonnent pas la référence ; après 20 points consécutifs la référence s'adapte (changement de régime). Test automatisé : < 1 % de faux positifs sur 2000 points de bruit.
**Score de risque (0–100).** Σ poids des vulnérabilités (critical 32, high 18, medium 8) + poids du statut (attack 40, suspicious 16, offline 10) + 5 × événements récents suspects + bonus d'anomalie IA (jusqu'à 25).

## 7. Sécurité (mesure → menace couverte)
| Mesure | Menace |
|---|---|
| bcrypt coût 12, message d'erreur identique, comparaison factice | vol de base, énumération de comptes, timing |
| Cookie httpOnly + SameSite=Strict | vol de session XSS, CSRF |
| Rate-limit (20 essais/15 min) | force brute |
| Requêtes SQL préparées | injection SQL (testée) |
| Échappement HTML côté client + CSP (Helmet) | XSS |
| RBAC vérifié côté serveur | élévation de privilèges (testée) |
| Clé API comparée en temps constant | accès non autorisé à l'ingestion |

## 8. Choix techniques justifiés
- **Node/Express** : API rapide, même langage front/back, écosystème Socket.IO. **SQLite** : zéro administration, transactions ACID, suffisant pour la charge visée (migration PostgreSQL possible, schéma standard).
- **JWT en cookie httpOnly** plutôt que localStorage : inaccessible au JavaScript, donc résistant au XSS.
- **EWMA + z-score** plutôt qu'un réseau de neurones : temps réel, sans jeu de données d'entraînement, explicable, testable.

## 9. API
| Méthode | Route | Rôle |
|---|---|---|
| POST | /api/auth/register, /login, /logout | public |
| GET | /api/me, /api/sites, /api/sites/:id/metrics | viewer |
| POST | /api/sites/:id/isolate | operator |
| POST/DELETE | /api/sites, /api/sites/:id | admin |
| GET/PATCH | /api/users, /api/users/:id/role | admin |
| POST | /api/ingest, /api/telemetry | clé API |
