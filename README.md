# Auto-Healing Infra Agent — Supervision et remédiation multi-infrastructures

Une plateforme de démonstration pour superviser une infrastructure hybride, corréler les incidents et proposer des remédiations gouvernées. Elle combine **FastAPI**, **WebSockets**, **Syslog UDP**, des agents spécialisés et **Azure AI Foundry Model Router**.

**[Découvrir la vitrine](http://127.0.0.1:8000/static/showcase.html)** · **[Ouvrir le tableau de bord](http://127.0.0.1:8000/)**

---

## 🏛️ Architecture Globale du Système

```mermaid
flowchart TD
    subgraph HYBRID_INFRA["Infrastructure Hybride Réelle supervisée"]
        PVE["Proxmox VE\nConnecteur API REST"]
        ESXI["VMware ESXi\nConnecteur SOAP pyVmomi"]
        ZYXEL["Pare-feu Zyxel\nSSH & réception Syslog UDP"]
        NAS["Stockage Synology\nAPI DSM & politiques de rétention"]
    end

    subgraph MULTI_AGENTS["Plateforme Multi-Agents Asynchrone (FastAPI & WebSockets)"]
        SUP["1. Agent Superviseur\nSupervision continue 30s & Récepteur Syslog UDP"]
        DIAG["2. Agent Diagnostiqueur\nRaisonnement ReAct & Root Cause Analysis"]
        HITL{"Gouvernance Human-in-the-Loop\nMode HITL ou Mode 100% Autonome"}
        EXEC["3. Agent Exécuteur\nOrchestration Multi-Connecteurs & IaC"]
    end

    subgraph COGNITIVE_BRAIN["Cerveau Cognitif : Azure AI Foundry Model Router (2025-11-18)"]
        ROUTER["Azure Model Router\nSélection dynamique du modèle"]
        RAG["Base de Connaissances (Runbooks RAG)\nProxmox | VMware ESXi | Zyxel ZySH | Synology NAS | Cascade"]
        MEM["Mémoire Épisodique (RETEX)\nPersistance data/incident_memory.json"]
        GUARDS["Garde-fous de Sécurité\nMicrosoft.DefaultV2 + InfraPolicy (FORBIDDEN_COMMAND_PATTERNS)"]
    end

    PVE <-->|Télémétrie REST & vzdump| SUP
    ESXI <-->|Inventaire VMFS & SOAP pyVmomi| SUP
    ZYXEL -->|Trames Syslog UDP port 1514| SUP
    NAS <-->|Métriques DSM FileStation & Quotas| SUP

    SUP -->|Incident Détecté & Logs bruts| DIAG
    DIAG <-->|Contexte + Runbook RAG + RETEX| ROUTER
    ROUTER <-->|Validation des actions sûres| GUARDS
    ROUTER <-->|Historique des résolutions| MEM
    ROUTER <-->|Directives techniques par domaine| RAG

    DIAG -->|Plan de Remédiation structuré JSON| HITL
    HITL -->|Validation HITL ou Auto Policy| EXEC

    EXEC -->|Actions de remédiation validées| PVE
    EXEC -->|Actions de remédiation validées| ESXI
    EXEC -->|Diagnostic réseau contrôlé| ZYXEL
    EXEC -->|Politique de rétention| NAS
    EXEC -->|Génération Snippets| IAC["Ansible Playbook YAML & PowerShell"]
    EXEC -->|Enregistrement RETEX| MEM
```

---

## 🔌 Les 4 Briques d'Infrastructure Réelles

| Brique | Protocole & Connecteur | Capacités & Garde-fous |
| :--- | :--- | :--- |
| **Proxmox VE** | REST API via `httpx` | Télémétrie, gestion des snapshots et tâches de sauvegarde; ressources protégées exclues des actions. |
| **VMware ESXi** | SOAP via `pyVmomi` | Inventaire et gestion ciblée des snapshots; les machines critiques sont exclues des remédiations. |
| **Réseau Zyxel** | SSH via Netmiko et Syslog UDP | Diagnostic limité aux commandes réseau autorisées; commandes système non prises en charge refusées. |
| **Stockage Synology** | API DSM FileStation | Politique de rétention configurable; les fichiers de disques virtuels sont exclus des suppressions. |

---

## 🧠 Cerveau Cognitif : RAG, Mémoire Épisodique & Garde-fous

L'Agent Diagnostiqueur repose sur le déploiement **Azure AI Foundry Model Router (`2025-11-18`)** couplé à trois mécanismes avancés :

1. **Base de Connaissances Embarquée (RAG Runbooks)** :
   - Sélection dynamique du Runbook technique selon l'incident (`PROXMOX`, `VMWARE`, `NETWORK`, `NAS`, ou `CROSS_DOMAIN_CASCADE`).
   - Injection automatique dans le prompt système des commandes validées, des endpoints d'API officiels et des règles d'exclusion.
2. **Mémoire Épisodique & RETEX (`data/incident_memory.json`)** :
   - Chaque intervention réussie est automatiquement enregistrée avec la cible, l'action exécutée, le modèle LLM routé, le MTTR et la leçon apprise.
   - Les cas similaires passés sont réinjectés dans le prompt pour affiner les décisions futures.
3. **Garde-fous de Sécurité (Guardrails `Microsoft.DefaultV2 + InfraPolicy`)** :
    - Des motifs stricts (`FORBIDDEN_COMMAND_PATTERNS`) bloquent les suppressions récursives dangereuses, la destruction de disques virtuels et les actions sur des ressources explicitement protégées.

---

## 🎭 Les 5 Scénarios de Démonstration

| # | Scénario | Déclencheur API | Description du Workflow Multi-Agents |
| :-: | :--- | :--- | :--- |
| **1** | **Proxmox VE (API)** | `POST /api/demo/trigger-incident` | Incident de capacité et échec d'une tâche de sauvegarde; le diagnostic distingue les ressources de test des ressources protégées. |
| **2** | **VMware ESXi (SOAP)** | `POST /api/demo/trigger-esxi` | Accumulation de snapshots; remédiation ciblée avec exclusion explicite des machines critiques. |
| **3** | **Réseau (Syslog & SSH)** | `POST /api/demo/trigger-syslog` | Événement réseau simulé, corrélé avec l'état du connecteur et un diagnostic contrôlé. |
| **4** | **Stockage Synology** | `POST /api/simulate/nas-incident` | Saturation de stockage; application d'une politique de rétention sans toucher aux disques virtuels. |
| **5** | **Corrélation multi-couches** | `POST /api/demo/trigger-cross-domain` | Incident distribué sur plusieurs domaines; résolution coordonnée et séquencée avec validation des garde-fous. |

---

## 📡 Liste Complète des Routes API (`app/main.py`)

| Méthode | Route | Nom Fonction | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | `serve_dashboard` | Dashboard Web interactif temps réel (HTML5, Tailwind CSS, Panneau d'observabilité 4 onglets). |
| `GET` | `/static/showcase.html` | Fichier statique | Présentation vitrine du projet. |
| `GET` | `/api/state` | `get_system_state` | État global du système : étape du workflow, télémétrie multi-environnements, incident actif, plan ReAct et dernier rapport MTTR. |
| `POST` | `/api/scan` | `scan_infrastructure` | Inspection manuelle immédiate de l'hôte Proxmox VE par l'Agent Superviseur. |
| `POST` | `/api/demo/trigger-incident` | `trigger_demo_incident` | Déclenche le scénario d'incident 1 (Proxmox VE API). |
| `POST` | `/api/demo/trigger-syslog` | `trigger_demo_syslog` | Déclenche le scénario d'incident 2 (Trame UDP Syslog Réseau Zyxel). |
| `POST` | `/api/demo/trigger-esxi` | `trigger_demo_esxi` | Déclenche le scénario d'incident 3 (VMware ESXi SOAP pyVmomi). |
| `POST` | `/api/simulate/nas-incident` | `simulate_nas_incident` | Déclenche le scénario d'incident 4 (Synology NAS Storage Layer). |
| `POST` | `/api/demo/trigger-cross-domain` | `trigger_demo_cross_domain` | Déclenche le scénario 5 (Corrélation Cross-Domaine Effet Domino Full-Stack). |
| `POST` | `/api/remediation/approve` | `approve_remediation` | Approbation Human-in-the-Loop (HITL) et déclenchement de l'Agent Exécuteur. |
| `POST` | `/api/remediation/reset` | `reset_workflow` | Annule le plan actif et réinitialise l'état de supervision (`IDLE`). |
| `POST` | `/api/settings` | `update_runtime_settings` | Mise à jour dynamique des paramètres (mode HITL/Auto, Dry-Run, Supervision continue 30s, mode Azure Router). |
| `GET` | `/api/connectivity/test` | `test_connectivity` | Test de connectivité en direct des 5 connecteurs (Proxmox, ESXi, Zyxel SSH, Synology NAS, Azure Model Router). |
| `GET` | `/api/foundry/context` | `get_foundry_context` | Expose les Runbooks RAG, les souvenirs d'incidents résolus (`incident_memory.json`) et les motifs interdits `FORBIDDEN_COMMAND_PATTERNS`. |
| `WS` | `/ws` | `websocket_endpoint` | Flux WebSocket bidirectionnel diffusant l'état et le flux d'événements des agents en temps réel. |

---

## 🚀 Déploiement & Démarrage

### Option 1 : Déploiement Conteneurisé via Docker Compose (Recommandé)

```bash
# 1. Cloner le dépôt et configurer les variables d'environnement
cp .env.example .env

# 2. Lancer la pile complète
docker compose up -d --build

# 3. Suivre les logs en direct
docker compose logs -f
```

Le service expose :
- **Port `8000/tcp`** : Dashboard Web FastAPI & WebSockets
- **Port `1514/udp`** : Récepteur Syslog UDP asynchrone pour le pare-feu Zyxel

### Option 2 : Lancement Local (PowerShell / Bash)

```powershell
# 1. Créer l'environnement virtuel et installer les dépendances
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Configurer le fichier .env avec vos accès réels
Copy-Item .env.example .env

# 3. Lancer le serveur uvicorn
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Accédez à :
- **Dashboard Web** : `http://127.0.0.1:8000`
- **Documentation OpenAPI (Swagger)** : `http://127.0.0.1:8000/docs`
