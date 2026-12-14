# ==============================================================================
# Dockerfile — Auto-Healing Infra Agent
# Architecture Multi-Agents (Proxmox VE, VMware ESXi, Zyxel, Synology NAS)
# Moteur Cognitif : Azure AI Foundry Model Router (2025-11-18)
# ==============================================================================

FROM python:3.12-slim

# Empêche la génération de bytecode .pyc et active le flushing direct des logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Installation des dépendances système légères requises (curl pour healthcheck)
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

# Copie et installation des dépendances Python
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copie de l'arborescence de l'application
COPY app/ ./app/
COPY automation/ ./automation/
COPY data/ ./data/

# Création du répertoire de persistance de la mémoire épisodique
RUN mkdir -p /app/data

# Ports exposés :
# - 8000/tcp : Serveur Web FastAPI, Dashboard HTML/Tailwind & WebSockets
# - 1514/udp : Récepteur UDP Syslog asynchrone (Pare-feu Zyxel USG FLEX 100)
EXPOSE 8000/tcp
EXPOSE 1514/udp

# Healthcheck de disponibilité de l'API
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/api/state || exit 1

# Lancement du serveur uvicorn sur toutes les interfaces IPv4
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
