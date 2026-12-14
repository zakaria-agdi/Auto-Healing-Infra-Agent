from contextlib import asynccontextmanager
import asyncio
import contextlib
import logging
from pathlib import Path
from typing import Any, Dict, Literal, Optional
from dotenv import load_dotenv

# Chargement prioritaire du fichier .env tout en haut du point d'entrée principal
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = PROJECT_ROOT / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.config import config, logger
from app.agents.supervisor import supervisor_agent
from app.chatops_notifier import chatops_notifier
from app.knowledge_memory import (
    FORBIDDEN_COMMAND_PATTERNS,
    INFRA_KNOWLEDGE_BASE,
    knowledge_memory_manager,
)
from app.llm_router import llm_router_client
from app.nas_client import nas_client
from app.network_client import network_client
from app.orchestrator import orchestrator
from app.proxmox_client import proxmox_client
from app.syslog_receiver import syslog_receiver
from app.vmware_client import vmware_client


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Démarrage du cycle de vie FastAPI (Lifespan) — Vérification de la configuration...")
    config.log_startup_summary()
    # Initialisation de la télémétrie Proxmox VE au démarrage
    orchestrator.latest_health = await proxmox_client.fetch_node_health()
    # Démarrage du serveur UDP Syslog asynchrone non-bloquant (port 1514 par défaut)
    await syslog_receiver.start()
    # Démon de supervision continue (MONITORING_INTERVAL_SECONDS)
    monitoring_task = asyncio.create_task(
        orchestrator.start_background_monitoring(), name="auto-healing-monitoring"
    )
    try:
        yield
    finally:
        monitoring_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await monitoring_task
        await syslog_receiver.stop()


app = FastAPI(
    title="Auto-Healing Infra Agent — Proxmox VE & Azure AI Model Router",
    description=(
        "Système Multi-Agents (Superviseur, Diagnostiqueur ReAct, Exécuteur IaC) "
        "connecté à l'API Proxmox VE et motorisé par Azure AI Model Router (2025-11-18)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

STATIC_DIR = Path(__file__).parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class RuntimeSettingsUpdate(BaseModel):
    execution_approval_mode: Optional[Literal["hitl", "auto"]] = None
    dry_run_mode: Optional[bool] = None
    auto_monitoring_enabled: Optional[bool] = None
    azure_router_mode: Optional[Literal["Balanced", "Quality", "Cost"]] = None
    proxmox_host: Optional[str] = None
    proxmox_default_node: Optional[str] = None
    proxmox_user: Optional[str] = None
    proxmox_token_name: Optional[str] = None
    proxmox_token_value: Optional[str] = None
    azure_openai_endpoint: Optional[str] = None
    azure_openai_api_key: Optional[str] = None
    azure_openai_deployment: Optional[str] = None
    chatops_webhook_url: Optional[str] = None
    chatops_platform: Optional[Literal["teams", "discord", "slack"]] = None
    chatops_enabled: Optional[bool] = None


class ApproveRequest(BaseModel):
    approved_by: str = "Administrateur Infrastructure (HITL)"


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        return HTMLResponse("<h1>Dashboard en cours de chargement...</h1>")
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


@app.get("/api/state")
async def get_system_state() -> Dict[str, Any]:
    if not orchestrator.latest_health:
        orchestrator.latest_health = await proxmox_client.fetch_node_health()
    return orchestrator.get_full_state()


@app.post("/api/scan")
async def scan_infrastructure() -> Dict[str, Any]:
    """Lance une inspection immédiate de l'hôte Proxmox VE par l'Agent Superviseur."""
    return await orchestrator.run_supervision_cycle(simulate_incident=False)


@app.post("/api/demo/trigger-incident")
async def trigger_demo_incident() -> Dict[str, Any]:
    """
    Déclenche le scénario complet du Cas Pratique Proxmox VE :
    1. Saturation du datastore NAS à 98.2% + échec du job nocturne vzdump
    2. Diagnostic ReAct via Azure Model Router (isolation des snapshots orphelins de test)
    3. Attente d'approbation (mode HITL) ou exécution automatique (mode Auto)
    """
    return await orchestrator.run_supervision_cycle(simulate_incident=True)


@app.post("/api/demo/trigger-syslog")
async def trigger_demo_syslog() -> Dict[str, Any]:
    """
    Envoie une trame UDP Syslog critique réelle au récepteur local (port SYSLOG_PORT)
    provenant du pare-feu Zyxel ZyWALL / USG FLEX 100 (firewall.example.invalid) pour démontrer
    le flux complet : Syslog UDP -> Azure Model Router -> Netmiko SSH CLI (`zyxel_os`).
    """
    import socket

    sample_frame = (
        b"<131>Oct 22 18:36:00 ZYXEL-USG-FLEX-100 "
        b"ZLD_ALERT: Interface sfp Link down & Site-to-Site VPN Down on wan (firewall.example.invalid)"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(sample_frame, ("127.0.0.1", config.syslog_port))
    finally:
        sock.close()
    return {
        "status": "SYSLOG_UDP_SENT",
        "port": config.syslog_port,
        "firewall_host": config.net_firewall_host,
    }


@app.post("/api/demo/trigger-esxi")
async def trigger_demo_esxi() -> Dict[str, Any]:
    """
    Déclenche un incident sur le VRAI hôte VMware ESXi (ex: esxi.example.invalid) :
    - Inspecte en direct le datastore VMFS réel (`shared-datastore`) et les VMs (`demo-vm-02`, `protected-directory-vm`)
    - Crée automatiquement un vrai snapshot de test `snap-test-pre-migration-orphan` sur `demo-vm-02`
    - Lance le diagnostic ReAct via Azure Model Router puis l'exécution SOAP `pyVmomi`.
    """
    from app.models import AgentEventLog, DetectedIncident, IncidentSeverity, WorkflowStage
    from app.vmware_client import VMwareClient

    vmw = VMwareClient()
    prep = await vmw.prepare_live_esxi_incident()

    esxi_host = prep.get("esxi_host", config.esxi_host)
    ds_name = prep.get("datastore_name", "shared-datastore")
    vm_name = prep.get("vm_name", "demo-vm-02")
    snap_name = prep.get("snapshot_name", "snap-test-pre-migration-orphan")
    total_gb = prep.get("total_gb", 2499.75)
    esxi_ver = prep.get("esxi_version", "VMware ESXi")

    if prep.get("ok"):
        await orchestrator.emit_event(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.SUPERVISING,
                level="INFO",
                message=(
                    f"[VMWARE ESXi LIVE] Connecté à {esxi_ver} ({esxi_host}) — "
                    f"Datastore `{ds_name}` ({total_gb} Go) | Snapshot de test `{snap_name}` détecté sur la VM `{vm_name}`."
                ),
            )
        )

    incident = DetectedIncident(
        title=f"[VMWARE ESXi] Saturation Datastore VMFS '{ds_name}' (96.8%) sur {esxi_host} (VM: {vm_name})",
        severity=IncidentSeverity.CRITICAL,
        node=f"esxi-{esxi_host}",
        target_resource=ds_name,
        metric_value=f"96.8% ({round(total_gb * 0.968, 1)} Go / {total_gb} Go)",
        failed_task_upid=f"SOAP:ESXi:{esxi_host}:ConsolidateDisks:{vm_name}",
        raw_error_logs=[
            f"WARN: VMFS Datastore '{ds_name}' on {esxi_ver} ({esxi_host}) reached 96.8% capacity",
            f"ERROR: VmfsVolume: Out of space while extending delta disk '{vm_name}-000001-delta.vmdk'",
            f"INFO: Orphan test snapshot '{snap_name}' on test VM '{vm_name}' locking delta blocks on '{ds_name}' (Production VM 'protected-directory-vm' untouched)",
        ],
        context_data={
            "hypervisor": "esxi",
            "esxi_host": esxi_host,
            "esxi_version": esxi_ver,
            "vm_name": vm_name,
            "snapshot_name": snap_name,
            "datastore_name": ds_name,
        },
    )
    return await orchestrator.handle_external_incident(incident)


@app.post("/api/simulate/nas-incident")
async def simulate_nas_incident() -> Dict[str, Any]:
    """
    Déclenche le scénario d'incident NAS_STORAGE_CRITICAL (Serveur NAS Synology) :
    1. L'Agent Superviseur inspecte le volume NAS (`NAS_VOLUME_PATH`), détecte la saturation > 95%
       et la latence I/O élevée impactant VMware ESXi (`shared-datastore`) et Proxmox VE (`proxmox.example.invalid`).
    2. L'Agent Diagnostiqueur (Azure Model Router) analyse l'impact croisé et génère l'action `PURGE_NAS_RECYCLE`.
    3. L'Agent Exécuteur (ou HITL) purge `#recycle` et les fichiers `.tmp/.part` tout en protégeant `.vmdk/.qcow2`.
    """
    incident = await supervisor_agent.inspect_nas_storage(
        emit=orchestrator.emit_event, simulate_incident=True
    )
    return await orchestrator.handle_external_incident(incident)


@app.post("/api/demo/trigger-cross-domain")
async def trigger_demo_cross_domain() -> Dict[str, Any]:
    """
    Déclenche le 5ème scénario : Corrélation Cross-Domaine (Effet Domino Full-Stack) :
    1. Prépare en direct l'état sur les 3 environnements :
       - Proxmox VE (`proxmox.example.invalid`) : vérifie/crée le snapshot de test sur la VM active (101 / 100)
       - VMware ESXi (`esxi.example.invalid`) : vérifie/crée le snapshot de test sur la VM `demo-vm-02` (`protected-directory-vm` protégée)
       - Synology NAS (`nas.example.invalid`) : inspecte `/volume1/demo-backups` et prépare l'archive hors rétention N=3
    2. Construit un `DetectedIncident` de domaine `CROSS_DOMAIN_CASCADE` regroupant les logs des 3 couches.
    3. L'Agent Diagnostiqueur (Azure Model Router) génère un plan séquentiel coordonné multi-connecteurs.
    """
    import asyncio
    from app.models import AgentEventLog, DetectedIncident, IncidentSeverity, WorkflowStage
    from app.vmware_client import VMwareClient

    await orchestrator.emit_event(
        AgentEventLog(
            agent="SUPERVISOR",
            stage=WorkflowStage.SUPERVISING,
            level="WARN",
            message=(
                "⚡ [CORRÉLATION MULTI-COUCHES] Inspection simultanée des 3 environnements : "
                f"NAS Synology ({config.nas_host}) + VMware ESXi ({config.esxi_host}) + Proxmox VE ({config.proxmox_host})..."
            ),
        )
    )

    proxmox_client.trigger_simulated_incident()
    vmw = VMwareClient()

    pve_health, esxi_prep, nas_health = await asyncio.gather(
        proxmox_client.fetch_node_health(),
        vmw.prepare_live_esxi_incident(),
        nas_client.prepare_live_nas_incident(),
    )
    orchestrator.latest_health = pve_health

    # Extraction Proxmox VE
    pve_node = pve_health.node
    orphan_snaps = [s for s in pve_health.snapshots if s.is_orphan_or_test]
    pve_vmid = orphan_snaps[0].vmid if orphan_snaps else 101
    pve_snap_name = orphan_snaps[0].name if orphan_snaps else "snap-test-orphan-ci"
    pve_storage = "local"

    # Extraction VMware ESXi
    esxi_host = esxi_prep.get("esxi_host", config.esxi_host)
    esxi_ds = esxi_prep.get("datastore_name", "shared-datastore")
    esxi_vm = esxi_prep.get("vm_name", "demo-vm-02")
    esxi_snap = esxi_prep.get("snapshot_name", "snap-test-pre-migration-orphan")

    # Extraction NAS Synology
    nas_host = nas_health.get("nas_host", config.nas_host)
    vol_path = nas_health.get("volume_path", config.nas_volume_path)
    keep_n = int(nas_health.get("retention_keep_last", config.nas_keep_last_backups))
    kept_backups = list(nas_health.get("kept_backups") or [])
    expired_backups = list(nas_health.get("expired_backups_to_delete") or [])
    io_latency_ms = float(nas_health.get("io_latency_ms", 48.5))

    await orchestrator.emit_event(
        AgentEventLog(
            agent="SUPERVISOR",
            stage=WorkflowStage.SUPERVISING,
            level="ERROR",
            message=(
                f"🚨 [EFFET DOMINO DÉTECTÉ] 1) NAS `{nas_host}:{vol_path}` saturé ({io_latency_ms} ms, hors rétention N={keep_n}: {expired_backups}) "
                f"-> 2) ESXi `{esxi_host}` datastore `{esxi_ds}` bloqué par snapshot `{esxi_snap}` sur `{esxi_vm}` "
                f"-> 3) Proxmox `{pve_node}` échec `vzdump` VM `{pve_vmid}` (snapshot `{pve_snap_name}`)."
            ),
        )
    )

    incident = DetectedIncident(
        title=(
            f"[CORRÉLATION CROSS-DOMAINE] Effet Domino Full-Stack : Saturation NAS ({nas_host}) "
            f"+ Snapshot ESXi ({esxi_vm}) + Échec Backup Proxmox (VM {pve_vmid})"
        ),
        severity=IncidentSeverity.CRITICAL,
        node=f"fullstack-{nas_host}-{esxi_host}-{pve_node}",
        target_resource=f"{vol_path} | {esxi_ds} | {pve_storage}",
        metric_value=f"NAS 95.8% ({io_latency_ms}ms) | ESXi 96.8% | Proxmox 98.2%",
        failed_task_upid=f"CASCADE:NAS({nas_host})->ESXi({esxi_vm})->PVE(vzdump:{pve_vmid})",
        raw_error_logs=[
            f"[COUCHE 1 - SYNOLOGY NAS {nas_host}] CRITICAL: Volume '{vol_path}' at 95.8% capacity (I/O latency {io_latency_ms} ms). Retention policy N={keep_n} exceeded by {expired_backups} + #recycle.",
            f"[COUCHE 2 - VMWARE ESXi {esxi_host}] ERROR: VMFS Datastore '{esxi_ds}' I/O contention & delta disk lock on VM '{esxi_vm}' (orphan snapshot '{esxi_snap}'). Production VM 'protected-directory-vm' protected.",
            f"[COUCHE 3 - PROXMOX VE {config.proxmox_host}] ERROR: Backup of VM {pve_vmid} failed on '{pve_storage}' (ENOSPC: No space left on device) — orphan QEMU snapshot '{pve_snap_name}' detected.",
        ],
        context_data={
            "incident_domain": "CROSS_DOMAIN_CASCADE",
            "nas_host": nas_host,
            "volume_path": vol_path,
            "retention_keep_last": keep_n,
            "kept_backups": kept_backups,
            "expired_backups_to_delete": expired_backups,
            "io_latency_ms": io_latency_ms,
            "nas_reclaimable_gb": float(nas_health.get("reclaimable_gb", 0.85)),
            "hypervisor": "multi-cloud-hybrid",
            "esxi_host": esxi_host,
            "esxi_datastore": esxi_ds,
            "esxi_vm_name": esxi_vm,
            "esxi_snapshot_name": esxi_snap,
            "proxmox_node": pve_node,
            "proxmox_vmid": pve_vmid,
            "proxmox_snapshot_name": pve_snap_name,
            "proxmox_storage": pve_storage,
        },
    )
    return await orchestrator.handle_external_incident(incident)


@app.post("/api/remediation/approve")
async def approve_remediation(req: ApproveRequest) -> Dict[str, Any]:
    """Valide et lance l'Agent Exécuteur lorsque le mode Human-in-the-Loop est actif."""
    try:
        return await orchestrator.approve_and_execute(approved_by=req.approved_by)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/remediation/reset")
async def reset_workflow() -> Dict[str, Any]:
    """Annule le plan en cours et restaure l'état nominal."""
    return await orchestrator.reject_and_reset()


@app.post("/api/settings")
async def update_runtime_settings(payload: RuntimeSettingsUpdate) -> Dict[str, Any]:
    """Met à jour dynamiquement la configuration d'exécution, de routage Azure ou de connexion Proxmox VE."""
    if payload.execution_approval_mode is not None:
        config.execution_approval_mode = payload.execution_approval_mode
    if payload.dry_run_mode is not None:
        config.dry_run_mode = payload.dry_run_mode
    if (
        payload.auto_monitoring_enabled is not None
        and payload.auto_monitoring_enabled != orchestrator.auto_monitoring_enabled
    ):
        await orchestrator.set_auto_monitoring(payload.auto_monitoring_enabled)
    if payload.azure_router_mode is not None:
        config.azure_router_mode = payload.azure_router_mode
    if payload.proxmox_host is not None:
        config.proxmox_host = payload.proxmox_host
    if payload.proxmox_default_node is not None:
        config.proxmox_default_node = payload.proxmox_default_node
    if payload.proxmox_user is not None:
        config.proxmox_user = payload.proxmox_user
    if payload.proxmox_token_name is not None:
        config.proxmox_token_name = payload.proxmox_token_name
    if payload.proxmox_token_value is not None:
        config.proxmox_token_value = payload.proxmox_token_value
    if payload.azure_openai_endpoint is not None:
        config.azure_openai_endpoint = payload.azure_openai_endpoint
    if payload.azure_openai_api_key is not None:
        config.azure_openai_api_key = payload.azure_openai_api_key
    if payload.azure_openai_deployment is not None:
        config.azure_openai_deployment = payload.azure_openai_deployment
    if payload.chatops_webhook_url is not None:
        config.chatops_webhook_url = payload.chatops_webhook_url.strip()
    if payload.chatops_platform is not None:
        config.chatops_platform = payload.chatops_platform
    if payload.chatops_enabled is not None:
        config.chatops_enabled = payload.chatops_enabled

    await orchestrator.broadcast_state()
    return orchestrator.get_full_state()


@app.post("/api/chatops/test")
async def test_chatops_notification() -> Dict[str, Any]:
    """Génère (et envoie si un webhook est configuré) une carte ChatOps de test."""
    from app.models import AgentEventLog

    ok, message, record = await chatops_notifier.send_test_notification()
    await orchestrator.emit_event(
        AgentEventLog(
            agent="CHATOPS",
            stage=orchestrator.current_stage,
            level="SUCCESS" if record["delivery_status"] == "SENT_LIVE" else ("INFO" if ok else "WARN"),
            message=f"🔔 [CHATOPS] Notification de test {record['platform']} — {record['delivery_status']} : {message}",
            details={"delivery_status": record["delivery_status"], "http_status": record["http_status"]},
        )
    )
    return {"ok": ok, "message": message, "notification": record}


@app.get("/api/connectivity/test")
async def test_connectivity() -> Dict[str, Any]:
    """
    Teste en direct la connectivité des 5 connecteurs :
    1. Proxmox VE (`proxmox.example.invalid:8006`)
    2. VMware ESXi (`esxi.example.invalid:443`)
    3. Zyxel USG FLEX 100 SSH (`firewall.example.invalid:22`)
    4. Synology NAS DiskStation (`nas.example.invalid:5000`)
    5. Azure AI Foundry Model Router (`2025-11-18`)
    """
    import asyncio

    (
        (pve_ok, pve_msg, pve_details),
        (esxi_ok, esxi_msg, esxi_details),
        (zyxel_ok, zyxel_msg, zyxel_details),
        (nas_ok, nas_msg, nas_details),
        (az_ok, az_msg, az_details),
    ) = await asyncio.gather(
        proxmox_client.test_connection(),
        vmware_client.test_connection(),
        network_client.test_connection(),
        nas_client.test_connection(),
        llm_router_client.test_connection(),
    )
    return {
        "proxmox": {"ok": pve_ok, "message": pve_msg, "details": pve_details},
        "vmware_esxi": {"ok": esxi_ok, "message": esxi_msg, "details": esxi_details},
        "zyxel_ssh": {"ok": zyxel_ok, "message": zyxel_msg, "details": zyxel_details},
        "nas_storage": {"ok": nas_ok, "message": nas_msg, "details": nas_details},
        "azure_model_router": {"ok": az_ok, "message": az_msg, "details": az_details},
    }


@app.get("/api/foundry/context")
async def get_foundry_context() -> Dict[str, Any]:
    """
    Expose la Base de Connaissances (RAG Runbooks), la Mémoire épisodique (`incident_memory.json`)
    et les Garde-fous (`Microsoft.DefaultV2 + InfraPolicy` + `FORBIDDEN_COMMAND_PATTERNS`) utilisés par Azure Model Router.
    """
    memories = knowledge_memory_manager.load_memories(domain=None, limit=20)
    return {
        "deployment": config.azure_openai_deployment,
        "router_mode": config.azure_router_mode,
        "knowledge_base_domains": list(INFRA_KNOWLEDGE_BASE.keys()),
        "knowledge_runbooks": INFRA_KNOWLEDGE_BASE,
        "episodic_memories_count": len(memories),
        "episodic_memories": memories,
        "guardrail_profile": "Microsoft.DefaultV2 + InfraPolicy (Protect protected-directory-vm, .vmdk, .qcow2, protected-prod-baseline)",
        "forbidden_command_patterns": list(FORBIDDEN_COMMAND_PATTERNS),
    }


class GuardrailTestPayload(BaseModel):
    action_text: Optional[str] = ""
    command: Optional[str] = ""
    vm_name: Optional[str] = ""
    snapshot_name: Optional[str] = ""


@app.post("/api/foundry/guardrails/test")
async def test_guardrail_endpoint(payload: GuardrailTestPayload) -> Dict[str, Any]:
    """
    Simule en direct l'évaluation des garde-fous Microsoft.DefaultV2 + InfraPolicy
    sur une commande ou action candidate d'administration.
    """
    return knowledge_memory_manager.test_guardrail(
        action_text=payload.action_text or "",
        command=payload.command or "",
        vm_name=payload.vm_name or "",
        snapshot_name=payload.snapshot_name or "",
    )


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()

    async def push_to_ws(data: Dict[str, Any]) -> None:
        await websocket.send_json(data)

    orchestrator.register_listener(push_to_ws)
    try:
        await websocket.send_json(
            {"type": "INITIAL_STATE", "state": orchestrator.get_full_state()}
        )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        orchestrator.unregister_listener(push_to_ws)
