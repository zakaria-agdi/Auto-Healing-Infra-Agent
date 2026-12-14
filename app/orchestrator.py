import asyncio
import logging
from typing import Any, Callable, Coroutine, Dict, List, Optional

from app.agents.diagnostician import diagnostician_agent
from app.agents.executor import executor_agent
from app.agents.supervisor import supervisor_agent
from app.chatops_notifier import chatops_notifier
from app.config import config
from app.models import (
    AgentEventLog,
    DetectedIncident,
    DiagnosisPlan,
    ExecutionReport,
    ProxmoxNodeHealth,
    WorkflowStage,
    utc_now_iso,
)
from app.nas_client import nas_client
from app.proxmox_client import proxmox_client
from app.vmware_client import vmware_client

logger = logging.getLogger("auto_healing.orchestrator")


BroadcastCallback = Callable[[Dict[str, Any]], Coroutine[Any, Any, None]]


class MultiAgentOrchestrator:
    """
    Coordonne le graphe d'états des 3 agents spécialisés :
      1. Agent Superviseur (Observation Proxmox VE)
      2. Agent Diagnostiqueur (Analyse ReAct via Azure AI Model Router 2025-11-18)
      3. Agent Exécuteur (Action via API Proxmox / Playbooks Ansible / PowerShell + Reporting)
    Supporte le mode d'approbation manuelle ("Human-in-the-Loop") et le mode 100% autonome.
    """

    def __init__(self) -> None:
        self.current_stage: WorkflowStage = WorkflowStage.IDLE
        self.latest_health: Optional[ProxmoxNodeHealth] = None
        self.active_incident: Optional[DetectedIncident] = None
        self.active_plan: Optional[DiagnosisPlan] = None
        self.latest_report: Optional[ExecutionReport] = None
        self.event_history: List[AgentEventLog] = []
        self.reports_history: List[ExecutionReport] = []
        self._listeners: List[BroadcastCallback] = []
        # Démon de supervision continue (MONITORING_INTERVAL_SECONDS)
        self.auto_monitoring_enabled: bool = True
        self.last_monitoring_at: Optional[str] = None
        self.monitoring_ticks: int = 0
        self.latest_esxi_health: Optional[Dict[str, Any]] = None
        self.latest_nas_health: Optional[Dict[str, Any]] = None

    def register_listener(self, callback: BroadcastCallback) -> None:
        self._listeners.append(callback)

    def unregister_listener(self, callback: BroadcastCallback) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    async def emit_event(self, event: AgentEventLog) -> None:
        self.event_history.append(event)
        if len(self.event_history) > 200:
            self.event_history = self.event_history[-200:]
        await self.broadcast_state(latest_event=event)

    async def broadcast_state(
        self, latest_event: Optional[AgentEventLog] = None
    ) -> None:
        payload = {
            "type": "STATE_UPDATE",
            "state": self.get_full_state(),
            "latest_event": latest_event.model_dump() if latest_event else None,
        }
        for listener in list(self._listeners):
            try:
                await listener(payload)
            except Exception:
                pass

    def get_full_state(self) -> Dict[str, Any]:
        from app.syslog_receiver import syslog_receiver

        return {
            "stage": self.current_stage.value,
            "config": {
                "azure_deployment": config.azure_openai_deployment,
                "azure_router_mode": config.azure_router_mode,
                "azure_configured": config.is_azure_configured,
                "proxmox_host": config.proxmox_host,
                "proxmox_node": config.proxmox_default_node,
                "proxmox_configured": config.is_proxmox_configured,
                "esxi_host": config.esxi_host,
                "esxi_configured": config.is_esxi_configured,
                "nas_host": config.nas_host,
                "nas_volume_path": config.nas_volume_path,
                "nas_configured": config.is_nas_configured,
                "syslog_port": config.syslog_port,
                "net_firewall_host": config.net_firewall_host,
                "net_ssh_configured": config.is_network_ssh_configured,
                "execution_approval_mode": config.execution_approval_mode,
                "dry_run_mode": config.dry_run_mode,
                "storage_alert_threshold_percent": config.storage_alert_threshold_percent,
                "auto_monitoring_enabled": self.auto_monitoring_enabled,
                "monitoring_interval_seconds": config.monitoring_interval_seconds,
            },
            "monitoring": {
                "enabled": self.auto_monitoring_enabled,
                "interval_seconds": config.monitoring_interval_seconds,
                "last_run_at": self.last_monitoring_at,
                "ticks": self.monitoring_ticks,
                "esxi": self.latest_esxi_health,
                "nas": self.latest_nas_health,
                "syslog_recent": [
                    m.model_dump() for m in syslog_receiver.recent_messages[:15]
                ],
            },
            "health": self.latest_health.model_dump() if self.latest_health else None,
            "active_incident": (
                self.active_incident.model_dump() if self.active_incident else None
            ),
            "active_plan": self.active_plan.model_dump() if self.active_plan else None,
            "latest_report": (
                self.latest_report.model_dump() if self.latest_report else None
            ),
            "events": [e.model_dump() for e in self.event_history[-60:]],
            "chatops_notifications": chatops_notifier.recent_notifications[:5],
            "chatops": {
                "enabled": config.chatops_enabled,
                "platform": config.chatops_platform,
                "configured": config.is_chatops_configured,
                "webhook_url_masked": self._mask_url(config.chatops_webhook_url),
            },
        }

    @staticmethod
    def _mask_url(url: str) -> str:
        if not url:
            return ""
        return url[:32] + "…" + url[-6:] if len(url) > 44 else url

    async def _emit_chatops(self, record: Dict[str, Any], stage: WorkflowStage) -> None:
        kind_label = {"HITL": "Adaptive Card HITL (approbation requise)", "RESOLVED": "carte de résolution"}.get(
            record.get("kind"), "notification"
        )
        status = record.get("delivery_status")
        icon = {"SENT_LIVE": "📨", "LOCAL_PREVIEW": "👁️", "FAILED_LIVE": "⚠️"}.get(status, "💬")
        await self.emit_event(
            AgentEventLog(
                agent="CHATOPS",
                stage=stage,
                level="WARN" if status == "FAILED_LIVE" else "INFO",
                message=f"{icon} [CHATOPS] {kind_label} {record.get('platform')} — {status} : {record.get('detail')}",
                details={"delivery_status": status, "platform": record.get("platform"), "http_status": record.get("http_status")},
            )
        )

    async def _notify_hitl(self, incident: DetectedIncident, plan: DiagnosisPlan) -> None:
        try:
            record = await chatops_notifier.notify_hitl_required(incident, plan)
            await self._emit_chatops(record, WorkflowStage.AWAITING_APPROVAL)
        except Exception as exc:  # jamais bloquant
            logger.warning("ChatOps HITL non envoyé : %s", exc)

    async def run_supervision_cycle(
        self, simulate_incident: bool = False
    ) -> Dict[str, Any]:
        """
        Lance un cycle complet :
        1. L'Agent Superviseur inspecte Proxmox VE (ou injecte le cas pratique si simulate_incident=True).
        2. Si une anomalie est détectée, l'Agent Diagnostiqueur analyse les logs via Azure Model Router.
        3. Selon `execution_approval_mode` ('hitl' vs 'auto'), met en pause pour approbation humaine
           ou enchaîne directement avec l'Agent Exécuteur.
        """
        if simulate_incident:
            proxmox_client.trigger_simulated_incident()

        self.current_stage = WorkflowStage.SUPERVISING
        self.latest_report = None
        await self.broadcast_state()

        health, incident = await supervisor_agent.inspect_infrastructure(
            self.emit_event
        )
        self.latest_health = health

        if not incident:
            self.current_stage = WorkflowStage.IDLE
            self.active_incident = None
            self.active_plan = None
            await self.broadcast_state()
            return self.get_full_state()

        # Incident détecté -> Passage à l'Agent Diagnostiqueur
        self.active_incident = incident
        self.current_stage = WorkflowStage.DIAGNOSING
        await self.broadcast_state()

        plan = await diagnostician_agent.diagnose_incident(
            incident, self.emit_event
        )
        self.active_plan = plan

        # Vérification du mode de sécurité (Human-in-the-Loop vs Auto)
        if config.execution_approval_mode == "hitl":
            self.current_stage = WorkflowStage.AWAITING_APPROVAL
            await self.emit_event(
                AgentEventLog(
                    agent="ORCHESTRATOR",
                    stage=WorkflowStage.AWAITING_APPROVAL,
                    level="WARN",
                    message=(
                        f"⏸️ Mode Human-in-the-Loop actif : Le plan de remédiation ({len(plan.remediation_steps)} étapes) "
                        f"est prêt et attend l'approbation de l'administrateur avant exécution sur `{incident.node}`."
                    ),
                )
            )
            await self._notify_hitl(incident, plan)
            return self.get_full_state()

        # Mode 100% Autonome -> Exécution immédiate
        return await self.approve_and_execute(
            approved_by="Auto-Healing Autonomous Policy (Mode Auto)"
        )

    @staticmethod
    def _resolve_incident_tag(incident: DetectedIncident) -> str:
        """Détermine dynamiquement le tag d'infrastructure ([CORRÉLATION FULL-STACK], [PROXMOX], [VMWARE ESXi], [RESEAU], [NAS STORAGE])."""
        domain = str(incident.context_data.get("incident_domain", "")).upper()
        hypervisor = str(incident.context_data.get("hypervisor", "")).lower()
        title_up = incident.title.upper()
        node_low = incident.node.lower()

        if "CROSS_DOMAIN" in domain or "CASCADE" in domain or "CROSS-DOMAINE" in title_up or "DOMINO" in title_up:
            return "[CORRÉLATION FULL-STACK]"
        if "NAS" in domain or "NAS" in title_up or node_low.startswith("nas-"):
            return "[NAS STORAGE]"
        if (
            hypervisor in ("vmware", "esxi", "vsphere")
            or "VMWARE" in title_up
            or "ESXI" in title_up
            or node_low.startswith("esxi-")
        ):
            return "[VMWARE ESXi]"
        if (
            domain == "NETWORK_SYSLOG"
            or "RESEAU" in title_up
            or "SYSLOG" in title_up
            or incident.target_resource.startswith("network-device://")
        ):
            return "[RESEAU]"
        return "[PROXMOX]"

    async def handle_external_incident(
        self, incident: DetectedIncident
    ) -> Dict[str, Any]:
        """
        Déclenche le workflow multi-agents (Superviseur -> Diagnostiqueur ReAct -> HITL/Exécuteur)
        pour un incident externe (VMware ESXi, NAS Synology, ou équipement réseau Syslog)
        avec adaptation dynamique du tag ([PROXMOX], [VMWARE ESXi], [RESEAU], [NAS STORAGE]).
        """
        self.active_incident = incident
        self.latest_report = None
        self.current_stage = WorkflowStage.DIAGNOSING
        await self.broadcast_state()

        plan = await diagnostician_agent.diagnose_incident(
            incident, self.emit_event
        )
        self.active_plan = plan
        domain_tag = self._resolve_incident_tag(incident)

        if config.execution_approval_mode == "hitl":
            self.current_stage = WorkflowStage.AWAITING_APPROVAL
            await self.emit_event(
                AgentEventLog(
                    agent="ORCHESTRATOR",
                    stage=WorkflowStage.AWAITING_APPROVAL,
                    level="WARN",
                    message=(
                        f"{domain_tag} Mode Human-in-the-Loop actif : Le plan de remédiation ({len(plan.remediation_steps)} étape(s)) "
                        f"est prêt et attend l'approbation de l'administrateur avant exécution sur `{incident.node}`."
                    ),
                )
            )
            await self._notify_hitl(incident, plan)
            return self.get_full_state()

        return await self.approve_and_execute(
            approved_by=f"Auto-Healing Autonomous Policy ({domain_tag} Mode Auto)"
        )

    async def handle_syslog_incident(
        self, incident: DetectedIncident
    ) -> Dict[str, Any]:
        """Wrapper rétrocompatible vers `handle_external_incident(incident)`."""
        return await self.handle_external_incident(incident)

    async def approve_and_execute(
        self, approved_by: str = "Administrateur Infrastructure (HITL)"
    ) -> Dict[str, Any]:
        """Approuve et déclenche l'Agent Exécuteur sur le plan actif."""
        if not self.active_incident or not self.active_plan:
            raise ValueError("Aucun plan de remédiation en attente d'exécution.")

        self.current_stage = WorkflowStage.EXECUTING
        await self.broadcast_state()

        report = await executor_agent.execute_plan(
            incident=self.active_incident,
            plan=self.active_plan,
            approved_by=approved_by,
            emit=self.emit_event,
        )

        self.latest_report = report
        self.reports_history.insert(0, report)
        self.latest_health = await proxmox_client.fetch_node_health()
        self.current_stage = WorkflowStage.RESOLVED
        await self.broadcast_state()
        try:
            record = await chatops_notifier.notify_incident_resolved(
                self.active_incident, self.active_plan, report
            )
            await self._emit_chatops(record, WorkflowStage.RESOLVED)
        except Exception as exc:  # jamais bloquant
            logger.warning("ChatOps RESOLVED non envoyé : %s", exc)
        return self.get_full_state()

    async def reject_and_reset(self) -> Dict[str, Any]:
        """Annule le plan en attente et remet l'orchestrateur à l'état nominal."""
        proxmox_client.reset_simulation()
        # Évite qu'un scénario NAS annulé laisse le flag de simulation actif (fausse alerte au prochain tick)
        nas_client._simulated_incident_active = False
        self.current_stage = WorkflowStage.IDLE
        self.active_incident = None
        self.active_plan = None
        self.latest_health = await proxmox_client.fetch_node_health()
        await self.emit_event(
            AgentEventLog(
                agent="ORCHESTRATOR",
                stage=WorkflowStage.IDLE,
                level="INFO",
                message="Plan annulé / État de supervision réinitialisé à la normale.",
            )
        )
        return self.get_full_state()

    # ------------------------------------------------------------------
    # Démon de supervision continue (non-bloquant)
    # ------------------------------------------------------------------
    async def set_auto_monitoring(self, enabled: bool) -> None:
        self.auto_monitoring_enabled = enabled
        await self.emit_event(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=self.current_stage,
                level="INFO",
                message=(
                    f"Supervision continue {'ACTIVÉE' if enabled else 'DÉSACTIVÉE'} "
                    f"(intervalle : {config.monitoring_interval_seconds}s — Proxmox VE, VMware ESXi, NAS Synology)."
                ),
            )
        )

    async def run_monitoring_tick(self) -> None:
        """
        Rafraîchit en parallèle la télémétrie de Proxmox VE, VMware ESXi et du NAS Synology.
        Lecture seule : aucune simulation n'est déclenchée et aucun workflow de remédiation n'est lancé.
        """
        coros: Dict[str, Any] = {"proxmox": proxmox_client.fetch_node_health()}
        if config.is_esxi_configured:
            coros["esxi"] = vmware_client.get_datastore_usage("shared-datastore")
        if config.is_nas_configured:
            coros["nas"] = nas_client.get_storage_health(simulate_incident=False)

        results = await asyncio.gather(*coros.values(), return_exceptions=True)
        by_name = dict(zip(coros.keys(), results))

        # Un incident a pu démarrer pendant la collecte : on ne touche pas à l'état d'un workflow actif.
        if self.current_stage != WorkflowStage.IDLE:
            return

        pve = by_name.get("proxmox")
        if isinstance(pve, ProxmoxNodeHealth):
            self.latest_health = pve
        elif isinstance(pve, Exception):
            logger.warning("[MONITORING] Proxmox VE : %s", pve)

        esxi = by_name.get("esxi")
        if isinstance(esxi, dict):
            self.latest_esxi_health = esxi
        elif isinstance(esxi, Exception):
            self.latest_esxi_health = {"ok": False, "error": str(esxi)}

        nas = by_name.get("nas")
        if isinstance(nas, dict):
            self.latest_nas_health = {
                "connection_mode": nas.get("connection_mode"),
                "nas_host": nas.get("nas_host", config.nas_host),
                "volume_path": nas.get("volume_path"),
                "total_gb": nas.get("total_gb"),
                "used_gb": nas.get("used_gb"),
                "avail_gb": nas.get("avail_gb"),
                "used_percent": nas.get("used_percent"),
                "recycle_bin_path": nas.get("recycle_bin_path"),
                "recycle_bin_gb": nas.get("recycle_bin_gb"),
                "recycle_files_count": nas.get("recycle_files_count", 0),
                "recycle_files": nas.get("recycle_files", []),
                "kept_backups": nas.get("kept_backups", []),
                "expired_backups_to_delete": nas.get("expired_backups_to_delete", []),
            }
        elif isinstance(nas, Exception):
            self.latest_nas_health = {"ok": False, "error": str(nas)}

        self.last_monitoring_at = utc_now_iso()
        self.monitoring_ticks += 1
        await self.broadcast_state()

    async def start_background_monitoring(self) -> None:
        """
        Boucle asynchrone infinie lancée dans le lifespan FastAPI.
        Toutes les `config.monitoring_interval_seconds` secondes, et uniquement si
        `auto_monitoring_enabled` est vrai et que l'orchestrateur est IDLE, rafraîchit la télémétrie.
        Annulée proprement via `task.cancel()` à l'arrêt du serveur.
        """
        logger.info(
            "[MONITORING] Démon de supervision continue démarré (intervalle=%ss).",
            config.monitoring_interval_seconds,
        )
        try:
            while True:
                await asyncio.sleep(max(5, int(config.monitoring_interval_seconds)))
                if not self.auto_monitoring_enabled or self.current_stage != WorkflowStage.IDLE:
                    continue
                try:
                    await self.run_monitoring_tick()
                except Exception as exc:  # ne jamais tuer le démon sur une erreur ponctuelle
                    logger.warning("[MONITORING] Tick en échec : %s", exc)
        except asyncio.CancelledError:
            logger.info("[MONITORING] Démon de supervision continue arrêté proprement.")
            raise


orchestrator = MultiAgentOrchestrator()
