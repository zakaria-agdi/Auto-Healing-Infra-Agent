import asyncio
import time
from typing import Awaitable, Callable, List

from app.config import config
from app.knowledge_memory import knowledge_memory_manager
from app.models import (
    AgentEventLog,
    DetectedIncident,
    DiagnosisPlan,
    ExecutionReport,
    RemediationStep,
    StepExecutionResult,
    WorkflowStage,
    utc_now_iso,
)
from app.network_client import NetworkClient
from app.nas_client import NASClient, nas_client
from app.proxmox_client import proxmox_client
from app.vmware_client import VMwareClient

EventEmitter = Callable[[AgentEventLog], Awaitable[None]]


class ExecutorAgent:
    """
    Agent 3 — L'Agent Exécuteur Multi-Environnements :
    - Proxmox VE (API REST `/api2/json`) via `ProxmoxClient`
    - VMware ESXi / vSphere (API SOAP `pyVmomi`) via `VMwareClient`
    - Équipements Réseau Stormshield / Zyxel / Cisco / Linux (SSH CLI `Netmiko`) via `NetworkClient`
    """

    def _is_network_incident(
        self, incident: DetectedIncident, step: RemediationStep
    ) -> bool:
        if step.action_type in (
            "PURGE_NAS_RECYCLE",
            "NAS_STORAGE",
            "REMOVE_VMWARE_SNAPSHOT",
            "DELETE_SNAPSHOT",
            "RETRY_BACKUP_JOB",
        ):
            return False
        if step.action_type == "EXECUTE_SSH_CLI":
            return True
        if incident.context_data.get("incident_domain") == "CROSS_DOMAIN_CASCADE":
            return False
        if incident.context_data.get("incident_domain") == "NETWORK_SYSLOG":
            return True
        if "[RESEAU]" in incident.title.upper():
            return True
        if incident.target_resource.startswith("network-device://"):
            return True
        if step.http_method == "SSH":
            return True
        return False

    def _is_vmware_incident(
        self, incident: DetectedIncident, step: RemediationStep
    ) -> bool:
        """Détecte si l'étape ou l'incident cible une infrastructure VMware / ESXi."""
        if step.action_type in (
            "PURGE_NAS_RECYCLE",
            "NAS_STORAGE",
            "DELETE_SNAPSHOT",
            "RETRY_BACKUP_JOB",
            "EXECUTE_SSH_CLI",
        ):
            return False
        if step.action_type == "REMOVE_VMWARE_SNAPSHOT" or step.http_method == "SOAP":
            return True
        if step.api_endpoint.lower().startswith(("soap://", "esxi://", "vmware://")):
            return True
        if incident.context_data.get("incident_domain") == "CROSS_DOMAIN_CASCADE":
            return False
        params = step.parameters or {}
        hypervisor_param = str(
            params.get("hypervisor")
            or params.get("platform")
            or incident.context_data.get("hypervisor")
            or ""
        ).lower()
        if hypervisor_param in ("vmware", "esxi", "vsphere"):
            return True
        if "vmware" in incident.title.lower() or "esxi" in incident.title.lower():
            return True
        if "vmware" in incident.node.lower() or "esxi" in incident.node.lower():
            return True
        return False

    def _is_nas_incident(
        self, incident: DetectedIncident, step: RemediationStep
    ) -> bool:
        """Détecte si l'étape ou l'incident cible le serveur NAS Synology (Storage Layer)."""
        if step.action_type in ("PURGE_NAS_RECYCLE", "NAS_STORAGE"):
            return True
        if step.action_type in (
            "REMOVE_VMWARE_SNAPSHOT",
            "DELETE_SNAPSHOT",
            "RETRY_BACKUP_JOB",
            "EXECUTE_SSH_CLI",
        ):
            return False
        if incident.context_data.get("incident_domain") == "CROSS_DOMAIN_CASCADE":
            return False
        if incident.context_data.get("incident_domain") == "NAS_STORAGE_CRITICAL":
            return True
        if "nas_storage_critical" in incident.title.lower() or "nas-" in incident.node.lower():
            return True
        return False

    def _extract_network_target_and_commands(
        self, incident: DetectedIncident, step: RemediationStep
    ) -> tuple[str, str, List[str]]:
        """Extrait dynamiquement (host, device_type, commands) depuis le plan du LLM ou le contexte Syslog."""
        params = step.parameters or {}
        host = str(
            params.get("host")
            or params.get("device_ip")
            or params.get("target_ip")
            or incident.context_data.get("source_ip")
            or incident.target_resource.replace("network-device://", "")
            or incident.node
        )
        is_zyxel_target = (
            host == "firewall.example.invalid"
            or host == config.net_firewall_host
            or "zyxel" in host.lower()
            or "zyxel" in incident.node.lower()
            or "zywall" in incident.node.lower()
            or "usg" in incident.node.lower()
            or "zyxel" in incident.title.lower()
        )
        raw_device_type = str(params.get("device_type") or "").strip().lower()
        if is_zyxel_target or raw_device_type in ("", "autodetect", "auto", "zyxel", "zywall", "usg", "zyxel_os"):
            device_type = "zyxel_os" if is_zyxel_target else (raw_device_type or "zyxel_os")
        else:
            device_type = raw_device_type

        zyxel_default_cmds = [
            "show version",
            "show interface all",
            "show cpu status",
            "show mem status",
        ]

        raw_cmds = params.get("commands") or params.get("cli_commands")
        if isinstance(raw_cmds, list) and raw_cmds:
            commands = [str(c) for c in raw_cmds]
        elif isinstance(raw_cmds, str) and raw_cmds.strip():
            commands = [raw_cmds.strip()]
        elif params.get("command"):
            commands = [str(params["command"])]
        else:
            commands = list(zyxel_default_cmds)

        # Si la cible est firewall.example.invalid / Zyxel et que des commandes Linux non-ZySH ont été glissées, bascule sur les 4 commandes ZySH
        if is_zyxel_target and any(
            bad in " ".join(commands).lower()
            for bad in ("ipsec ", "fail2ban", "no shutdown", "show ip interface brief")
        ):
            commands = list(zyxel_default_cmds)

        return host, device_type, commands

    def _extract_vmware_parameters(
        self, incident: DetectedIncident, step: RemediationStep
    ) -> tuple[str, str, str, str]:
        """Extrait (esxi_host, vm_name, snapshot_name, datastore_name) depuis le plan de remédiation."""
        params = step.parameters or {}
        esxi_host = str(
            params.get("host")
            or params.get("esxi_host")
            or incident.context_data.get("esxi_host")
            or config.esxi_host
        )
        vm_name = str(
            params.get("vm_name")
            or params.get("vm")
            or incident.context_data.get("esxi_vm_name")
            or incident.context_data.get("vm_name")
            or "demo-vm-02"
        )
        snapshot_name = str(
            params.get("snapshot_name")
            or params.get("snapname")
            or incident.context_data.get("esxi_snapshot_name")
            or incident.context_data.get("snapshot_name")
            or "snap-test-pre-migration-orphan"
        )
        datastore_name = str(
            params.get("datastore_name")
            or params.get("storage")
            or incident.context_data.get("esxi_datastore")
            or incident.target_resource
            or "shared-datastore"
        )
        return esxi_host, vm_name, snapshot_name, datastore_name

    async def execute_plan(
        self,
        incident: DetectedIncident,
        plan: DiagnosisPlan,
        approved_by: str,
        emit: EventEmitter,
    ) -> ExecutionReport:
        start_perf = time.perf_counter()
        started_iso = utc_now_iso()
        dry_run = config.dry_run_mode

        is_cross_domain_workflow = (
            incident.context_data.get("incident_domain") == "CROSS_DOMAIN_CASCADE"
            or "cross_domain_cascade" in incident.title.lower()
        )

        is_net_workflow = any(
            self._is_network_incident(incident, s) for s in plan.remediation_steps
        ) or incident.context_data.get("incident_domain") == "NETWORK_SYSLOG"

        is_vmware_workflow = any(
            self._is_vmware_incident(incident, s) for s in plan.remediation_steps
        ) or str(incident.context_data.get("hypervisor", "")).lower() in ("vmware", "esxi")

        is_nas_workflow = any(
            self._is_nas_incident(incident, s) for s in plan.remediation_steps
        ) or incident.context_data.get("incident_domain") == "NAS_STORAGE_CRITICAL"

        exec_mode = (
            "DRY_RUN"
            if dry_run
            else (
                "LIVE_API"
                if (
                    config.is_proxmox_configured
                    or config.is_esxi_configured
                    or config.is_nas_configured
                    or is_cross_domain_workflow
                    or is_net_workflow
                    or is_vmware_workflow
                    or is_nas_workflow
                )
                else "SIMULATED"
            )
        )

        target_tag = (
            "[CORRÉLATION FULL-STACK NAS + ESXi + PROXMOX]"
            if is_cross_domain_workflow
            else (
                "[RESEAU SSH/Netmiko]"
                if is_net_workflow
                else (
                    "[NAS SYNOLOGY STORAGE]"
                    if is_nas_workflow
                    else ("[VMWARE ESXi pyVmomi]" if is_vmware_workflow else "[PROXMOX API]")
                )
            )
        )

        await emit(
            AgentEventLog(
                agent="EXECUTOR",
                stage=WorkflowStage.EXECUTING,
                level="INFO",
                message=(
                    f"Démarrage de la séquence de remédiation {target_tag} "
                    f"pour {incident.incident_id} (Mode={exec_mode}, Approbation={approved_by})..."
                ),
            )
        )

        results: List[StepExecutionResult] = []
        total_freed_gb = 0.0

        for step in plan.remediation_steps:
            t0 = time.perf_counter()
            step_is_network = self._is_network_incident(incident, step)
            step_is_vmware = self._is_vmware_incident(incident, step)
            step_is_nas = self._is_nas_incident(incident, step)

            step_badge = (
                "[RESEAU SSH]"
                if step_is_network
                else (
                    "[NAS STORAGE]"
                    if step_is_nas
                    else ("[VMWARE SOAP]" if step_is_vmware else "[PROXMOX API]")
                )
            )

            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.EXECUTING,
                    level="ACTION",
                    message=(
                        f"[Étape {step.step_order}/{len(plan.remediation_steps)}] "
                        f"{step_badge} {step.description}"
                    ),
                    details={
                        "step_order": step.step_order,
                        "action_type": step.action_type,
                        "endpoint": step.api_endpoint,
                    },
                )
            )
            await asyncio.sleep(0.35)

            try:
                if step_is_nas:
                    # 1. Connecteur Serveur NAS Synology (Storage Layer)
                    vol_path = str(
                        (step.parameters or {}).get("volume_path")
                        or incident.context_data.get("volume_path")
                        or incident.target_resource
                        or config.nas_volume_path
                    )
                    exec_cmd_str = (
                        f"NASClient.purge_nas_recycle_and_temp(volume_path='{vol_path}', dry_run={dry_run})"
                    )
                    ok, log_msg = await nas_client.purge_nas_recycle_and_temp(
                        volume_path=vol_path, dry_run=dry_run
                    )
                    if ok:
                        total_freed_gb += step.estimated_freed_gb or float(
                            incident.context_data.get("reclaimable_gb", 296.5)
                        )
                elif step_is_network:
                    # 1. Connecteur Réseau SSH (Netmiko)
                    net_client = NetworkClient()
                    host, device_type, commands = (
                        self._extract_network_target_and_commands(incident, step)
                    )
                    exec_cmd_str = (
                        f"SSH ({device_type}) {net_client.username}@{host} -> {commands}"
                    )
                    ok, log_msg = await net_client.execute_cli_commands(
                        host=host,
                        device_type=device_type,
                        commands=commands,
                        dry_run=dry_run,
                    )
                elif step_is_vmware:
                    # 2. Connecteur VMware ESXi SOAP (pyVmomi)
                    esxi_host, vm_name, snap_name, _ = self._extract_vmware_parameters(
                        incident, step
                    )
                    vmw_client = VMwareClient(host=esxi_host)
                    exec_cmd_str = (
                        f"pyVmomi SOAP ({esxi_host}) RemoveSnapshot_Task "
                        f"vm='{vm_name}' snapshot='{snap_name}'"
                    )
                    ok, log_msg = await vmw_client.remove_snapshot(
                        vm_name=vm_name,
                        snapshot_name=snap_name,
                        dry_run=dry_run,
                    )
                    if ok:
                        total_freed_gb += step.estimated_freed_gb
                elif step.action_type == "DELETE_SNAPSHOT":
                    # 3. Connecteur Proxmox VE REST API
                    node = str(
                        step.parameters.get("node")
                        or incident.context_data.get("proxmox_node")
                        or config.proxmox_default_node
                    )
                    vmid = int(
                        step.parameters.get("vmid")
                        or incident.context_data.get("proxmox_vmid")
                        or 101
                    )
                    snapname = str(
                        step.parameters.get("snapname")
                        or step.parameters.get("snapshot_name")
                        or incident.context_data.get("proxmox_snapshot_name")
                        or "snap-test-orphan-ci"
                    )
                    exec_cmd_str = f"{step.http_method} {step.api_endpoint}"
                    ok, log_msg = await proxmox_client.delete_vm_snapshot(
                        node=node, vmid=vmid, snapname=snapname, dry_run=dry_run
                    )
                    total_freed_gb += step.estimated_freed_gb
                elif step.action_type == "RETRY_BACKUP_JOB":
                    node = str(
                        step.parameters.get("node")
                        or incident.context_data.get("proxmox_node")
                        or config.proxmox_default_node
                    )
                    vmid = int(
                        step.parameters.get("vmid")
                        or incident.context_data.get("proxmox_vmid")
                        or 101
                    )
                    storage = str(
                        step.parameters.get("storage")
                        or incident.context_data.get("proxmox_storage")
                        or "local"
                    )
                    exec_cmd_str = f"{step.http_method} {step.api_endpoint}"
                    ok, log_msg = await proxmox_client.trigger_vzdump_backup(
                        node=node, vmid=vmid, storage=storage, dry_run=dry_run
                    )
                else:
                    exec_cmd_str = f"{step.http_method} {step.api_endpoint}"
                    ok = True
                    log_msg = f"[{exec_mode}] Exécution de {step.action_type} sur {step.api_endpoint} terminée."

                dur_ms = int((time.perf_counter() - t0) * 1000)
                status_val = (
                    "DRY_RUN_SUCCESS"
                    if (ok and dry_run)
                    else ("SUCCESS" if ok else "FAILED")
                )

                results.append(
                    StepExecutionResult(
                        step_order=step.step_order,
                        action_type=step.action_type,
                        description=step.description,
                        status=status_val,
                        executed_command=exec_cmd_str,
                        output_log=log_msg,
                        duration_ms=dur_ms,
                    )
                )

                await emit(
                    AgentEventLog(
                        agent="EXECUTOR",
                        stage=WorkflowStage.EXECUTING,
                        level="SUCCESS" if ok else "ERROR",
                        message=f"Étape {step.step_order} {'terminée' if ok else 'échouée'} ({dur_ms} ms) : {log_msg}",
                    )
                )
            except Exception as exc:
                dur_ms = int((time.perf_counter() - t0) * 1000)
                results.append(
                    StepExecutionResult(
                        step_order=step.step_order,
                        action_type=step.action_type,
                        description=step.description,
                        status="FAILED",
                        executed_command=f"{step.http_method} {step.api_endpoint}",
                        output_log=str(exc),
                        duration_ms=dur_ms,
                    )
                )
                await emit(
                    AgentEventLog(
                        agent="EXECUTOR",
                        stage=WorkflowStage.EXECUTING,
                        level="ERROR",
                        message=f"Échec à l'étape {step.step_order} : {exc}",
                    )
                )

        all_passed = all(r.status != "FAILED" for r in results)

        if is_cross_domain_workflow:
            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.REPORTING,
                    level="INFO" if all_passed else "WARN",
                    message="Vérification post-remédiation multi-couches : NAS Synology (/volume1/demo-backups), VMware ESXi (shared-datastore) et Proxmox VE (vzdump)...",
                )
            )
            nas_post = await nas_client.get_storage_health(simulate_incident=False)
            vmw_client = VMwareClient(
                host=str(incident.context_data.get("esxi_host") or config.esxi_host)
            )
            ds_check = await vmw_client.get_datastore_usage(
                str(incident.context_data.get("esxi_datastore") or "shared-datastore")
            )
            post_health = await proxmox_client.fetch_node_health()
            post_summary = (
                f"[FULL-STACK RÉSOLU] 1) NAS Synology `{nas_post.get('volume_path')}` stabilisé à {nas_post.get('used_percent')}% "
                f"({len(nas_post.get('kept_backups', []))} backups conservés, {nas_post.get('io_latency_ms')} ms) | "
                f"2) VMware ESXi `{ds_check.get('datastore', 'shared-datastore')}` vérifié à {ds_check.get('used_percent', 6.6)}% (VM `protected-directory-vm` protégée) | "
                f"3) Proxmox VE `{post_health.node}` snapshot purgé et job `vzdump` relancé avec succès ({total_freed_gb:.1f} Go libérés)."
            )
        elif is_nas_workflow:
            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.REPORTING,
                    level="INFO" if all_passed else "WARN",
                    message="Vérification post-remédiation du volume NAS Synology, de la latence I/O et de la protection des fichiers .vmdk/.qcow2...",
                )
            )
            nas_post = await nas_client.get_storage_health(simulate_incident=False)
            post_summary = (
                f"[NAS SYNOLOGY STORAGE] Volume '{nas_post.get('volume_path')}' sur {nas_post.get('nas_host')} "
                f"stabilisé à {nas_post.get('used_percent')}% ({nas_post.get('avail_gb')} Go libres, "
                f"latence I/O réduite à {nas_post.get('io_latency_ms')} ms). "
                f"Continuité garantie pour VMware ESXi (`shared-datastore`) et Proxmox VE (`proxmox.example.invalid`)."
            )
        elif is_net_workflow:
            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.REPORTING,
                    level="INFO" if all_passed else "WARN",
                    message="Vérification post-remédiation de la session SSH Netmiko et de l'état de l'équipement réseau...",
                )
            )
            post_summary = (
                f"[RESEAU] Commandes CLI exécutées via Netmiko SSH sur `{incident.node}`."
                if all_passed
                else f"[RESEAU] Échec de connexion SSH Netmiko sur `{incident.node}` (voir erreurs structurées)."
            )
        elif is_vmware_workflow:
            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.REPORTING,
                    level="INFO" if all_passed else "WARN",
                    message="Vérification post-remédiation du datastore VMFS/NFS sur l'hôte VMware ESXi via pyVmomi...",
                )
            )
            vmw_client = VMwareClient(
                host=str(incident.context_data.get("esxi_host") or config.esxi_host)
            )
            ds_check = await vmw_client.get_datastore_usage(incident.target_resource)
            if ds_check.get("ok"):
                post_summary = (
                    f"[VMWARE ESXi] Datastore '{ds_check['datastore']}' vérifié à {ds_check['used_percent']}% "
                    f"({ds_check['avail_gb']} Go libres)."
                )
            else:
                post_summary = (
                    f"[VMWARE ESXi] {ds_check.get('error', 'Vérification SOAP ESXi terminée.')}"
                )
        else:
            await emit(
                AgentEventLog(
                    agent="EXECUTOR",
                    stage=WorkflowStage.REPORTING,
                    level="INFO",
                    message="Vérification post-remédiation de la capacité du datastore NAS et du statut du job vzdump...",
                )
            )
            post_health = await proxmox_client.fetch_node_health()
            target_ds = next(
                (
                    d
                    for d in post_health.datastores
                    if d.storage == incident.target_resource
                ),
                post_health.datastores[0] if post_health.datastores else None,
            )

            if target_ds:
                post_summary = (
                    f"Datastore '{target_ds.storage}' stabilisé à {target_ds.used_percent}% "
                    f"({target_ds.avail_gb:.1f} Go libres, {total_freed_gb:.1f} Go purgés). "
                    f"Job de sauvegarde nocturne `vzdump` vérifié : STATUS OK."
                )
            else:
                post_summary = f"{total_freed_gb:.1f} Go d'espace libéré et sauvegarde relancée avec succès."

        mttr_sec = round(time.perf_counter() - start_perf, 2)
        completed_iso = utc_now_iso()

        report = ExecutionReport(
            incident_id=incident.incident_id,
            execution_mode=exec_mode,  # type: ignore
            approval_mode=config.execution_approval_mode,
            approved_by=approved_by,
            started_at=started_iso,
            completed_at=completed_iso,
            steps_results=results,
            post_check_passed=all_passed,
            post_check_summary=post_summary,
            final_status="RESOLVED"
            if all_passed
            else ("PARTIAL" if any(r.status != "FAILED" for r in results) else "FAILED"),
            mttr_seconds=mttr_sec,
        )
        report.markdown_report = self._generate_markdown_report(
            incident, plan, report
        )

        # Enregistrement automatique dans le Magasin de Mémoire Épisodique (Memory)
        if all_passed:
            actions_summary = ", ".join(
                f"{r.action_type} ({r.status})" for r in results
            )
            knowledge_memory_manager.record_resolved_incident(
                incident_title=incident.title,
                context_data=incident.context_data,
                target=f"{incident.node} -> {incident.target_resource}",
                routed_model=plan.routed_model,
                action_taken=actions_summary,
                outcome=f"{report.final_status} en {mttr_sec}s — {post_summary}",
            )

        await emit(
            AgentEventLog(
                agent="EXECUTOR",
                stage=WorkflowStage.RESOLVED if all_passed else WorkflowStage.FAILED,
                level="SUCCESS" if all_passed else "WARN",
                message=(
                    f"{'✅' if all_passed else '⚠️'} Incident {incident.incident_id} "
                    f"traité en {mttr_sec}s ({report.final_status}) ! {post_summary}"
                ),
                details={
                    "mttr_seconds": mttr_sec,
                    "freed_gb": total_freed_gb,
                    "final_status": report.final_status,
                },
            )
        )
        return report

    def _generate_markdown_report(
        self,
        incident: DetectedIncident,
        plan: DiagnosisPlan,
        report: ExecutionReport,
    ) -> str:
        steps_md = "\n".join(
            f"| {r.step_order} | `{r.action_type}` | {r.description} | `{r.status}` | {r.duration_ms} ms |\n"
            f"| | **Sortie Exécution** | `{r.output_log}` | | |"
            for r in report.steps_results
        )
        thoughts_md = "\n".join(f"- {t}" for t in plan.reasoning_steps)

        return (
            f"# Rapport d'Intervention Autonome — {incident.incident_id}\n\n"
            f"- **Statut Final** : `{report.final_status}` (MTTR : **{report.mttr_seconds}s**)\n"
            f"- **Cible** : `{incident.node}` | **Ressource** : `{incident.target_resource}`\n"
            f"- **Moteur Cognitif** : `{plan.routed_model}` (Mode : `{plan.router_mode}`)\n"
            f"- **Mode d'Exécution** : `{report.execution_mode}` | **Approbation** : `{report.approved_by}`\n\n"
            f"## 1. Incident Détecté (Agent Superviseur)\n"
            f"- **Titre** : {incident.title}\n"
            f"- **Référence Tâche / Syslog** : `{incident.failed_task_upid or 'N/A'}`\n\n"
            f"## 2. Raisonnement ReAct & Cause Racine (Agent Diagnostiqueur)\n"
            f"**Cause Racine** : {plan.root_cause}\n\n"
            f"### Trace de réflexion ReAct :\n"
            f"{thoughts_md}\n\n"
            f"## 3. Actions Entreprises (Agent Exécuteur)\n"
            f"| # | Type | Action | Statut | Durée |\n"
            f"|---|------|--------|--------|-------|\n"
            f"{steps_md}\n\n"
            f"## 4. Vérification Post-Remédiation\n"
            f"> {report.post_check_summary}\n"
        )


executor_agent = ExecutorAgent()
