from typing import Awaitable, Callable, Optional

from app.config import config
from app.models import (
    AgentEventLog,
    DetectedIncident,
    IncidentSeverity,
    ProxmoxNodeHealth,
    WorkflowStage,
)
from app.nas_client import nas_client
from app.proxmox_client import proxmox_client


EventEmitter = Callable[[AgentEventLog], Awaitable[None]]


class SupervisorAgent:
    """
    Agent 1 — L'Agent Superviseur (Observation) :
    Connecté à l'API Proxmox VE, il surveille en temps réel l'état de santé des hôtes,
    la capacité des datastores NAS et l'exécution des tâches planifiées (vzdump, ha, etc.).
    """

    async def inspect_infrastructure(
        self, emit: EventEmitter
    ) -> tuple[ProxmoxNodeHealth, Optional[DetectedIncident]]:
        await emit(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.SUPERVISING,
                level="INFO",
                message=f"Interrogation de l'API Proxmox VE sur le nœud '{config.proxmox_default_node}' (/nodes/{config.proxmox_default_node}/status, /storage, /tasks)...",
            )
        )

        health = await proxmox_client.fetch_node_health()

        # Analyse des datastores et des tâches échouées
        saturated_ds = None
        for ds in health.datastores:
            if ds.used_percent >= config.storage_alert_threshold_percent:
                saturated_ds = ds
                break

        failed_backup_task = None
        for task in health.recent_tasks:
            if task.type == "vzdump" and task.status != "OK":
                failed_backup_task = task
                break

        if saturated_ds or failed_backup_task:
            target_storage = (
                saturated_ds.storage if saturated_ds else "nas-backup-ds01"
            )
            used_pct_str = (
                f"{saturated_ds.used_percent}% ({saturated_ds.used_gb:.1f} Go / {saturated_ds.total_gb:.1f} Go)"
                if saturated_ds
                else "98.2%"
            )
            avail_gb = saturated_ds.avail_gb if saturated_ds else 36.0
            raw_logs = (
                failed_backup_task.raw_logs
                if failed_backup_task
                else [
                    f"WARN: Datastore '{target_storage}' exceeded threshold ({used_pct_str})"
                ]
            )
            failed_upid = (
                failed_backup_task.upid if failed_backup_task else None
            )
            failed_vmid = (
                int(failed_backup_task.id)
                if (failed_backup_task and failed_backup_task.id.isdigit())
                else 101
            )

            incident = DetectedIncident(
                title=f"Échec Sauvegarde Nocturne vzdump & Saturation Datastore '{target_storage}' ({used_pct_str})",
                severity=IncidentSeverity.CRITICAL,
                node=health.node,
                target_resource=target_storage,
                metric_value=used_pct_str,
                failed_task_upid=failed_upid,
                raw_error_logs=raw_logs,
                context_data={
                    "avail_gb": avail_gb,
                    "failed_vmid": failed_vmid,
                    "connection_mode": health.connection_mode,
                    "snapshots": [s.model_dump() for s in health.snapshots],
                    "datastores": [d.model_dump() for d in health.datastores],
                },
            )

            await emit(
                AgentEventLog(
                    agent="SUPERVISOR",
                    stage=WorkflowStage.SUPERVISING,
                    level="WARN",
                    message=(
                        f"🚨 ANOMALIE CRITIQUE DÉTECTÉE [{incident.incident_id}] : "
                        f"Le job de sauvegarde `vzdump` (VM {failed_vmid}) a échoué car le datastore `{target_storage}` "
                        f"a atteint {used_pct_str} de capacité (Seuil: {config.storage_alert_threshold_percent}%)."
                    ),
                    details={
                        "incident_id": incident.incident_id,
                        "failed_task_upid": failed_upid,
                        "storage": target_storage,
                        "used_percent": saturated_ds.used_percent if saturated_ds else 98.2,
                    },
                )
            )
            return health, incident

        await emit(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.IDLE,
                level="SUCCESS",
                message=(
                    f"Infrastructure saine sur '{health.node}' (CPU: {health.cpu_percent}%, "
                    f"RAM: {health.ram_percent}%, Datastores OK, Aucune tâche en échec)."
                ),
            )
        )
        return health, None

    async def ingest_syslog_alert(
        self,
        source_ip: str,
        prival: int,
        severity_num: int,
        severity_label: str,
        facility_num: int,
        hostname: str,
        message_body: str,
        raw_frame: str,
        matched_keyword: Optional[str],
        emit: EventEmitter,
    ) -> DetectedIncident:
        """
        Ingère une alerte réseau Syslog critique (Stormshield, Zyxel, Routeur)
        et construit un DetectedIncident structuré pour l'Agent Diagnostiqueur.
        """
        trigger_reason = (
            f"Mot-clé critique '{matched_keyword}'"
            if matched_keyword
            else f"Sévérité Syslog critique (PRIVAL={prival}, Severity={severity_num}/{severity_label})"
        )

        await emit(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.SUPERVISING,
                level="WARN",
                message=(
                    f"[RESEAU] Alerte Syslog critique détectée depuis {hostname} ({source_ip}) "
                    f"[{trigger_reason}] : {message_body}"
                ),
                details={
                    "source_ip": source_ip,
                    "hostname": hostname,
                    "prival": prival,
                    "severity": severity_label,
                    "matched_keyword": matched_keyword,
                },
            )
        )

        incident = DetectedIncident(
            title=f"[RESEAU] Alerte {hostname} ({source_ip}) — {matched_keyword or severity_label} : {message_body[:80]}",
            severity=IncidentSeverity.CRITICAL,
            node=hostname or source_ip,
            target_resource=f"network-device://{source_ip}",
            metric_value=f"PRIVAL={prival} ({severity_label}) | Keyword={matched_keyword or 'SEV_CRIT'}",
            failed_task_upid=f"SYSLOG:{source_ip}:{prival}",
            raw_error_logs=[
                raw_frame,
                f"SOURCE_IP={source_ip} HOSTNAME={hostname} FACILITY={facility_num} SEVERITY={severity_num} ({severity_label})",
                f"MESSAGE={message_body}",
            ],
            context_data={
                "incident_domain": "NETWORK_SYSLOG",
                "source_ip": source_ip,
                "hostname": hostname,
                "prival": prival,
                "severity_num": severity_num,
                "severity_label": severity_label,
                "facility_num": facility_num,
                "matched_keyword": matched_keyword,
                "message_body": message_body,
            },
        )
        return incident

    async def inspect_nas_storage(
        self, emit: EventEmitter, simulate_incident: bool = True
    ) -> DetectedIncident:
        """
        Détecte un incident `NAS_STORAGE_CRITICAL` sur le serveur NAS Synology :
        alerte de quota volume > 95% ou latence I/O élevée sur le partage exporté
        simultanément vers VMware ESXi (`shared-datastore` sur esxi.example.invalid) et Proxmox VE (`proxmox.example.invalid`).
        """
        await emit(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.SUPERVISING,
                level="INFO",
                message=(
                    f"[STORAGE] Inspection du serveur NAS Synology `{config.nas_host}` "
                    f"(Volume `{config.nas_volume_path}`, partages NFS/iSCSI/SMB & corbeille `#recycle`)..."
                ),
            )
        )

        if simulate_incident:
            storage_health = await nas_client.prepare_live_nas_incident()
        else:
            storage_health = await nas_client.get_storage_health(
                simulate_incident=False
            )
        used_pct = float(storage_health.get("used_percent", 96.4))
        vol_path = str(storage_health.get("volume_path", config.nas_volume_path))
        recycle_gb = float(storage_health.get("recycle_bin_gb", 184.5))
        orphan_gb = float(storage_health.get("orphan_temp_gb", 112.0))
        reclaim_gb = float(storage_health.get("reclaimable_gb", 296.5))
        latency_ms = float(storage_health.get("io_latency_ms", 54.2))
        kept_list = storage_health.get("kept_backups", [])
        expired_list = storage_health.get("expired_backups_to_delete", [])
        total_backups_count = len(kept_list) + len(expired_list)

        incident = DetectedIncident(
            title=(
                f"[NAS_STORAGE_CRITICAL] Rétention dépassée & Quota Volume NAS '{vol_path}' ({used_pct}%) "
                f"sur DiskStation {config.nas_host} ({total_backups_count} backups présents, politique = garder les {config.nas_keep_last_backups} derniers)"
            ),
            severity=IncidentSeverity.CRITICAL,
            node=f"nas-{config.nas_host}",
            target_resource=vol_path,
            metric_value=f"{used_pct}% ({storage_health.get('used_gb')} Go / {storage_health.get('total_gb')} Go) | Rétention max: {config.nas_keep_last_backups} backups",
            failed_task_upid=f"NAS_STORAGE_CRITICAL:{config.nas_host}:{vol_path}",
            raw_error_logs=[
                f"CRITICAL: [NAS_STORAGE_CRITICAL] Share '{vol_path}' on Synology DiskStation {config.nas_host}:{config.nas_port} exceeded retention policy ({total_backups_count} backups present, keep_last={config.nas_keep_last_backups})",
                f"INFO: Kept latest {config.nas_keep_last_backups} backups (2026-01-15): {kept_list}",
                f"WARN: Expired backup(s) detected beyond retention N={config.nas_keep_last_backups}: {expired_list}",
                f"INFO: SMB Network Recycle Bin '{vol_path}/#recycle' consuming {recycle_gb} GB",
                f"WARN: High I/O latency ({latency_ms} ms) on storage exported to ESXi (esxi.example.invalid 'shared-datastore') and Proxmox VE (proxmox.example.invalid)",
            ],
            context_data={
                "incident_domain": "NAS_STORAGE_CRITICAL",
                "nas_host": config.nas_host,
                "nas_port": config.nas_port,
                "volume_path": vol_path,
                "retention_keep_last": config.nas_keep_last_backups,
                "kept_backups": storage_health.get("kept_backups", []),
                "expired_backups_to_delete": storage_health.get("expired_backups_to_delete", []),
                "used_percent": used_pct,
                "io_latency_ms": latency_ms,
                "recycle_bin_path": f"{vol_path}/#recycle",
                "recycle_bin_gb": recycle_gb,
                "orphan_temp_files": storage_health.get("orphan_temp_files", []),
                "orphan_temp_gb": orphan_gb,
                "reclaimable_gb": reclaim_gb,
                "cross_impact": {
                    "vmware_esxi": "Risque de gel I/O (stun) des VMs ESXi ('protected-directory-vm', 'demo-vm-02') sur esxi.example.invalid (datastore 'shared-datastore')",
                    "proxmox_ve": "Saturation du partage demo-backups recevant les archives .vma.zst.bca de Proxmox VE (proxmox.example.invalid)",
                },
                "protected_files": storage_health.get("protected_production_files", []),
            },
        )

        await emit(
            AgentEventLog(
                agent="SUPERVISOR",
                stage=WorkflowStage.SUPERVISING,
                level="WARN",
                message=(
                    f"🚨 [NAS_STORAGE_CRITICAL] Alerte sur `{config.nas_host}` ({vol_path} à {used_pct}%, latence {latency_ms} ms) : "
                    f"{reclaim_gb} Go verrouillés dans `#recycle` ({recycle_gb} Go) et fichiers `.tmp/.part` ({orphan_gb} Go). "
                    f"Impact croisé détecté sur ESXi `esxi.example.invalid` (`shared-datastore`) et Proxmox `proxmox.example.invalid` !"
                ),
                details=incident.context_data,
            )
        )
        return incident


supervisor_agent = SupervisorAgent()
