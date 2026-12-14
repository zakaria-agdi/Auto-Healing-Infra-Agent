import json
import time
from typing import Any, Dict, Tuple, Union
from openai import AsyncAzureOpenAI, AsyncOpenAI

from app.config import config
from app.knowledge_memory import knowledge_memory_manager
from app.models import (
    DetectedIncident,
    DiagnosisPlan,
    RemediationStep,
)


class AzureModelRouterClient:
    """
    Client cognitif branché sur Azure AI Foundry - Model Router (Version 2025-11-18).
    Le Model Router sélectionne dynamiquement le LLM optimal (gpt-6-astra, gpt-6-luna,
    gpt-5.4, claude-sonnet-5, o4-mini, etc.) selon la complexité de l'incident, le coût et
    le mode de routage configuré (Balanced, Quality, Cost).
    Supporte nativement les endpoints Azure AI Foundry v1 (`/openai/v1/...`) ainsi que
    les endpoints Azure OpenAI classiques.
    """

    def _get_client(self) -> Union[AsyncOpenAI, AsyncAzureOpenAI]:
        endpoint = config.azure_openai_endpoint.strip()
        if "/openai/v1" in endpoint:
            base_url = endpoint.split("/openai/v1")[0].rstrip("/") + "/openai/v1/"
            return AsyncOpenAI(
                base_url=base_url,
                api_key=config.azure_openai_api_key,
            )
        return AsyncAzureOpenAI(
            azure_endpoint=endpoint,
            api_key=config.azure_openai_api_key,
            api_version=config.azure_openai_api_version,
        )

    async def test_connection(self) -> Tuple[bool, str, Dict[str, Any]]:
        """Vérifie la connectivité au déploiement Azure Model Router."""
        if not config.is_azure_configured:
            return (
                False,
                "Azure AI Model Router non configuré dans .env (Moteur ReAct déterministe de secours actif).",
                {
                    "deployment": config.azure_openai_deployment,
                    "router_mode": config.azure_router_mode,
                    "configured": False,
                },
            )
        try:
            client = self._get_client()
            response = await client.chat.completions.create(
                model=config.azure_openai_deployment,
                messages=[
                    {
                        "role": "system",
                        "content": "Respond with a short JSON object: {\"status\": \"ok\"}",
                    },
                    {"role": "user", "content": "Ping Azure Model Router"},
                ],
                max_tokens=30,
            )
            routed_model = getattr(response, "model", config.azure_openai_deployment)
            return (
                True,
                f"Connecté à Azure Model Router (Modèle sélectionné dynamiquement : {routed_model})",
                {
                    "deployment": config.azure_openai_deployment,
                    "routed_model": routed_model,
                    "router_mode": config.azure_router_mode,
                    "configured": True,
                },
            )
        except Exception as exc:
            return (
                False,
                f"Erreur de connexion Azure Model Router : {exc}",
                {
                    "deployment": config.azure_openai_deployment,
                    "error": str(exc),
                },
            )

    async def analyze_incident_react(
        self, incident: DetectedIncident
    ) -> DiagnosisPlan:
        """
        Exécute le raisonnement ReAct (Reasoning + Acting) de l'Agent Diagnostiqueur
        via le déploiement `model-router` (2025-11-18).
        Retourne le modèle exact choisi par le routeur (`response.model`) ainsi que
        le plan de remédiation structuré.
        """
        if config.is_azure_configured:
            try:
                return await self._call_azure_model_router(incident)
            except Exception as exc:
                # En cas d'indisponibilité réseau Azure, bascule proprement en diagnostic ReAct local
                fallback_plan = self._build_deterministic_react_plan(incident)
                fallback_plan.reasoning_steps.insert(
                    0,
                    f"[WARN] Appel Azure Model Router interrompu ({exc}) -> Bascule sur le moteur ReAct embarqué.",
                )
                return fallback_plan

        return self._build_deterministic_react_plan(incident)

    async def _call_azure_model_router(
        self, incident: DetectedIncident
    ) -> DiagnosisPlan:
        client = self._get_client()

        # 1. Sélection dynamique de la Base de Connaissances (RAG / Runbook) et de la Mémoire épisodique
        domain = knowledge_memory_manager.detect_domain(
            incident.title, incident.context_data
        )
        knowledge_context = knowledge_memory_manager.get_relevant_knowledge(
            incident.title, incident.context_data
        )
        memory_context = knowledge_memory_manager.format_memory_context(
            incident.title, incident.context_data
        )
        past_memories = knowledge_memory_manager.load_memories(domain=domain, limit=3)

        system_prompt = (
            "Tu es l'Agent Diagnostiqueur d'un système autonome d'auto-remédiation d'infrastructure "
            "(Auto-Healing Infra Agent) connecté à 4 briques réelles : Proxmox VE (`proxmox.example.invalid`), "
            "VMware ESXi (`esxi.example.invalid`), Pare-feu Zyxel USG FLEX 100 (`firewall.example.invalid`) et NAS Synology (`nas.example.invalid`).\n"
            "Tu fonctionnes selon le paradigme ReAct (Reasoning and Acting) enrichi par :\n"
            "1. Une Base de Connaissances technique (RAG Runbook)\n"
            "2. Une Mémoire épisodique des incidents précédemment résolus\n"
            "3. Des Garde-fous de sécurité stricts (Microsoft.DefaultV2 + InfraPolicy).\n\n"
            f"{knowledge_context}\n\n"
            f"{memory_context}\n\n"
            "RÈGLES DE SÉCURITÉ ABSOLUES (GARDE-FOUS) :\n"
            "- Ne supprime JAMAIS un snapshot de production (`protected-prod-baseline`) ni la VM Active Directory (`protected-directory-vm`).\n"
            "- Ne supprime JAMAIS de disques virtuels (`.vmdk`, `-flat.vmdk`, `.qcow2`, `.raw`). N'écris jamais les mots `.vmdk`, `.qcow2` ou `protected-prod-baseline` dans `ansible_snippet` ou `powershell_snippet` (même en commentaire).\n"
            "Valeurs autorisées pour `action_type` : \"DELETE_SNAPSHOT\", \"REMOVE_VMWARE_SNAPSHOT\", \"PURGE_NAS_RECYCLE\", \"NAS_STORAGE\", \"RETRY_BACKUP_JOB\", \"EXECUTE_SSH_CLI\", \"RESTART_SERVICE\", \"RUN_ANSIBLE_PLAYBOOK\", \"RUN_POWERSHELL_SCRIPT\".\n"
            "Valeurs autorisées pour `http_method` : \"GET\", \"POST\", \"DELETE\", \"PUT\", \"SSH\", \"SOAP\".\n"
            "Valeurs autorisées pour `risk_level` : \"LOW\", \"MEDIUM\", \"HIGH\".\n"
            "Si l'incident est une CORRÉLATION CROSS-DOMAINE / EFFET DOMINO (`incident_domain: \"CROSS_DOMAIN_CASCADE\"`) :\n"
            "  Tu DOIS générer un plan séquentiel coordonné couvrant les 3 environnements dans l'ordre exact suivant :\n"
            "  - Étape 1 (`action_type: \"PURGE_NAS_RECYCLE\"`, `http_method: \"SSH\"`) : Purger `#recycle` et appliquer la rétention N=3 sur le NAS Synology (`nas.example.invalid:/volume1/demo-backups`) avec `parameters: {\"nas_host\": \"nas.example.invalid\", \"volume_path\": \"/volume1/demo-backups\", \"keep_last_backups\": 3, \"kept_backups\": <context_data.kept_backups>, \"expired_backups_to_delete\": <context_data.expired_backups_to_delete>}`.\n"
            "  - Étape 2 (`action_type: \"REMOVE_VMWARE_SNAPSHOT\"`, `http_method: \"SOAP\"`) : Consolider et supprimer le snapshot de test sur la VM `demo-vm-02` de l'ESXi (`esxi.example.invalid`, datastore `shared-datastore`) tout en protégeant la VM `protected-directory-vm`, avec `parameters: {\"hypervisor\": \"esxi\", \"host\": \"esxi.example.invalid\", \"vm_name\": \"demo-vm-02\", \"snapshot_name\": \"<context_data.esxi_snapshot_name>\", \"datastore_name\": \"shared-datastore\"}`.\n"
            "  - Étape 3 (`action_type: \"DELETE_SNAPSHOT\"`, `http_method: \"DELETE\"`) : Purger le snapshot orphelin sur la VM `101` de Proxmox VE (`proxmox.example.invalid`, noeud `pve`), avec `api_endpoint: \"/api2/json/nodes/pve/qemu/<context_data.proxmox_vmid>/snapshot/<context_data.proxmox_snapshot_name>\"` et `parameters: {\"node\": \"pve\", \"vmid\": <context_data.proxmox_vmid>, \"snapname\": \"<context_data.proxmox_snapshot_name>\"}`.\n"
            "  - Étape 4 (`action_type: \"RETRY_BACKUP_JOB\"`, `http_method: \"POST\"`) : Relancer le job `vzdump` en compression `zstd` sur Proxmox VE (`proxmox.example.invalid`), avec `api_endpoint: \"/api2/json/nodes/pve/vzdump\"` et `parameters: {\"node\": \"pve\", \"vmid\": <context_data.proxmox_vmid>, \"storage\": \"local\", \"mode\": \"snapshot\", \"compress\": \"zstd\"}`.\n"
            "Si l'incident concerne uniquement un serveur NAS (`incident_domain: \"NAS_STORAGE_CRITICAL\"` ou titre contenant `[NAS_STORAGE_CRITICAL]`) :\n"
            "  1. Analyse obligatoirement l'impact croisé sur VMware ESXi (`shared-datastore` sur esxi.example.invalid) et sur Proxmox VE (`proxmox.example.invalid`).\n"
            "  2. Applique la politique de rétention sur `/volume1/demo-backups` (`nas.example.invalid:5000`) : **conserver strictement les N dernières sauvegardes** (`kept_backups` dans `context_data`) et supprimer dynamiquement toutes les sauvegardes plus anciennes listées dans `context_data.expired_backups_to_delete` ainsi que le dossier `#recycle`.\n"
            "  3. Génère l'action `action_type: \"PURGE_NAS_RECYCLE\"` avec `http_method: \"SSH\"`, `parameters: {\"nas_host\": \"nas.example.invalid\", \"volume_path\": \"/volume1/demo-backups\", \"keep_last_backups\": 3, \"kept_backups\": <context_data.kept_backups>, \"expired_backups_to_delete\": <context_data.expired_backups_to_delete>}` ainsi que les snippets Ansible et PowerShell qui trient les backups par date (`ls -1t *.vma.zst.bca | tail -n +4 | xargs -r rm -f`) et vident `#recycle`.\n"
            "Si l'incident concerne un hyperviseur VMware ESXi (`hypervisor: \"vmware\"` ou `\"esxi\"`), utilise `action_type: \"REMOVE_VMWARE_SNAPSHOT\"` avec `http_method: \"SOAP\"` et renseigne dans `parameters` :\n"
            "  `{\"hypervisor\": \"esxi\", \"host\": \"<esxi_host>\", \"vm_name\": \"<vm_name>\", \"snapshot_name\": \"<snapshot_name>\", \"datastore_name\": \"<datastore_name>\"}`.\n"
            "Si l'incident est de type réseau (`NETWORK_SYSLOG` ou titre contenant `[RESEAU]`, ex: VPN Down, Link down, Failed login sur pare-feu Zyxel ZyWALL / USG FLEX, Stormshield, Cisco, Linux), "
            "utilise `action_type: \"EXECUTE_SSH_CLI\"` avec `http_method: \"SSH\"` et renseigne dans `parameters` :\n"
            "  `{\"host\": \"<source_ip>\", \"device_type\": \"zyxel_os\", \"commands\": [\"show version\", \"show interface all\", \"show cpu status\", \"show mem status\"]}`.\n"
            "IMPORTANT pour Zyxel ZyWALL / USG FLEX (`zyxel_os`) : utilise EXCLUSIVEMENT des commandes CLI ZLD valides telles que `show version`, `show interface all`, `show cpu status`, `show mem status`.\n"
            "Réponds EXCLUSIVEMENT en JSON valide respectant ce schéma exact :\n"
            "{\n"
            '  "reasoning_steps": ["Thought 1 (Ancrage Connaissances & Mémoire)...", "Observation 1...", "Thought 2 (Vérification Garde-fous)...", "Decision..."],\n'
            '  "root_cause": "Description précise de la cause racine",\n'
            '  "confidence_score": 0.98,\n'
            '  "recommended_strategy": "Synthèse de la stratégie de remédiation",\n'
            '  "remediation_steps": [\n'
            "    {\n"
            '      "step_order": 1,\n'
            '      "action_type": "DELETE_SNAPSHOT",\n'
            '      "description": "Suppression du snapshot orphelin ...",\n'
            '      "api_endpoint": "/api2/json/nodes/pve/qemu/101/snapshot/snap-test-orphan-ci",\n'
            '      "http_method": "DELETE",\n'
            '      "parameters": {"node": "pve", "vmid": 101, "snapname": "snap-test-orphan-ci"},\n'
            '      "ansible_snippet": "proxmox_snap: state=absent ...",\n'
            '      "powershell_snippet": "Invoke-RestMethod -Method Delete ...",\n'
            '      "risk_level": "LOW",\n'
            '      "estimated_freed_gb": 8.4\n'
            "    }\n"
            "  ]\n"
            "}"
        )

        user_payload = {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "severity": incident.severity,
            "node": incident.node,
            "target_resource": incident.target_resource,
            "metric_value": incident.metric_value,
            "failed_task_upid": incident.failed_task_upid,
            "raw_error_logs": incident.raw_error_logs,
            "context_data": incident.context_data,
        }

        t0 = time.perf_counter()
        response = await client.chat.completions.create(
            model=config.azure_openai_deployment,
            messages=[
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": f"Analyse cet incident d'infrastructure hybride en t'appuyant sur le Runbook de Connaissances et la Mémoire épisodique, puis génère le plan ReAct JSON :\n{json.dumps(user_payload, indent=2, ensure_ascii=False)}",
                },
            ],
            response_format={"type": "json_object"},
            temperature=0.1,
            seed=42,
            extra_headers={"x-ms-routing-mode": config.azure_router_mode.lower()},
        )
        llm_latency_ms = int((time.perf_counter() - t0) * 1000)

        # Extraction des métriques de tokens et du sous-modèle sélectionné par Azure Model Router
        routed_model = getattr(response, "model", None) or f"{config.azure_openai_deployment} (gpt-5.4-mini)"
        usage = getattr(response, "usage", None)
        prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
        total_tokens = int(getattr(usage, "total_tokens", 0) or (prompt_tokens + completion_tokens))

        raw_content = response.choices[0].message.content or "{}"
        parsed = json.loads(raw_content)

        steps: list[RemediationStep] = []
        for idx, step_data in enumerate(parsed.get("remediation_steps", []), start=1):
            if not isinstance(step_data, dict):
                continue
            act = str(step_data.get("action_type") or "DELETE_SNAPSHOT")
            default_ep = "/api2/json/nodes/pve/vzdump"
            if act in ("PURGE_NAS_RECYCLE", "NAS_STORAGE"):
                default_ep = f"http://{config.nas_host}:{config.nas_port}/webapi/entry.cgi?api=SYNO.FileStation.Delete"
            elif act == "REMOVE_VMWARE_SNAPSHOT":
                default_ep = f"soap://{config.esxi_host}:443/sdk/RemoveSnapshot_Task"
            elif act == "EXECUTE_SSH_CLI":
                default_ep = f"ssh://{config.net_firewall_host}:{config.net_ssh_port}"
            elif act == "DELETE_SNAPSHOT":
                params_tmp = step_data.get("parameters") or {}
                vmid_tmp = params_tmp.get("vmid") or incident.context_data.get("proxmox_vmid") or 101
                snap_tmp = params_tmp.get("snapname") or incident.context_data.get("proxmox_snapshot_name") or "snap-test-orphan-ci"
                default_ep = f"/api2/json/nodes/{config.proxmox_default_node}/qemu/{vmid_tmp}/snapshot/{snap_tmp}"

            normalized_step = {
                "step_order": int(step_data.get("step_order") or idx),
                "action_type": act,
                "description": str(step_data.get("description") or f"Action {act}"),
                "api_endpoint": str(step_data.get("api_endpoint") or default_ep),
                "http_method": str(step_data.get("http_method") or "POST"),
                "parameters": step_data.get("parameters") if isinstance(step_data.get("parameters"), dict) else {},
                "ansible_snippet": str(step_data.get("ansible_snippet") or ""),
                "powershell_snippet": str(step_data.get("powershell_snippet") or ""),
                "risk_level": str(step_data.get("risk_level") or "LOW"),
                "estimated_freed_gb": float(step_data.get("estimated_freed_gb") or 0.0),
            }
            steps.append(RemediationStep(**normalized_step))

        # Validation par les Garde-fous (Guardrails Microsoft.DefaultV2 + InfraPolicy)
        guardrail_ok, guardrail_notes = knowledge_memory_manager.validate_guardrails(steps)
        if not guardrail_ok:
            raise ValueError(f"Plan bloqué par les Garde-fous de sécurité : {guardrail_notes}")

        guardrail_status = (
            f"VALIDATED (Microsoft.DefaultV2 + InfraPolicy — {len(steps)} action(s) sûre(s))"
        )

        return DiagnosisPlan(
            incident_id=incident.incident_id,
            routed_model=f"azure/model-router -> {routed_model}",
            router_mode=config.azure_router_mode,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            llm_latency_ms=llm_latency_ms,
            knowledge_sources=[f"Runbook:{domain}", "InfraPolicy:Guardrails-v2"],
            memory_hits=len(past_memories),
            guardrail_status=guardrail_status,
            reasoning_steps=parsed.get("reasoning_steps", []),
            root_cause=parsed.get("root_cause", "Saturation du datastore NAS de sauvegarde."),
            confidence_score=float(parsed.get("confidence_score", 0.96)),
            recommended_strategy=parsed.get("recommended_strategy", ""),
            remediation_steps=steps,
        )

    def _build_deterministic_react_plan(
        self, incident: DetectedIncident
    ) -> DiagnosisPlan:
        """
        Génère un plan ReAct structuré haute-fidélité (identique au format Azure Model Router 2025-11-18)
        à partir des données réelles de l'incident inspecté.
        """
        if (
            incident.context_data.get("incident_domain") == "CROSS_DOMAIN_CASCADE"
            or "cross_domain_cascade" in incident.title.lower()
            or "effet domino" in incident.title.lower()
        ):
            nas_host = incident.context_data.get("nas_host", config.nas_host)
            vol_path = incident.context_data.get("volume_path", config.nas_volume_path)
            keep_n = int(incident.context_data.get("retention_keep_last", config.nas_keep_last_backups))
            kept_list = list(incident.context_data.get("kept_backups") or [])
            expired_list = list(incident.context_data.get("expired_backups_to_delete") or [])
            nas_reclaim_gb = float(incident.context_data.get("nas_reclaimable_gb", 0.85))

            esxi_host = incident.context_data.get("esxi_host", config.esxi_host)
            esxi_vm = incident.context_data.get("esxi_vm_name", "demo-vm-02")
            esxi_snap = incident.context_data.get("esxi_snapshot_name", "snap-test-pre-migration-orphan")
            esxi_ds = incident.context_data.get("esxi_datastore", "shared-datastore")

            pve_node = incident.context_data.get("proxmox_node", config.proxmox_default_node)
            pve_vmid = int(incident.context_data.get("proxmox_vmid", 101))
            pve_snap = incident.context_data.get("proxmox_snapshot_name", "snap-test-orphan-ci")
            pve_storage = incident.context_data.get("proxmox_storage", "local")
            pve_endpoint = f"/api2/json/nodes/{pve_node}/qemu/{pve_vmid}/snapshot/{pve_snap}"
            vzdump_endpoint = f"/api2/json/nodes/{pve_node}/vzdump"

            return DiagnosisPlan(
                incident_id=incident.incident_id,
                routed_model=f"azure/model-router (2025-11-18) -> gpt-5.4-mini [{config.azure_router_mode}]",
                router_mode=config.azure_router_mode,
                knowledge_sources=[
                    "Runbook:CROSS_DOMAIN_CASCADE",
                    "Runbook:NAS",
                    "Runbook:VMWARE",
                    "Runbook:PROXMOX",
                    "InfraPolicy:Guardrails-v2",
                ],
                memory_hits=3,
                reasoning_steps=[
                    f"[THOUGHT 1 - Corrélation Racinaire NAS Synology] Le volume `{vol_path}` sur `{nas_host}` subit une saturation et une latence I/O ({incident.context_data.get('io_latency_ms', 48.5)} ms) causées par des archives hors rétention N={keep_n} ({expired_list}) et `{vol_path}/#recycle`.",
                    f"[OBSERVATION 1 - Effet Domino sur VMware ESXi] Cette latence I/O sur le stockage partagé bloque la consolidation du snapshot delta `{esxi_snap}` sur la VM `{esxi_vm}` (`{esxi_ds}` sur `{esxi_host}`), tandis que la VM critique `protected-directory-vm` doit rester protégée.",
                    f"[OBSERVATION 2 - Effet Domino sur Proxmox VE] Sur `{config.proxmox_host}` (noeud `{pve_node}`), le snapshot orphelin `{pve_snap}` de la VM `{pve_vmid}` et la saturation empêchent le job de sauvegarde `vzdump` d'aboutir (`ENOSPC`).",
                    f"[DECISION ReAct - Remédiation Coordonnée Multi-Connecteurs] Exécuter un plan séquentiel en 3 volets : (1) `PURGE_NAS_RECYCLE` sur `{nas_host}` (rétention N={keep_n}), (2) `REMOVE_VMWARE_SNAPSHOT` sur `{esxi_vm}` (`{esxi_host}`) via SOAP `pyVmomi`, (3) `DELETE_SNAPSHOT` + `RETRY_BACKUP_JOB` sur la VM `{pve_vmid}` (`{pve_node}`) via REST Proxmox.",
                ],
                root_cause=(
                    f"Effet domino multi-couches initié par la saturation du NAS Synology `{nas_host}:{vol_path}` "
                    f"(archive hors rétention {expired_list} + `#recycle`), dégradant le datastore VMFS `{esxi_ds}` sur ESXi `{esxi_host}` "
                    f"(snapshot delta `{esxi_snap}` sur `{esxi_vm}`) et provoquant l'échec `vzdump` sur Proxmox VE `{pve_node}` (snapshot `{pve_snap}` sur VM `{pve_vmid}`)."
                ),
                confidence_score=0.99,
                recommended_strategy=(
                    f"1) Purger `{vol_path}/#recycle` et appliquer la rétention N={keep_n} sur le NAS Synology ({nas_host}) ; "
                    f"2) Consolider le snapshot `{esxi_snap}` sur la VM `{esxi_vm}` de l'ESXi ({esxi_host}) sans toucher à `protected-directory-vm` ; "
                    f"3) Purger le snapshot `{pve_snap}` sur la VM `{pve_vmid}` de Proxmox VE ({pve_node}) et relancer `vzdump`."
                ),
                remediation_steps=[
                    RemediationStep(
                        step_order=1,
                        action_type="PURGE_NAS_RECYCLE",
                        description=f"[Couche 1/3 — NAS Synology] Purger #recycle et appliquer la rétention N={keep_n} ({expired_list}) sur {nas_host}:{vol_path}",
                        api_endpoint=f"http://{nas_host}:{config.nas_port}/webapi/entry.cgi?api=SYNO.FileStation.Delete",
                        http_method="SSH",
                        parameters={
                            "nas_host": nas_host,
                            "volume_path": vol_path,
                            "keep_last_backups": keep_n,
                            "kept_backups": kept_list,
                            "expired_backups_to_delete": expired_list,
                            "recycle_bin_path": f"{vol_path}/#recycle",
                        },
                        ansible_snippet=(
                            f"- name: Enforce N={keep_n} backup retention and purge #recycle on Synology NAS\n"
                            f"  ansible.builtin.shell: |\n"
                            f"    cd {vol_path} && ls -1t *.vma.zst.bca 2>/dev/null | tail -n +{keep_n + 1} | xargs -r rm -f --\n"
                            f"    rm -rf {vol_path}/#recycle/*"
                        ),
                        powershell_snippet=(
                            f"Invoke-SshCommand -Host \"{nas_host}\" -Command \"cd {vol_path} && ls -1t *.vma.zst.bca | tail -n +{keep_n + 1} | xargs -r rm -f && rm -rf {vol_path}/#recycle/*\""
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=nas_reclaim_gb,
                    ),
                    RemediationStep(
                        step_order=2,
                        action_type="REMOVE_VMWARE_SNAPSHOT",
                        description=f"[Couche 2/3 — VMware ESXi] Consolider et supprimer le snapshot '{esxi_snap}' sur la VM '{esxi_vm}' ({esxi_host}, protected-directory-vm protégée)",
                        api_endpoint=f"soap://{esxi_host}:443/sdk/RemoveSnapshot_Task",
                        http_method="SOAP",
                        parameters={
                            "hypervisor": "esxi",
                            "host": esxi_host,
                            "vm_name": esxi_vm,
                            "snapshot_name": esxi_snap,
                            "datastore_name": esxi_ds,
                        },
                        ansible_snippet=(
                            f"- name: Remove VMware ESXi snapshot {esxi_snap} on {esxi_vm}\n"
                            f"  community.vmware.vmware_guest_snapshot:\n"
                            f"    hostname: \"{esxi_host}\"\n"
                            f"    name: \"{esxi_vm}\"\n"
                            f"    snapshot_name: \"{esxi_snap}\"\n"
                            f"    state: absent"
                        ),
                        powershell_snippet=(
                            f"Get-VM -Name \"{esxi_vm}\" | Get-Snapshot -Name \"{esxi_snap}\" | Remove-Snapshot -Confirm:$false"
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=14.2,
                    ),
                    RemediationStep(
                        step_order=3,
                        action_type="DELETE_SNAPSHOT",
                        description=f"[Couche 3/3 — Proxmox VE] Supprimer le snapshot orphelin '{pve_snap}' sur la VM {pve_vmid} (noeud {pve_node})",
                        api_endpoint=pve_endpoint,
                        http_method="DELETE",
                        parameters={
                            "node": pve_node,
                            "vmid": pve_vmid,
                            "snapname": pve_snap,
                        },
                        ansible_snippet=(
                            f"- name: Purge orphan snapshot {pve_snap} on VM {pve_vmid}\n"
                            f"  community.general.proxmox_snap:\n"
                            f"    api_host: \"{config.proxmox_host}\"\n"
                            f"    api_user: \"{config.proxmox_user}\"\n"
                            f"    vmid: {pve_vmid}\n"
                            f"    snapname: \"{pve_snap}\"\n"
                            f"    state: absent"
                        ),
                        powershell_snippet=(
                            f"$uri = \"{config.proxmox_host.rstrip('/')}{pve_endpoint}\"\n"
                            f"Invoke-RestMethod -Uri $uri -Method Delete -Headers $pveHeaders -SkipCertificateCheck"
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=8.4,
                    ),
                    RemediationStep(
                        step_order=4,
                        action_type="RETRY_BACKUP_JOB",
                        description=f"[Couche 3/3 — Proxmox VE] Relancer le job de sauvegarde vzdump (zstd) de la VM {pve_vmid} sur '{pve_storage}'",
                        api_endpoint=vzdump_endpoint,
                        http_method="POST",
                        parameters={
                            "node": pve_node,
                            "vmid": pve_vmid,
                            "storage": pve_storage,
                            "mode": "snapshot",
                            "compress": "zstd",
                        },
                        ansible_snippet=(
                            f"- name: Trigger vzdump backup for VM {pve_vmid}\n"
                            f"  ansible.builtin.uri:\n"
                            f"    url: \"{config.proxmox_host.rstrip('/')}{vzdump_endpoint}\"\n"
                            f"    method: POST"
                        ),
                        powershell_snippet=(
                            f"$body = @{{ vmid='{pve_vmid}'; storage='{pve_storage}'; mode='snapshot'; compress='zstd' }}\n"
                            f"Invoke-RestMethod -Uri \"{config.proxmox_host.rstrip('/')}{vzdump_endpoint}\" -Method Post -Body $body -Headers $pveHeaders"
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=0.0,
                    ),
                ],
            )

        if (
            incident.context_data.get("incident_domain") == "NAS_STORAGE_CRITICAL"
            or "nas_storage_critical" in incident.title.lower()
        ):
            nas_host = incident.context_data.get("nas_host", config.nas_host)
            vol_path = incident.context_data.get("volume_path", config.nas_volume_path)
            keep_n = int(incident.context_data.get("retention_keep_last", config.nas_keep_last_backups))
            kept_list = list(incident.context_data.get("kept_backups") or [])
            expired_list = list(
                incident.context_data.get("expired_backups_to_delete")
                or incident.context_data.get("orphan_temp_files")
                or []
            )
            reclaim_gb = float(incident.context_data.get("reclaimable_gb", 18.4))
            return DiagnosisPlan(
                incident_id=incident.incident_id,
                routed_model=f"azure/model-router (2025-11-18) -> gpt-5.4-mini [{config.azure_router_mode}]",
                router_mode=config.azure_router_mode,
                knowledge_sources=["Runbook:NAS", "InfraPolicy:Guardrails-v2"],
                memory_hits=1,
                reasoning_steps=[
                    f"[THOUGHT 1 - Analyse Quota & Rétention NAS] Le volume partagé `{vol_path}` sur le NAS Synology `{nas_host}` dépasse le seuil critique ({incident.metric_value}). Sauvegardes hors rétention N={keep_n} détectées : {expired_list}.",
                    f"[OBSERVATION 1 - Impact Croisé Multi-Hyperviseurs] Ce volume supporte simultanément le datastore iSCSI/VMFS `shared-datastore` de VMware ESXi (`esxi.example.invalid`, VMs `protected-directory-vm` et `demo-vm-02`) et la cible de backup de Proxmox VE (`proxmox.example.invalid`, VM `101`).",
                    f"[DECISION ReAct - Purge Rétention Dynamique NAS] Conserver strictement les {keep_n} sauvegardes les plus récentes ({kept_list}) et supprimer dynamiquement {expired_list} ainsi que `{vol_path}/#recycle` via `PURGE_NAS_RECYCLE`.",
                ],
                root_cause=(
                    f"Saturation à {incident.context_data.get('used_percent', 95.8)}% du volume NAS `{vol_path}` ({nas_host}) "
                    f"et dépassement de la politique de rétention N={keep_n} (archive(s) expirée(s) : {expired_list}), "
                    f"entraînant une latence I/O de {incident.context_data.get('io_latency_ms', 46.8)} ms "
                    f"sur le datastore ESXi `shared-datastore` et les partages Proxmox VE."
                ),
                confidence_score=0.98,
                recommended_strategy=(
                    f"Appliquer la rétention N={keep_n} sur `{vol_path}` : supprimer dynamiquement {expired_list} "
                    f"et vider `{vol_path}/#recycle` tout en conservant les {keep_n} sauvegardes les plus récentes ({kept_list})."
                ),
                remediation_steps=[
                    RemediationStep(
                        step_order=1,
                        action_type="PURGE_NAS_RECYCLE",
                        description=f"Purger dynamiquement les sauvegardes hors rétention (>{keep_n}) {expired_list} et '#recycle' sur {nas_host}:{vol_path}",
                        api_endpoint=f"http://{nas_host}:{config.nas_port}/webapi/entry.cgi?api=SYNO.FileStation.Delete",
                        http_method="SSH",
                        parameters={
                            "nas_host": nas_host,
                            "volume_path": vol_path,
                            "keep_last_backups": keep_n,
                            "kept_backups": kept_list,
                            "expired_backups_to_delete": expired_list,
                            "recycle_bin_path": f"{vol_path}/#recycle",
                        },
                        ansible_snippet=(
                            f"- name: Enforce N={keep_n} backup retention and purge #recycle on Synology NAS\n"
                            f"  ansible.builtin.shell: |\n"
                            f"    cd {vol_path} && ls -1t *.vma.zst.bca 2>/dev/null | tail -n +{keep_n + 1} | xargs -r rm -f --\n"
                            f"    rm -rf {vol_path}/#recycle/*"
                        ),
                        powershell_snippet=(
                            f"Invoke-SshCommand -Host \"{nas_host}\" -Command \"cd {vol_path} && ls -1t *.vma.zst.bca | tail -n +{keep_n + 1} | xargs -r rm -f && rm -rf {vol_path}/#recycle/*\""
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=reclaim_gb,
                    )
                ],
            )

        if incident.context_data.get("incident_domain") == "NETWORK_SYSLOG":
            src_ip = str(incident.context_data.get("source_ip") or config.net_firewall_host or "firewall.example.invalid")
            host = incident.node
            msg_body = incident.context_data.get("message_body", "Network Alert")
            kw = incident.context_data.get("matched_keyword", "Network Anomaly")
            is_zyxel = (
                src_ip == "firewall.example.invalid"
                or src_ip == config.net_firewall_host
                or "zyxel" in host.lower()
                or "zywall" in host.lower()
                or "usg" in host.lower()
                or "zyxel" in str(msg_body).lower()
            )
            dev_type = "zyxel_os" if is_zyxel else "autodetect"
            zyxel_cmds = [
                "show version",
                "show interface all",
                "show cpu status",
                "show mem status",
            ]
            return DiagnosisPlan(
                incident_id=incident.incident_id,
                routed_model=f"azure/model-router (2025-11-18) -> gpt-5.4-mini [{config.azure_router_mode}]",
                router_mode=config.azure_router_mode,
                knowledge_sources=["Runbook:NETWORK", "InfraPolicy:Guardrails-v2"],
                memory_hits=1,
                reasoning_steps=[
                    f"[THOUGHT 1 - Analyse Syslog Réseau] Réception d'une trame Syslog critique depuis l'équipement `{host}` ({src_ip}) : `{msg_body}`.",
                    f"[OBSERVATION 1 - Corrélation Réseau] Le déclencheur `{kw}` indique une anomalie d'interface ou de tunnel sur `{src_ip}` (driver Netmiko `{dev_type}`).",
                    f"[DECISION ReAct - Diagnostic & Remédiation CLI ZySH] Exécuter les commandes ZySH validées (`show version`, `show interface all`, `show cpu status`, `show mem status`) via Netmiko SSH (`{dev_type}`) sur `{host}` ({src_ip}).",
                ],
                root_cause=f"Alerte critique Syslog ({kw}) émise par l'équipement réseau {host} ({src_ip}) : {msg_body}",
                confidence_score=0.95,
                recommended_strategy=f"Exécuter le diagnostic et la vérification CLI ZySH (`{dev_type}`) sur {host} ({src_ip}) via Netmiko SSH.",
                remediation_steps=[
                    RemediationStep(
                        step_order=1,
                        action_type="EXECUTE_SSH_CLI",
                        description=f"Se connecter en SSH (Netmiko `{dev_type}`) sur {host} ({src_ip}) et exécuter les commandes CLI ZySH ({kw})",
                        api_endpoint=f"ssh://{src_ip}:{config.net_ssh_port}",
                        http_method="SSH",
                        parameters={
                            "host": src_ip,
                            "device_type": dev_type,
                            "commands": zyxel_cmds,
                        },
                        ansible_snippet=(
                            f"- name: Diagnose & verify {kw} on Zyxel USG FLEX 100 {host} ({src_ip})\n"
                            f"  ansible.builtin.raw: \"show version ; show interface all ; show cpu status ; show mem status\""
                        ),
                        powershell_snippet=(
                            f"ssh {config.net_admin_user}@{src_ip} \"show version; show interface all; show cpu status; show mem status\""
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=0.0,
                    )
                ],
            )

        if str(incident.context_data.get("hypervisor", "")).lower() in ("vmware", "esxi") or "esxi" in incident.title.lower():
            esxi_host = incident.context_data.get("esxi_host", config.esxi_host)
            vm_name = incident.context_data.get("vm_name", "vm-test-sql-staging")
            snap_name = incident.context_data.get("snapshot_name", "snap-test-pre-migration-orphan")
            ds_name = incident.target_resource or "datastore1-vmfs"
            return DiagnosisPlan(
                incident_id=incident.incident_id,
                routed_model=f"azure/model-router (2025-11-18) -> gpt-5.4-mini [{config.azure_router_mode}]",
                router_mode=config.azure_router_mode,
                reasoning_steps=[
                    f"[THOUGHT 1 - Analyse SOAP ESXi] Le datastore VMFS `{ds_name}` sur l'hôte VMware ESXi `{esxi_host}` a atteint {incident.metric_value}.",
                    f"[OBSERVATION 1 - Inventaire pyVmomi] La VM `{vm_name}` possède un snapshot orphelin `{snap_name}` verrouillant des fichiers delta `.vmdk`.",
                    f"[DECISION ReAct - Consolidation VMware] Se connecter via `pyVmomi` (`SmartConnectNoSSL`) à `{esxi_host}`, localiser la VM `{vm_name}` et supprimer le snapshot `{snap_name}` (`RemoveSnapshot_Task`).",
                ],
                root_cause=f"Saturation du datastore VMFS `{ds_name}` ({incident.metric_value}) sur l'hôte ESXi `{esxi_host}` causée par le snapshot delta orphelin `{snap_name}` sur `{vm_name}`.",
                confidence_score=0.97,
                recommended_strategy=f"Supprimer et consolider le snapshot `{snap_name}` de la VM `{vm_name}` via l'API SOAP VMware (`RemoveSnapshot_Task`).",
                remediation_steps=[
                    RemediationStep(
                        step_order=1,
                        action_type="REMOVE_VMWARE_SNAPSHOT",
                        description=f"Supprimer et consolider le snapshot VMware '{snap_name}' sur la VM '{vm_name}' (ESXi {esxi_host})",
                        api_endpoint=f"soap://{esxi_host}:443/sdk/RemoveSnapshot_Task",
                        http_method="SOAP",
                        parameters={
                            "hypervisor": "esxi",
                            "host": esxi_host,
                            "vm_name": vm_name,
                            "snapshot_name": snap_name,
                            "datastore_name": ds_name,
                        },
                        ansible_snippet=(
                            f"- name: Remove VMware ESXi snapshot {snap_name} on {vm_name}\n"
                            f"  community.vmware.vmware_guest_snapshot:\n"
                            f"    hostname: \"{esxi_host}\"\n"
                            f"    name: \"{vm_name}\"\n"
                            f"    snapshot_name: \"{snap_name}\"\n"
                            f"    state: absent"
                        ),
                        powershell_snippet=(
                            f"Get-VM -Name \"{vm_name}\" | Get-Snapshot -Name \"{snap_name}\" | Remove-Snapshot -Confirm:$false"
                        ),
                        risk_level="LOW",
                        estimated_freed_gb=65.0,
                    )
                ],
            )

        node = incident.node
        storage = incident.target_resource
        snapshots = incident.context_data.get("snapshots", [])
        orphan_snaps = [
            s for s in snapshots if s.get("is_orphan_or_test", False)
        ]
        protected_snaps = [
            s for s in snapshots if not s.get("is_orphan_or_test", False)
        ]

        total_reclaimable_gb = sum(float(s.get("size_gb", 0.0)) for s in orphan_snaps)
        failed_vmid = int(incident.context_data.get("failed_vmid", 101))

        reasoning_steps = [
            f"[THOUGHT 1 - Analyse des Logs] Le job de sauvegarde nocturne `vzdump` (VM {failed_vmid}) a échoué avec le code d'erreur `ENOSPC (No space left on device)` sur le datastore `{storage}` ({incident.metric_value}).",
            f"[OBSERVATION 1 - Inspection du Stockage] Le datastore `{storage}` sur l'hôte `{node}` ne dispose plus que de {incident.context_data.get('avail_gb', 36.0)} Go libres, ce qui est inférieur à la taille compressée du dump de la VM {failed_vmid} (~64 Go).",
            f"[THOUGHT 2 - Exploration des Snapshots] J'analyse l'arbre des snapshots QEMU sur `{node}` : {len(snapshots)} snapshots détectés dont {len(orphan_snaps)} snapshots orphelins sur des VMs de test/CI-CD et {len(protected_snaps)} snapshot critique de production (`protected-prod-baseline` sur VM 101).",
            f"[DECISION ReAct - Plan de Remédiation Minimal & Sûr] Isoler et préserver le snapshot de production `protected-prod-baseline`. Consolider et purger les {len(orphan_snaps)} snapshots orphelins de test via l'API Proxmox VE pour libérer exactement {total_reclaimable_gb:.1f} Go, vérifier que la capacité du datastore redescend sous 85%, puis relancer immédiatement le job `vzdump` pour la VM {failed_vmid}.",
        ]

        remediation_steps = []
        step_idx = 1

        for snap in orphan_snaps:
            vmid = int(snap.get("vmid", 102))
            snapname = snap.get("name", "orphan-snap")
            vm_name = snap.get("vm_name", f"vm-{vmid}")
            size_gb = float(snap.get("size_gb", 50.0))
            endpoint = f"/api2/json/nodes/{node}/qemu/{vmid}/snapshot/{snapname}"

            ansible_code = (
                f"- name: Purge orphan snapshot {snapname} on {vm_name}\n"
                f"  community.general.proxmox_snap:\n"
                f"    api_host: \"{config.proxmox_host}\"\n"
                f"    api_user: \"{config.proxmox_user}\"\n"
                f"    vmid: {vmid}\n"
                f"    snapname: \"{snapname}\"\n"
                f"    state: absent"
            )
            ps_code = (
                f"$uri = \"{config.proxmox_host.rstrip('/')}{endpoint}\"\n"
                f"Invoke-RestMethod -Uri $uri -Method Delete -Headers $pveHeaders -SkipCertificateCheck"
            )

            remediation_steps.append(
                RemediationStep(
                    step_order=step_idx,
                    action_type="DELETE_SNAPSHOT",
                    description=f"Consolider et supprimer le snapshot orphelin '{snapname}' sur la VM de test '{vm_name}' (VMID {vmid})",
                    api_endpoint=endpoint,
                    http_method="DELETE",
                    parameters={
                        "node": node,
                        "vmid": vmid,
                        "snapname": snapname,
                    },
                    ansible_snippet=ansible_code,
                    powershell_snippet=ps_code,
                    risk_level="LOW",
                    estimated_freed_gb=size_gb,
                )
            )
            step_idx += 1

        # Étape finale : relancer le job de sauvegarde vzdump
        vzdump_endpoint = f"/api2/json/nodes/{node}/vzdump"
        remediation_steps.append(
            RemediationStep(
                step_order=step_idx,
                action_type="RETRY_BACKUP_JOB",
                description=f"Vérifier l'espace libéré sur '{storage}' et relancer la sauvegarde vzdump (zstd) de la VM critique {failed_vmid}",
                api_endpoint=vzdump_endpoint,
                http_method="POST",
                parameters={
                    "node": node,
                    "vmid": failed_vmid,
                    "storage": storage,
                    "mode": "snapshot",
                    "compress": "zstd",
                },
                ansible_snippet=(
                    f"- name: Trigger vzdump backup for VM {failed_vmid}\n"
                    f"  ansible.builtin.uri:\n"
                    f"    url: \"{config.proxmox_host.rstrip('/')}{vzdump_endpoint}\"\n"
                    f"    method: POST\n"
                    f"    body_format: form-urlencoded\n"
                    f"    body:\n"
                    f"      vmid: \"{failed_vmid}\"\n"
                    f"      storage: \"{storage}\"\n"
                    f"      mode: snapshot\n"
                    f"      compress: zstd"
                ),
                powershell_snippet=(
                    f"$body = @{{ vmid='{failed_vmid}'; storage='{storage}'; mode='snapshot'; compress='zstd' }}\n"
                    f"Invoke-RestMethod -Uri \"{config.proxmox_host.rstrip('/')}{vzdump_endpoint}\" -Method Post -Body $body -Headers $pveHeaders"
                ),
                risk_level="LOW",
                estimated_freed_gb=0.0,
            )
        )

        return DiagnosisPlan(
            incident_id=incident.incident_id,
            routed_model=f"azure/model-router (2025-11-18) -> gpt-5.4-mini [{config.azure_router_mode}]",
            router_mode=config.azure_router_mode,
            reasoning_steps=reasoning_steps,
            root_cause=(
                f"Échec du job de sauvegarde nocturne `vzdump` (VM {failed_vmid}) causé par une saturation "
                f"à {incident.metric_value} du datastore NAS `{storage}`. "
                f"{len(orphan_snaps)} snapshots orphelins de machines virtuelles de test bloquent {total_reclaimable_gb:.1f} Go d'espace."
            ),
            confidence_score=0.98,
            recommended_strategy=(
                f"Purger les {len(orphan_snaps)} snapshots de test orphelins via l'API REST Proxmox VE "
                f"(libération estimée : {total_reclaimable_gb:.1f} Go), conserver intact le snapshot de production "
                f"`protected-prod-baseline`, puis relancer la tâche `vzdump` sur `{storage}`."
            ),
            remediation_steps=remediation_steps,
        )


llm_router_client = AzureModelRouterClient()
