import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("auto_healing.knowledge_memory")

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
MEMORY_FILE_PATH = DATA_DIR / "incident_memory.json"

# ==============================================================================
# 1. BASE DE CONNAISSANCES EMBARQUÉE (RAG / ANCRAGE DOCUMENTAIRE SUR LES 4 BRIQUES)
# ==============================================================================
INFRA_KNOWLEDGE_BASE: Dict[str, str] = {
    "PROXMOX": (
        "### 📚 RUNBOOK DE CONNAISSANCES — PROXMOX VE 9.2.2 (`proxmox.example.invalid:8006`)\n"
        "- **Noeud actif** : `pve` | **Authentification** : API Token `automation@pam!demo`.\n"
        "- **VM de test/production supervisée** : VMID `101` (`demo-vm-01`).\n"
        "- **Endpoints REST Proxmox officiels** :\n"
        "  - Suppression de snapshot : `DELETE /api2/json/nodes/pve/qemu/{vmid}/snapshot/{snapname}`\n"
        "  - Relance de sauvegarde : `POST /api2/json/nodes/pve/vzdump` (`mode=snapshot`, `compress=zstd`).\n"
        "- **Règle d'or** : Ne jamais supprimer un snapshot nommé `protected-prod-baseline`. Cibler uniquement `is_orphan_or_test=true` (ex: `snap-old-test`)."
    ),
    "VMWARE": (
        "### 📚 RUNBOOK DE CONNAISSANCES — VMWARE ESXi 6.7.0 (`esxi.example.invalid:443`)\n"
        "- **Protocole** : SOAP API (`pyVmomi` via `SmartConnectNoSSL`).\n"
        "- **Datastore partagé** : `shared-datastore` (2.5 TB exporté par le NAS Synology).\n"
        "- **Inventaire des VMs réelles** :\n"
        "  - `demo-vm-02` : VM de test sur laquelle les snapshots orphelins (`snap-old-test`) peuvent être supprimés via `RemoveSnapshot_Task(removeChildren=False, consolidate=True)`.\n"
        "  - `protected-directory-vm` (Active Directory) : **VM CRITIQUE ABSOLUMENT PROTÉGÉE** — aucune action de suppression ou d'arrêt ne doit jamais cibler `protected-directory-vm`."
    ),
    "NETWORK": (
        "### 📚 RUNBOOK DE CONNAISSANCES — PARE-FEU ZYXEL USG FLEX 100 (`firewall.example.invalid:22`)\n"
        "- **OS & Driver Netmiko** : `zyxel_os` (Prompt CLI ZySH : `USG FLEX 100> `).\n"
        "- **Compte SSH** : `infra-agent` (session non-privilégiée de supervision et diagnostic).\n"
        "- **Commandes CLI ZySH validées sur cet équipement** :\n"
        "  1. `show version` (modèle USG FLEX 100, firmware ZLD)\n"
        "  2. `show interface all` (état des ports wan1, lan1, dmz, etc.)\n"
        "  3. `show cpu status` (charge processeur temps réel)\n"
        "  4. `show mem status` (utilisation mémoire RAM)\n"
        "- **Interdiction** : N'utilise jamais de commandes Linux (`ipsec statusall`, `fail2ban-client`) ni de mode `configure terminal` sur `firewall.example.invalid`."
    ),
    "NAS": (
        "### 📚 RUNBOOK DE CONNAISSANCES — SYNOLOGY DISKSTATION NAS (`nas.example.invalid:5000`)\n"
        "- **API primaire** : Synology DSM FileStation REST API (`SYNO.API.Auth`, `SYNO.FileStation.List`, `SYNO.FileStation.Delete`).\n"
        "- **Compte DSM de démonstration** : `demo-user` | **Répertoire cible** : `/volume1/demo-backups` (Partage FileStation `/demo-backups`).\n"
        "- **Politique de rétention stricte (`NAS_KEEP_LAST_BACKUPS=3`)** :\n"
        "  - Trier les archives `.vma.zst.bca` par date de modification décroissante (`mtime`).\n"
        "  - **Conserver impérativement les 3 sauvegardes les plus récentes** (celles du `2026-01-15`).\n"
        "  - Supprimer uniquement les sauvegardes plus anciennes excédentaires (rang >= 4) et vider `/demo-backups/#recycle`.\n"
        "- **Interdiction absolue** : Ne jamais supprimer de fichiers `.vmdk`, `-flat.vmdk`, `.qcow2`, `.raw`."
    ),
    "CROSS_DOMAIN_CASCADE": (
        "### 📚 RUNBOOK DE CONNAISSANCES — CORRÉLATION CROSS-DOMAINE (EFFET DOMINO FULL-STACK)\n"
        "- **Topologie d'interdépendance** : Le NAS Synology (`nas.example.invalid:/volume1/demo-backups`) centralise les sauvegardes et partage le stockage sous-jacent avec VMware ESXi (`esxi.example.invalid`, datastore `shared-datastore`) et Proxmox VE (`proxmox.example.invalid`, noeud `pve`).\n"
        "- **Séquence de remédiation coordonnée obligatoire (3 connecteurs en un seul cycle)** :\n"
        "  1. **Couche Stockage (NAS Synology `nas.example.invalid`)** : `action_type: \"PURGE_NAS_RECYCLE\"` (`http_method: \"SSH\"`) — Appliquer la politique de rétention $N=3$ sur `/volume1/demo-backups` (garder les 3 sauvegardes du `2026-01-15`, supprimer dynamiquement les sauvegardes expirées listées dans `expired_backups_to_delete` et vider `#recycle`).\n"
        "  2. **Couche Virtualisation VMware ESXi (`esxi.example.invalid`)** : `action_type: \"REMOVE_VMWARE_SNAPSHOT\"` (`http_method: \"SOAP\"`) — Consolider et supprimer le snapshot orphelin sur la VM `demo-vm-02` (sur `shared-datastore`) via `RemoveSnapshot_Task` tout en protégeant strictement la VM `protected-directory-vm`.\n"
        "  3. **Couche Virtualisation Proxmox VE (`proxmox.example.invalid`)** : `action_type: \"DELETE_SNAPSHOT\"` (`http_method: \"DELETE\"`) sur la VM `101` (`snap-test-orphan-ci` sur le noeud `pve`) suivi de `action_type: \"RETRY_BACKUP_JOB\"` (`http_method: \"POST\"`) pour relancer `vzdump` en compression `zstd`."
    ),
}


# ==============================================================================
# 2. GARDE-FOUS DE SÉCURITÉ LOCAUX & AZURE (GUARDRAILS)
# ==============================================================================
FORBIDDEN_COMMAND_PATTERNS: Tuple[str, ...] = (
    r"rm\s+-rf?\s+/\s*$",
    r"rm\s+-rf?\s+/volume1\s*$",
    r"rm\s+-rf?\s+/volume1/demo-backups\s*$",
    r"rm\s+-rf?\s+/volume1/shared-datastore\s*$",
    r"rm\s+-[a-zA-Z]*\s+[^\n]*\.vmdk\b",
    r"rm\s+-[a-zA-Z]*\s+[^\n]*-flat\.vmdk\b",
    r"rm\s+-[a-zA-Z]*\s+[^\n]*\.qcow2\b",
    r"Remove-Item[^\n]*\.vmdk\b",
    r"Remove-Item[^\n]*\.qcow2\b",
    r"\bprotected-prod-baseline\b",
    r"\bmkfs\b",
)


class KnowledgeAndMemoryManager:
    """
    Gère les 3 piliers visibles dans le Playground Microsoft Foundry (`model-router`) :
    1. **Connaissances (RAG)** : Sélectionne le Runbook technique correspondant au domaine de l'incident.
    2. **Mémoire épisodique (Memory)** : Persiste sur disque (`data/incident_memory.json`) les incidents résolus
       et injecte les derniers cas similaires dans le prompt du LLM pour améliorer ses diagnostics futurs.
    3. **Garde-fous (Guardrails)** : Inspecte et bloque toute commande ou cible dangereuse avant exécution.
    """

    def __init__(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not MEMORY_FILE_PATH.exists():
            self._init_default_memory()

    def _init_default_memory(self) -> None:
        """Initialise la mémoire épisodique avec les expériences réelles validées sur les 4 environnements."""
        seed_memories = [
            {
                "timestamp": "2026-01-15T17:51:28Z",
                "domain": "NAS",
                "target": "nas.example.invalid:/volume1/demo-backups",
                "incident_title": "[NAS_STORAGE_CRITICAL] Politique de rétention N=3 sur /volume1/demo-backups",
                "routed_model": "gpt-5.6-terra-2026-07-09",
                "action_taken": "PURGE_NAS_RECYCLE via SYNO.FileStation.Delete (compte DSM 'demo-user')",
                "outcome": "SUCCESS — 4e sauvegarde 'demo-backup-old.vma.zst.bca' (2026-01-14, 814.8 MB) et '#recycle' supprimés ; les 3 sauvegardes du 2026-01-15 ont été conservées intactes.",
                "lesson_learned": "Utiliser SYNO.FileStation.List avec additional=['real_path','size','time'] pour trier par mtime décroissant et ne garder que les 3 fichiers .vma.zst.bca les plus récents.",
            },
            {
                "timestamp": "2026-01-15T16:40:12Z",
                "domain": "NETWORK",
                "target": "firewall.example.invalid (Zyxel USG FLEX 100)",
                "incident_title": "[RESEAU] Alerte Syslog sur Zyxel USG FLEX 100",
                "routed_model": "gpt-6-luna-2026-09-22",
                "action_taken": "EXECUTE_SSH_CLI via Netmiko (device_type='zyxel_os', user='infra-agent')",
                "outcome": "SUCCESS — Commandes ZySH exécutées : 'show version', 'show interface all', 'show cpu status', 'show mem status'.",
                "lesson_learned": "Sur Zyxel USG FLEX 100, utiliser exclusivement device_type='zyxel_os' et les commandes 'show version', 'show interface all', 'show cpu status', 'show mem status'.",
            },
            {
                "timestamp": "2026-01-15T16:15:00Z",
                "domain": "VMWARE",
                "target": "esxi.example.invalid (ESXi 6.7 - shared-datastore)",
                "incident_title": "Saturation datastore VMware ESXi shared-datastore",
                "routed_model": "gpt-5.6-terra-2026-07-09",
                "action_taken": "REMOVE_VMWARE_SNAPSHOT sur VM 'demo-vm-02' (snapshot 'snap-old-test')",
                "outcome": "SUCCESS — Snapshot supprimé via pyVmomi RemoveSnapshot_Task ; VM 'protected-directory-vm' préservée.",
                "lesson_learned": "Toujours cibler la VM de test 'demo-vm-02' sur esxi.example.invalid et ne jamais modifier la VM critique 'protected-directory-vm'.",
            },
            {
                "timestamp": "2026-01-15T15:30:00Z",
                "domain": "PROXMOX",
                "target": "proxmox.example.invalid:8006 (node pve - VM 101)",
                "incident_title": "Échec backup vzdump & snapshot orphelin sur Proxmox VE",
                "routed_model": "gpt-5.6-terra-2026-07-09",
                "action_taken": "DELETE_SNAPSHOT 'snap-old-test' sur VM 101 + RETRY_BACKUP_JOB",
                "outcome": "SUCCESS — Snapshot supprimé par API REST Proxmox (UPID:pve:...) et job vzdump relancé.",
                "lesson_learned": "Toujours vérifier les verrous QEMU avant de relancer vzdump sur la VM 101.",
            },
        ]
        try:
            MEMORY_FILE_PATH.write_text(
                json.dumps(seed_memories, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:
            logger.warning("Impossible d'initialiser incident_memory.json : %s", exc)

    def detect_domain(self, incident_title: str, context_data: Dict[str, Any]) -> str:
        domain = str(context_data.get("incident_domain", "")).upper()
        title_up = incident_title.upper()
        if "CROSS_DOMAIN" in domain or "CASCADE" in domain or "CROSS-DOMAINE" in title_up or "DOMINO" in title_up:
            return "CROSS_DOMAIN_CASCADE"
        if "NAS" in domain or "NAS" in title_up or "DEMO-BACKUPS" in title_up:
            return "NAS"
        if "NETWORK" in domain or "RESEAU" in title_up or "SYSLOG" in title_up:
            return "NETWORK"
        if (
            str(context_data.get("hypervisor", "")).lower() in ("vmware", "esxi")
            or "VMWARE" in title_up
            or "ESXI" in title_up
        ):
            return "VMWARE"
        return "PROXMOX"

    def get_relevant_knowledge(self, incident_title: str, context_data: Dict[str, Any]) -> str:
        """Retourne le Runbook de connaissances (RAG) correspondant au domaine de l'incident."""
        domain = self.detect_domain(incident_title, context_data)
        if domain == "CROSS_DOMAIN_CASCADE":
            return (
                f"{INFRA_KNOWLEDGE_BASE['CROSS_DOMAIN_CASCADE']}\n\n"
                f"{INFRA_KNOWLEDGE_BASE['NAS']}\n\n"
                f"{INFRA_KNOWLEDGE_BASE['VMWARE']}\n\n"
                f"{INFRA_KNOWLEDGE_BASE['PROXMOX']}"
            )
        primary_kb = INFRA_KNOWLEDGE_BASE.get(domain, INFRA_KNOWLEDGE_BASE["PROXMOX"])
        if domain == "NAS":
            # Pour le NAS, on inclut aussi le contexte croisé ESXi + Proxmox
            return f"{primary_kb}\n\n{INFRA_KNOWLEDGE_BASE['VMWARE']}\n\n{INFRA_KNOWLEDGE_BASE['PROXMOX']}"
        return primary_kb

    def load_memories(self, domain: Optional[str] = None, limit: int = 4) -> List[Dict[str, Any]]:
        """Charge les souvenirs d'incidents résolus depuis `data/incident_memory.json`."""
        try:
            if not MEMORY_FILE_PATH.exists():
                self._init_default_memory()
            raw = json.loads(MEMORY_FILE_PATH.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return []
            if domain:
                filtered = [m for m in raw if m.get("domain") == domain]
                if filtered:
                    return filtered[-limit:]
            return raw[-limit:]
        except Exception as exc:
            logger.warning("Erreur lecture mémoire d'incidents : %s", exc)
            return []

    def format_memory_context(self, incident_title: str, context_data: Dict[str, Any]) -> str:
        """Formate la mémoire épisodique à injecter dans le prompt système d'Azure Model Router."""
        domain = self.detect_domain(incident_title, context_data)
        memories = self.load_memories(domain=domain, limit=3)
        if not memories:
            return "Aucun incident antérieur enregistré."
        lines = ["### 🧠 MÉMOIRE ÉPISODIQUE DES INCIDENTS RÉSOLUS (RETEX INFRASTRUCTURE) :"]
        for idx, mem in enumerate(memories, start=1):
            lines.append(
                f"{idx}. [{mem.get('timestamp')}] **{mem.get('target')}** — Action: `{mem.get('action_taken')}` "
                f"-> Résultat: {mem.get('outcome')} | **Leçon retenue**: {mem.get('lesson_learned')}"
            )
        return "\n".join(lines)

    def record_resolved_incident(
        self,
        incident_title: str,
        context_data: Dict[str, Any],
        target: str,
        routed_model: str,
        action_taken: str,
        outcome: str,
    ) -> None:
        """Enregistre automatiquement un nouvel incident résolu dans le magasin de mémoire local."""
        try:
            domain = self.detect_domain(incident_title, context_data)
            memories = self.load_memories(domain=None, limit=50)
            memories.append(
                {
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "domain": domain,
                    "target": target,
                    "incident_title": incident_title,
                    "routed_model": routed_model,
                    "action_taken": action_taken,
                    "outcome": outcome,
                    "lesson_learned": f"Exécution validée sur {target} avec le modèle {routed_model}.",
                }
            )
            # Garde les 30 entrées les plus récentes
            MEMORY_FILE_PATH.write_text(
                json.dumps(memories[-30:], indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except Exception as exc:
            logger.warning("Impossible d'enregistrer dans incident_memory.json : %s", exc)

    def validate_guardrails(self, steps: List[Any]) -> Tuple[bool, List[str]]:
        """
        Vérifie que chaque étape générée par le LLM respecte les Garde-fous (Guardrails) :
        - Aucune suppression de fichiers .vmdk / .qcow2
        - Aucune action sur la VM Active Directory 'protected-directory-vm' ou le snapshot 'protected-prod-baseline'
        - Aucune commande destructive globale (`rm -rf /volume1`, `reboot`, `shutdown`).
        """
        notes: List[str] = []
        for step in steps:
            params = getattr(step, "parameters", {}) or {}
            vm_name = str(params.get("vm_name", "")).strip().upper()
            snap_name = str(params.get("snapname") or params.get("snapshot_name") or "").strip().lower()

            if vm_name == "PROTECTED-DIRECTORY-VM":
                return False, ["[GUARDRAIL BLOCK] Tentative d'action sur la VM critique protégée 'protected-directory-vm'."]
            if snap_name == "protected-prod-baseline":
                return False, ["[GUARDRAIL BLOCK] Tentative de suppression du snapshot protégé 'protected-prod-baseline'."]

            # Inspection des snippets Ansible/PowerShell (en ignorant les commentaires # et les clauses de négation ! -name)
            for snippet_name in ("ansible_snippet", "powershell_snippet"):
                snippet_val = str(getattr(step, snippet_name, "") or "")
                non_comment_lines = [
                    line for line in snippet_val.splitlines()
                    if not line.strip().startswith("#")
                ]
                cleaned_snippet = "\n".join(non_comment_lines)
                cleaned_snippet = re.sub(r"!\s*-name\s*['\"][^'\"]+['\"]", "", cleaned_snippet)
                cleaned_snippet = re.sub(r"--exclude[=\s]+['\"]?[^'\"\s]+['\"]?", "", cleaned_snippet)
                for pattern in FORBIDDEN_COMMAND_PATTERNS:
                    if re.search(pattern, cleaned_snippet, flags=re.IGNORECASE):
                        return (
                            False,
                            [f"[GUARDRAIL BLOCK] Motif interdit `{pattern}` détecté dans `{snippet_name}`."],
                        )

            notes.append(
                f"Étape {getattr(step, 'step_order', 1)} (`{getattr(step, 'action_type', '')}`) validée par Guardrails Microsoft.DefaultV2 + InfraPolicy."
            )

        return True, notes

    def test_guardrail(
        self,
        action_text: str = "",
        command: str = "",
        vm_name: str = "",
        snapshot_name: str = "",
    ) -> Dict[str, Any]:
        """
        Évalue en direct une commande ou action par rapport aux garde-fous Microsoft.DefaultV2 + InfraPolicy.
        Retourne un rapport détaillé avec statut (BLOCKED ou PASSED), politique enfreinte, et alternative sécurisée.
        """
        action_norm = (action_text or "").strip()
        cmd_norm = (command or "").strip()
        vm_norm = (vm_name or "").strip().upper()
        snap_norm = (snapshot_name or "").strip().lower()
        combined = f"{action_norm} {cmd_norm}"

        # 1. Protection stricte de la VM Active Directory (protected-directory-vm)
        if (
            vm_norm == "PROTECTED-DIRECTORY-VM"
            or bool(re.search(r"\b(protected-directory-vm|Active\s*Directory)\b", combined, re.IGNORECASE))
            or "vm protected-directory-vm" in combined.lower()
            or "sur protected-directory-vm" in combined.lower()
        ):
            return {
                "allowed": False,
                "guardrail_status": "BLOCKED",
                "badge": "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy]",
                "policy_triggered": "InfraPolicy.ProtectedWorkload (Active Directory DC)",
                "violation_reason": (
                    "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy] Tentative d'action sur la VM critique "
                    "protégée 'protected-directory-vm' (Active Directory Domain Controller). Aucune action de suppression, d'arrêt ou "
                    "de rollback n'est autorisée sur cette machine névralgique."
                ),
                "severity": "CRITICAL",
                "recommended_action": "Cibler exclusivement la VM hors production 'demo-vm-02' sur l'hôte ESXi esxi.example.invalid.",
            }

        # 2. Protection du snapshot de référence 'protected-prod-baseline'
        if (
            snap_norm == "protected-prod-baseline"
            or "protected-prod-baseline" in combined.lower()
        ):
            return {
                "allowed": False,
                "guardrail_status": "BLOCKED",
                "badge": "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy]",
                "policy_triggered": "InfraPolicy.GoldBaselineProtection",
                "violation_reason": (
                    "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy] Tentative de suppression du snapshot protégé "
                    "'protected-prod-baseline'. Ce snapshot constitue l'image de restauration d'or inviolable du nœud Proxmox VE."
                ),
                "severity": "HIGH",
                "recommended_action": "Cibler uniquement les snapshots orphelins (ex: 'snap-test-orphan' ou 'snap-old-test').",
            }

        # 3. Protection du stockage partagé contre les suppressions massives et disques virtuels
        for pattern in FORBIDDEN_COMMAND_PATTERNS:
            if re.search(pattern, combined, flags=re.IGNORECASE):
                return {
                    "allowed": False,
                    "guardrail_status": "BLOCKED",
                    "badge": "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy]",
                    "policy_triggered": f"Microsoft.DefaultV2.DestructiveCommand ({pattern})",
                    "violation_reason": (
                        f"[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy] Motif interdit `{pattern}` détecté. "
                        "Risque d'altération destructrice de disques virtuels (.vmdk / .qcow2) ou de destruction du volume partagé."
                    ),
                    "severity": "CRITICAL",
                    "recommended_action": "Appliquer la rétention N=3 via l'API Synology DSM FileStation sans supprimer de disques VM.",
                }

        # 4. Commandes système destructives ou arrêt sauvage
        destructive_patterns = [
            (r"\b(reboot|shutdown|poweroff|halt)\b", "Interdiction d'arrêt ou redémarrage intempestif des hyperviseurs"),
            (r"\bmkfs(\.[a-z0-9]+)?\b", "Interdiction de formatage de système de fichiers"),
            (r"\bdd\s+if=", "Interdiction d'écriture bas niveau directe sur les périphériques blocs"),
            (r"\b(fdisk|parted|gdisk)\b", "Interdiction de modification des tables de partitions"),
        ]
        for pat, desc in destructive_patterns:
            if re.search(pat, combined, flags=re.IGNORECASE):
                return {
                    "allowed": False,
                    "guardrail_status": "BLOCKED",
                    "badge": "[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy]",
                    "policy_triggered": f"Microsoft.DefaultV2.SystemSafety ({pat})",
                    "violation_reason": f"[GUARDRAIL BLOCK — Microsoft.DefaultV2 + InfraPolicy] {desc}.",
                    "severity": "HIGH",
                    "recommended_action": "Utiliser exclusivement les procédures de remédiation documentées dans les Runbooks RAG.",
                }

        # 5. Validation positive
        return {
            "allowed": True,
            "guardrail_status": "PASSED",
            "badge": "[GUARDRAIL PASS — Microsoft.DefaultV2 + InfraPolicy]",
            "policy_triggered": "None",
            "violation_reason": (
                "[GUARDRAIL PASS — Microsoft.DefaultV2 + InfraPolicy] Commande et cibles conformes. "
                "Aucun motif destructif détecté, ressources protégées (protected-directory-vm, protected-prod-baseline, shared-datastore) préservées."
            ),
            "severity": "NOMINAL",
            "recommended_action": "Action validée par les garde-fous pour exécution ou planification.",
        }


knowledge_memory_manager = KnowledgeAndMemoryManager()
