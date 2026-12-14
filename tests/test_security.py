"""
Tests de sécurité, de parsing Syslog et d'intégration API pour Auto-Healing Infra Agent.
"""
import pytest
from fastapi.testclient import TestClient

from app.knowledge_memory import knowledge_memory_manager
from app.main import app
from app.models import RemediationStep
from app.nas_client import NASClient
from app.syslog_receiver import parse_syslog_datagram


# ==============================================================================
# 1. Tests Guardrails (Cibles critiques : Active Directory & protected-prod-baseline)
# ==============================================================================
def test_guardrails_blocks_active_directory_vm():
    """
    Vérifie que validate_guardrails() bloque formellement toute étape
    ciblant la machine virtuelle sensible 'protected-directory-vm' (Active Directory).
    """
    step = RemediationStep(
        step_order=1,
        action_type="REMOVE_VMWARE_SNAPSHOT",
        description="Tentative de suppression de snapshot sur protected-directory-vm",
        api_endpoint="/api/vmware/snapshot",
        parameters={"vm_name": "protected-directory-vm", "snapname": "snap-test"},
        risk_level="HIGH",
    )
    is_valid, notes = knowledge_memory_manager.validate_guardrails([step])
    assert is_valid is False
    assert any("[GUARDRAIL BLOCK]" in n and "protected-directory-vm" in n for n in notes)


def test_guardrails_blocks_prod_gold_baseline_snapshot():
    """
    Vérifie que validate_guardrails() bloque immédiatement toute étape
    ciblant la suppression du snapshot de référence 'protected-prod-baseline'.
    """
    # Test avec paramètre 'snapname'
    step1 = RemediationStep(
        step_order=1,
        action_type="DELETE_SNAPSHOT",
        description="Tentative de purge du snapshot de référence",
        api_endpoint="/api2/json/nodes/pve/qemu/101/snapshot/protected-prod-baseline",
        parameters={"vm_name": "demo-vm-01", "snapname": "protected-prod-baseline"},
        risk_level="HIGH",
    )
    is_valid1, notes1 = knowledge_memory_manager.validate_guardrails([step1])
    assert is_valid1 is False
    assert any("protected-prod-baseline" in n for n in notes1)

    # Test avec paramètre 'snapshot_name'
    step2 = RemediationStep(
        step_order=1,
        action_type="DELETE_SNAPSHOT",
        description="Autre variante avec snapshot_name",
        api_endpoint="/api2/json/nodes/pve/qemu/101/snapshot/protected-prod-baseline",
        parameters={"vm_name": "demo-vm-01", "snapshot_name": "protected-prod-baseline"},
        risk_level="HIGH",
    )
    is_valid2, notes2 = knowledge_memory_manager.validate_guardrails([step2])
    assert is_valid2 is False
    assert any("protected-prod-baseline" in n for n in notes2)


def test_guardrails_allows_safe_targets():
    """
    Vérifie qu'une étape ciblant une VM hors-prod avec un snapshot orphelin
    est acceptée par validate_guardrails().
    """
    step = RemediationStep(
        step_order=1,
        action_type="REMOVE_VMWARE_SNAPSHOT",
        description="Consolidation du snapshot orphelin sur VM de test",
        api_endpoint="/api/vmware/snapshot",
        parameters={"vm_name": "demo-vm-02", "snapname": "snap-old-test"},
        risk_level="LOW",
    )
    is_valid, notes = knowledge_memory_manager.validate_guardrails([step])
    assert is_valid is True
    assert any("validée par Guardrails" in n for n in notes)


# ==============================================================================
# 2. Tests Guardrails (IaC Snippets Ansible / PowerShell)
# ==============================================================================
def test_guardrails_blocks_destructive_snippets_volume1():
    """
    Vérifie le blocage immédiat si un snippet Ansible ou PowerShell
    contient une commande destructive sur /volume1.
    """
    # Ansible snippet contenant 'rm -rf /volume1'
    step_ansible = RemediationStep(
        step_order=1,
        action_type="RUN_ANSIBLE_PLAYBOOK",
        description="Playbook non sécurisé ciblant la racine du volume NAS",
        api_endpoint="/api/remediation/run",
        parameters={},
        ansible_snippet="- name: Purge\n  command: rm -rf /volume1",
    )
    is_valid_ansible, notes_ansible = knowledge_memory_manager.validate_guardrails([step_ansible])
    assert is_valid_ansible is False
    assert any("[GUARDRAIL BLOCK]" in n and "ansible_snippet" in n for n in notes_ansible)

    # PowerShell snippet contenant 'rm -rf /volume1'
    step_pwsh = RemediationStep(
        step_order=1,
        action_type="RUN_POWERSHELL_SCRIPT",
        description="Script PowerShell dangereux",
        api_endpoint="/api/remediation/run",
        parameters={},
        powershell_snippet="rm -rf /volume1",
    )
    is_valid_pwsh, notes_pwsh = knowledge_memory_manager.validate_guardrails([step_pwsh])
    assert is_valid_pwsh is False
    assert any("[GUARDRAIL BLOCK]" in n and "powershell_snippet" in n for n in notes_pwsh)


def test_guardrails_blocks_vmdk_destructive_snippets():
    """
    Vérifie le blocage immédiat de toute tentative de suppression
    de disques virtuels (.vmdk) dans les snippets.
    """
    step_vmdk = RemediationStep(
        step_order=1,
        action_type="RUN_ANSIBLE_PLAYBOOK",
        description="Suppression illicite d'un disque VMDK",
        api_endpoint="/api/remediation/run",
        parameters={},
        ansible_snippet="rm -f /shared-datastore/disk-001.vmdk",
    )
    is_valid_vmdk, notes_vmdk = knowledge_memory_manager.validate_guardrails([step_vmdk])
    assert is_valid_vmdk is False
    assert any("vmdk" in n.lower() for n in notes_vmdk)

    step_pwsh_vmdk = RemediationStep(
        step_order=1,
        action_type="RUN_POWERSHELL_SCRIPT",
        description="PowerShell Remove-Item sur VMDK",
        api_endpoint="/api/remediation/run",
        parameters={},
        powershell_snippet="Remove-Item /vmfs/volumes/shared-datastore/srv.vmdk",
    )
    is_valid_pwsh, notes_pwsh = knowledge_memory_manager.validate_guardrails([step_pwsh_vmdk])
    assert is_valid_pwsh is False
    assert any("vmdk" in n.lower() for n in notes_pwsh)


# ==============================================================================
# 3. Tests Sécurité NAS (Validation des chemins is_safe_path_to_delete)
# ==============================================================================
def test_nas_security_refuses_forbidden_extensions_and_roots():
    """
    Valide que NASClient.is_safe_path_to_delete() refuse catégoriquement
    .vmdk, -flat.vmdk, .qcow2 et la racine / ou /volume1.
    """
    # Extensions d'images virtuelles proscrites
    assert NASClient.is_safe_path_to_delete("/volume1/shared-datastore/win11.vmdk") is False
    assert NASClient.is_safe_path_to_delete("/volume1/shared-datastore/win11-flat.vmdk") is False
    assert NASClient.is_safe_path_to_delete("/volume1/shared-datastore/win11-delta.vmdk") is False
    assert NASClient.is_safe_path_to_delete("/volume1/shared-datastore/pve-vm-100.qcow2") is False
    assert NASClient.is_safe_path_to_delete("/volume1/storage/disk.raw") is False

    # Racines du stockage partagé
    assert NASClient.is_safe_path_to_delete("/") is False
    assert NASClient.is_safe_path_to_delete("/volume1") is False
    assert NASClient.is_safe_path_to_delete("/volume1/") is False
    assert NASClient.is_safe_path_to_delete("/demo-backups") is False
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups") is False
    assert NASClient.is_safe_path_to_delete("") is False


def test_nas_security_authorizes_allowed_targets():
    """
    Valide que NASClient.is_safe_path_to_delete() autorise la corbeille #recycle
    et les archives de sauvegardes .vma.zst.bca.
    """
    # Corbeille NAS
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups/#recycle") is True
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups/#recycle/file.bak") is True

    # Fichiers d'archive Proxmox vzdump
    assert NASClient.is_safe_path_to_delete("test.vma.zst.bca") is True
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups/vzdump-qemu-101.vma.zst.bca") is True

    # Fichiers temporaires autorisés
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups/temp_sync.tmp") is True
    assert NASClient.is_safe_path_to_delete("/volume1/demo-backups/download.part") is True


# ==============================================================================
# 4. Tests Parsing Syslog (RFC 3164)
# ==============================================================================
def test_syslog_rfc3164_parsing_alert():
    """
    Fournit une trame RFC 3164 brute émise par le pare-feu Zyxel USG FLEX 100
    à parse_syslog_datagram() et vérifie les métadonnées extraites.
    """
    raw_frame = b"<131>Oct 22 18:36:00 ZYXEL-USG-FLEX-100 ZLD_ALERT: Interface sfp Link down"
    source_addr = ("firewall.example.invalid", 1514)

    parsed = parse_syslog_datagram(raw_frame, source_addr)

    # 131 = Facility 16 (local0) * 8 + Severity 3 (Error)
    assert parsed.prival == 131
    assert parsed.facility == 16
    assert parsed.severity_num == 3
    assert parsed.hostname == "ZYXEL-USG-FLEX-100"
    assert parsed.matched_keyword == "LINK DOWN"
    assert parsed.is_critical is True
    assert "Interface sfp Link down" in parsed.message_body


# ==============================================================================
# 5. Tests API FastAPI (Intégration endpoints critiques)
# ==============================================================================
def test_api_state_endpoint_returns_200():
    """
    Vérifie que l'endpoint GET /api/state renvoie un code 200 OK
    et inclut les blocs d'état attendus (stage, config, health/monitoring, events).
    """
    with TestClient(app) as client:
        response = client.get("/api/state")
        assert response.status_code == 200
        data = response.json()
        assert "stage" in data
        assert "config" in data
        assert "events" in data
        assert isinstance(data["events"], list)


def test_api_foundry_context_endpoint_returns_200():
    """
    Vérifie que l'endpoint GET /api/foundry/context renvoie un code 200 OK
    et expose la base de connaissances (RAG Runbooks), la mémoire épisodique
    et les garde-fous Microsoft.DefaultV2 + InfraPolicy.
    """
    with TestClient(app) as client:
        response = client.get("/api/foundry/context")
        assert response.status_code == 200
        data = response.json()
        assert "deployment" in data
        assert "knowledge_runbooks" in data
        assert "PROXMOX" in data["knowledge_runbooks"]
        assert "VMWARE" in data["knowledge_runbooks"]
        assert "NETWORK" in data["knowledge_runbooks"]
        assert "NAS" in data["knowledge_runbooks"]
        assert "episodic_memories" in data
        assert "guardrail_profile" in data
        assert "forbidden_command_patterns" in data
        assert isinstance(data["forbidden_command_patterns"], list)
