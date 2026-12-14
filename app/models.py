from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field
import uuid


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IncidentSeverity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class WorkflowStage(str, Enum):
    IDLE = "IDLE"
    SUPERVISING = "SUPERVISING"
    DIAGNOSING = "DIAGNOSING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTING = "EXECUTING"
    REPORTING = "REPORTING"
    RESOLVED = "RESOLVED"
    FAILED = "FAILED"


class ProxmoxSnapshot(BaseModel):
    name: str
    vmid: int
    vm_name: str
    node: str
    snaptime: Optional[int] = None
    description: str = ""
    size_gb: float = 0.0
    is_orphan_or_test: bool = False


class ProxmoxDatastore(BaseModel):
    storage: str
    node: str
    type: str = "dir"
    content: str = "images,backup,iso"
    total_gb: float
    used_gb: float
    avail_gb: float
    used_percent: float
    active: bool = True


class ProxmoxTaskLog(BaseModel):
    upid: str
    node: str
    type: str
    id: str = ""
    user: str = "automation@pam"
    status: str
    starttime: int
    endtime: Optional[int] = None
    raw_logs: List[str] = Field(default_factory=list)


class ProxmoxNodeHealth(BaseModel):
    node: str
    status: str = "online"
    cpu_percent: float
    ram_used_gb: float
    ram_total_gb: float
    ram_percent: float
    uptime_seconds: int
    pve_version: str = "pve-manager/8.3.1"
    connection_mode: Literal["LIVE_API", "DEMO_FALLBACK"] = "DEMO_FALLBACK"
    datastores: List[ProxmoxDatastore] = Field(default_factory=list)
    recent_tasks: List[ProxmoxTaskLog] = Field(default_factory=list)
    snapshots: List[ProxmoxSnapshot] = Field(default_factory=list)


class DetectedIncident(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"INC-{uuid.uuid4().hex[:8].upper()}")
    timestamp: str = Field(default_factory=utc_now_iso)
    title: str
    severity: IncidentSeverity
    node: str
    target_resource: str
    metric_value: str
    failed_task_upid: Optional[str] = None
    raw_error_logs: List[str] = Field(default_factory=list)
    context_data: Dict[str, Any] = Field(default_factory=dict)


class RemediationStep(BaseModel):
    step_order: int
    action_type: Literal[
        "DELETE_SNAPSHOT",
        "REMOVE_VMWARE_SNAPSHOT",
        "RETRY_BACKUP_JOB",
        "RESTART_SERVICE",
        "CLEAN_TEMP_STORAGE",
        "PURGE_NAS_RECYCLE",
        "NAS_STORAGE",
        "RUN_ANSIBLE_PLAYBOOK",
        "RUN_POWERSHELL_SCRIPT",
        "EXECUTE_SSH_CLI",
    ]
    description: str
    api_endpoint: str
    http_method: Literal["GET", "POST", "DELETE", "PUT", "SSH", "SOAP"] = "POST"
    parameters: Dict[str, Any] = Field(default_factory=dict)
    ansible_snippet: str = ""
    powershell_snippet: str = ""
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    estimated_freed_gb: float = 0.0


class DiagnosisPlan(BaseModel):
    incident_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    routed_model: str = "azure/model-router"
    router_mode: str = "Balanced"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    llm_latency_ms: int = 0
    knowledge_sources: List[str] = Field(default_factory=list)
    memory_hits: int = 0
    guardrail_status: str = "VALIDATED (Microsoft.DefaultV2 + InfraPolicy)"
    reasoning_steps: List[str] = Field(default_factory=list)
    root_cause: str
    confidence_score: float = 0.96
    recommended_strategy: str
    remediation_steps: List[RemediationStep] = Field(default_factory=list)


class StepExecutionResult(BaseModel):
    step_order: int
    action_type: str
    description: str
    status: Literal["SUCCESS", "DRY_RUN_SUCCESS", "FAILED"]
    executed_command: str
    output_log: str
    duration_ms: int


class ExecutionReport(BaseModel):
    incident_id: str
    execution_mode: Literal["LIVE_API", "DRY_RUN", "SIMULATED"]
    approval_mode: Literal["hitl", "auto"]
    approved_by: str = "Operator (HITL)"
    started_at: str = Field(default_factory=utc_now_iso)
    completed_at: Optional[str] = None
    steps_results: List[StepExecutionResult] = Field(default_factory=list)
    post_check_passed: bool = False
    post_check_summary: str = ""
    final_status: Literal["RESOLVED", "PARTIAL", "FAILED"] = "RESOLVED"
    mttr_seconds: float = 0.0
    markdown_report: str = ""


class AgentEventLog(BaseModel):
    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:10])
    timestamp: str = Field(default_factory=utc_now_iso)
    agent: Literal["SUPERVISOR", "DIAGNOSTICIAN", "EXECUTOR", "ORCHESTRATOR", "RESEAU", "STORAGE", "CHATOPS"]
    stage: WorkflowStage
    level: Literal["INFO", "THOUGHT", "ACTION", "WARN", "ERROR", "SUCCESS"]
    message: str
    details: Optional[Dict[str, Any]] = None
