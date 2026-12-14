import asyncio
from typing import Awaitable, Callable

from app.config import config
from app.llm_router import llm_router_client
from app.models import (
    AgentEventLog,
    DetectedIncident,
    DiagnosisPlan,
    WorkflowStage,
)

EventEmitter = Callable[[AgentEventLog], Awaitable[None]]


class DiagnosticianAgent:
    """
    Agent 2 — L'Agent Diagnostiqueur (Analyse ReAct) :
    Ingère les logs d'erreurs bruts de Proxmox VE, sollicite Azure AI Model Router (2025-11-18)
    pour identifier la cause racine, consulte l'historique des snapshots et formule un plan
    d'action sécurisé (Infrastructure as Code).
    """

    async def diagnose_incident(
        self, incident: DetectedIncident, emit: EventEmitter
    ) -> DiagnosisPlan:
        await emit(
            AgentEventLog(
                agent="DIAGNOSTICIAN",
                stage=WorkflowStage.DIAGNOSING,
                level="INFO",
                message=(
                    f"Ingestion des logs bruts de l'incident {incident.incident_id} "
                    f"({len(incident.raw_error_logs)} lignes d'erreurs vzdump/pvesm). "
                    f"Appel d'Azure Model Router (2025-11-18, mode={config.azure_router_mode})..."
                ),
            )
        )

        plan = await llm_router_client.analyze_incident_react(incident)

        await emit(
            AgentEventLog(
                agent="DIAGNOSTICIAN",
                stage=WorkflowStage.DIAGNOSING,
                level="INFO",
                message=(
                    f"Modèle sélectionné dynamiquement par Azure Model Router : `{plan.routed_model}` "
                    f"(Confiance: {int(plan.confidence_score * 100)}% | Latence LLM: {plan.llm_latency_ms} ms | "
                    f"Tokens: {plan.total_tokens} [{plan.prompt_tokens} prompt + {plan.completion_tokens} completion] | "
                    f"Connaissances RAG: {', '.join(plan.knowledge_sources)} | Mémoire RETEX: {plan.memory_hits} cas | "
                    f"Garde-fous: {plan.guardrail_status})"
                ),
                details={
                    "routed_model": plan.routed_model,
                    "router_mode": plan.router_mode,
                    "confidence_score": plan.confidence_score,
                    "llm_latency_ms": plan.llm_latency_ms,
                    "prompt_tokens": plan.prompt_tokens,
                    "completion_tokens": plan.completion_tokens,
                    "total_tokens": plan.total_tokens,
                    "knowledge_sources": plan.knowledge_sources,
                    "memory_hits": plan.memory_hits,
                    "guardrail_status": plan.guardrail_status,
                },
            )
        )

        # Diffusion séquentielle des étapes de réflexion ReAct pour la visibilité temps réel
        for thought in plan.reasoning_steps:
            await asyncio.sleep(0.35)
            await emit(
                AgentEventLog(
                    agent="DIAGNOSTICIAN",
                    stage=WorkflowStage.DIAGNOSING,
                    level="THOUGHT",
                    message=thought,
                )
            )

        await emit(
            AgentEventLog(
                agent="DIAGNOSTICIAN",
                stage=WorkflowStage.DIAGNOSING,
                level="SUCCESS",
                message=(
                    f"Cause racine identifiée : {plan.root_cause} | "
                    f"Plan de remédiation formulé ({len(plan.remediation_steps)} actions IaC générées)."
                ),
                details={
                    "root_cause": plan.root_cause,
                    "recommended_strategy": plan.recommended_strategy,
                    "steps_count": len(plan.remediation_steps),
                },
            )
        )

        return plan


diagnostician_agent = DiagnosticianAgent()
