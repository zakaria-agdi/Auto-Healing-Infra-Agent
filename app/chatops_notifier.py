"""
Brique ChatOps asynchrone : notifie l'équipe d'astreinte via Webhook HTTP
(Microsoft Teams Adaptive Cards, Discord Embeds, Slack Block Kit).

Mode hybride :
- SENT_LIVE      : CHATOPS_WEBHOOK_URL configurée et réponse HTTP 2xx.
- LOCAL_PREVIEW  : aucune URL configurée (ou ChatOps désactivé) -> carte générée pour l'aperçu du cockpit.
- FAILED_LIVE    : URL configurée mais échec réseau / HTTP non-2xx (jamais bloquant).
"""
import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.config import config
from app.models import DetectedIncident, DiagnosisPlan, ExecutionReport, utc_now_iso

logger = logging.getLogger("auto_healing.chatops")

DASHBOARD_URL = "http://127.0.0.1:8000"
COLOR_AMBER = 16753920
COLOR_EMERALD = 3462041
COLOR_ROSE = 15548997
COLOR_SKY = 3718648


class ChatOpsNotifier:
    def __init__(self) -> None:
        self.recent_notifications: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Construction des "faits" communs à toutes les plateformes
    # ------------------------------------------------------------------
    @staticmethod
    def _build_facts(
        kind: str,
        incident: Optional[DetectedIncident],
        plan: Optional[DiagnosisPlan],
        report: Optional[ExecutionReport] = None,
    ) -> Dict[str, Any]:
        steps = []
        if plan:
            steps = [f"{s.step_order}. {s.action_type} — {s.description}" for s in plan.remediation_steps]
        facts: List[Tuple[str, str]] = []
        if incident:
            facts += [
                ("🆔 Incident", incident.incident_id),
                ("🎯 Cible", f"{incident.node} → {incident.target_resource}"),
                ("⚠️ Sévérité", str(getattr(incident.severity, "value", incident.severity))),
                ("📈 Métrique", incident.metric_value),
            ]
        if plan:
            facts += [
                ("🧠 Modèle routé", f"{plan.routed_model} ({plan.router_mode})"),
                ("⏱️ Latence / Tokens", f"{plan.llm_latency_ms} ms / {plan.total_tokens} tokens"),
                ("🛡️ Garde-fous", plan.guardrail_status),
                ("🎯 Confiance", f"{round(plan.confidence_score * 100)} %"),
            ]
        if report:
            ok = sum(1 for r in report.steps_results if r.status != "FAILED")
            facts += [
                ("✅ Statut final", report.final_status),
                ("⚡ MTTR", f"{report.mttr_seconds:.2f} s"),
                ("🔧 Étapes exécutées", f"{ok}/{len(report.steps_results)} ({report.execution_mode})"),
                ("👤 Approuvé par", report.approved_by),
                ("🔍 Post-check", report.post_check_summary or ("OK" if report.post_check_passed else "N/A")),
            ]

        if kind == "HITL":
            title = "⏸️ Approbation requise (HITL) — Auto-Healing Infra Agent"
            subtitle = incident.title if incident else ""
            color = COLOR_AMBER
            status = "AWAITING_APPROVAL"
        elif kind == "RESOLVED":
            title = "✅ Incident résolu — Auto-Healing Infra Agent"
            subtitle = incident.title if incident else ""
            color = COLOR_EMERALD if (not report or report.final_status == "RESOLVED") else COLOR_ROSE
            status = report.final_status if report else "RESOLVED"
        else:
            title = "🔔 Notification de test ChatOps — Auto-Healing Infra Agent"
            subtitle = "Connectivité Webhook vérifiée depuis le cockpit NOC/SOC."
            color = COLOR_SKY
            status = "TEST"
            facts += [
                ("🖥️ Proxmox VE", config.proxmox_host),
                ("💿 VMware ESXi", config.esxi_host),
                ("🛡️ Zyxel USG FLEX", config.net_firewall_host),
                ("🗄️ Synology NAS", config.nas_host),
                ("🧠 Azure Model Router", config.azure_openai_deployment),
            ]

        return {
            "kind": kind,
            "title": title,
            "subtitle": subtitle,
            "color": color,
            "status": status,
            "facts": facts,
            "steps": steps,
            "root_cause": plan.root_cause if plan else "",
        }

    # ------------------------------------------------------------------
    # Générateurs de payloads multi-plateformes
    # ------------------------------------------------------------------
    @staticmethod
    def _teams_payload(card: Dict[str, Any]) -> Dict[str, Any]:
        style = {"HITL": "warning", "RESOLVED": "good", "TEST": "accent"}.get(card["kind"], "default")
        body: List[Dict[str, Any]] = [
            {
                "type": "Container",
                "style": style,
                "bleed": True,
                "items": [
                    {"type": "TextBlock", "text": card["title"], "weight": "Bolder", "size": "Medium", "wrap": True},
                    {"type": "TextBlock", "text": card["subtitle"], "isSubtle": True, "wrap": True, "spacing": "None"},
                ],
            },
            {"type": "FactSet", "facts": [{"title": k, "value": str(v)} for k, v in card["facts"]]},
        ]
        if card["root_cause"]:
            body.append({"type": "TextBlock", "text": f"**Cause racine :** {card['root_cause']}", "wrap": True})
        if card["steps"]:
            body.append({"type": "TextBlock", "text": "**Étapes IaC prévues :**", "wrap": True, "spacing": "Medium"})
            body += [{"type": "TextBlock", "text": s, "wrap": True, "spacing": "Small", "fontType": "Monospace"} for s in card["steps"]]
        actions = [{"type": "Action.OpenUrl", "title": "🖥️ Ouvrir le Cockpit Auto-Healing", "url": DASHBOARD_URL}]
        if card["kind"] == "HITL":
            actions.insert(0, {"type": "Action.OpenUrl", "title": "✅ Examiner & Approuver le plan", "url": DASHBOARD_URL})
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "msteams": {"width": "Full"},
                        "body": body,
                        "actions": actions,
                    },
                }
            ],
        }

    @staticmethod
    def _discord_payload(card: Dict[str, Any]) -> Dict[str, Any]:
        fields = [{"name": k, "value": (str(v) or "—")[:1024], "inline": True} for k, v in card["facts"]]
        if card["root_cause"]:
            fields.append({"name": "🔎 Cause racine", "value": card["root_cause"][:1024], "inline": False})
        if card["steps"]:
            fields.append({"name": "🔧 Étapes IaC", "value": ("```\n" + "\n".join(card["steps"]) + "\n```")[:1024], "inline": False})
        return {
            "username": "Auto-Healing Infra Agent",
            "embeds": [
                {
                    "title": card["title"][:256],
                    "description": card["subtitle"][:4096],
                    "url": DASHBOARD_URL,
                    "color": card["color"],
                    "fields": fields[:25],
                    "footer": {"text": "Azure AI Foundry Model Router • Microsoft.DefaultV2 + InfraPolicy"},
                    "timestamp": utc_now_iso(),
                }
            ],
        }

    @staticmethod
    def _slack_payload(card: Dict[str, Any]) -> Dict[str, Any]:
        fields = [{"type": "mrkdwn", "text": f"*{k}*\n{v}"} for k, v in card["facts"]]
        blocks: List[Dict[str, Any]] = [
            {"type": "header", "text": {"type": "plain_text", "text": card["title"][:150], "emoji": True}},
            {"type": "section", "text": {"type": "mrkdwn", "text": card["subtitle"] or " "}},
        ]
        for i in range(0, len(fields), 10):  # Slack : 10 fields max par section
            blocks.append({"type": "section", "fields": fields[i:i + 10]})
        if card["steps"]:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "*Étapes IaC :*\n```" + "\n".join(card["steps"]) + "```"}})
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Ouvrir le Cockpit"}, "url": DASHBOARD_URL}]})
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"Auto-Healing Infra Agent • {utc_now_iso()} • statut `{card['status']}`"}]})
        return {"text": card["title"], "blocks": blocks}

    def build_payload(self, card: Dict[str, Any], platform: Optional[str] = None) -> Dict[str, Any]:
        platform = (platform or config.chatops_platform or "teams").lower()
        if platform == "discord":
            return self._discord_payload(card)
        if platform == "slack":
            return self._slack_payload(card)
        return self._teams_payload(card)

    # ------------------------------------------------------------------
    # Envoi hybride (Live Webhook + Preview Local), jamais bloquant
    # ------------------------------------------------------------------
    async def _dispatch(self, card: Dict[str, Any]) -> Dict[str, Any]:
        platform = (config.chatops_platform or "teams").lower()
        payload = self.build_payload(card, platform)
        delivery = "LOCAL_PREVIEW"
        detail = "Aucune URL de webhook configurée : carte générée en aperçu local."
        http_status: Optional[int] = None

        if not config.chatops_enabled:
            detail = "ChatOps désactivé (CHATOPS_ENABLED=false) : aperçu local uniquement."
        elif config.is_chatops_configured:
            try:
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.post(config.chatops_webhook_url, json=payload)
                http_status = resp.status_code
                if 200 <= resp.status_code < 300:
                    delivery = "SENT_LIVE"
                    detail = f"Webhook {platform} : HTTP {resp.status_code}."
                else:
                    delivery = "FAILED_LIVE"
                    detail = f"Webhook {platform} a répondu HTTP {resp.status_code} : {resp.text[:200]}"
            except Exception as exc:  # jamais bloquant
                delivery = "FAILED_LIVE"
                detail = f"Échec d'envoi webhook {platform} : {type(exc).__name__}: {exc}"
            logger.info("[CHATOPS] %s — %s", delivery, detail)
        else:
            logger.info("[CHATOPS] %s", detail)

        record = {
            "timestamp": utc_now_iso(),
            "kind": card["kind"],
            "platform": platform,
            "delivery_status": delivery,
            "http_status": http_status,
            "detail": detail,
            "card": {k: card[k] for k in ("title", "subtitle", "color", "status", "steps", "root_cause")}
            | {"facts": [[k, str(v)] for k, v in card["facts"]]},
            "payload": payload,
        }
        self.recent_notifications.insert(0, record)
        del self.recent_notifications[20:]
        return record

    async def notify_hitl_required(self, incident: DetectedIncident, plan: DiagnosisPlan) -> Dict[str, Any]:
        return await self._dispatch(self._build_facts("HITL", incident, plan))

    async def notify_incident_resolved(
        self, incident: DetectedIncident, plan: DiagnosisPlan, report: ExecutionReport
    ) -> Dict[str, Any]:
        return await self._dispatch(self._build_facts("RESOLVED", incident, plan, report))

    async def send_test_notification(self) -> Tuple[bool, str, Dict[str, Any]]:
        record = await self._dispatch(self._build_facts("TEST", None, None))
        ok = record["delivery_status"] in ("SENT_LIVE", "LOCAL_PREVIEW")
        return ok, record["detail"], record


chatops_notifier = ChatOpsNotifier()
