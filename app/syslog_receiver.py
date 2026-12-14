import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from app.agents.supervisor import supervisor_agent
from app.config import config
from app.models import AgentEventLog, WorkflowStage, utc_now_iso
from app.orchestrator import orchestrator

logger = logging.getLogger("auto_healing.syslog")

# Table des sévérités Syslog RFC 3164 / RFC 5424 (0 = Emergency ... 7 = Debug)
SYSLOG_SEVERITY_MAP: Dict[int, str] = {
    0: "EMERGENCY",
    1: "ALERT",
    2: "CRITICAL",
    3: "ERROR",
    4: "WARNING",
    5: "NOTICE",
    6: "INFO",
    7: "DEBUG",
}

# Mots-clés critiques déclenchant automatiquement le workflow multi-agents
CRITICAL_NETWORK_KEYWORDS: List[str] = [
    "vpn down",
    "link down",
    "failed login",
    "ipsec tunnel down",
    "bgp neighbor down",
    "interface down",
    "intrusion detected",
    "syn flood",
    "ha failover",
]

# Expression régulière RFC 3164 / RFC 5424 légère : <PRIVAL>OptionnelHeader Message
SYSLOG_PRIVAL_REGEX = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
RFC3164_HEADER_REGEX = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.+-Z]+)\s+([^\s:]+)\s+(.*)$",
    re.DOTALL,
)


class ParsedSyslogMessage(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    source_ip: str
    source_port: int
    prival: int = 13
    facility: int = 1
    severity_num: int = 5
    severity_label: str = "NOTICE"
    hostname: str = ""
    message_body: str
    raw_frame: str
    is_critical: bool = False
    matched_keyword: Optional[str] = None


def parse_syslog_datagram(
    raw_bytes: bytes, addr: Tuple[str, int]
) -> ParsedSyslogMessage:
    """
    Extrait la priorité (PRIVAL -> Facility + Severity), l'adresse IP source,
    le hostname éventuel et le corps du message d'une trame Syslog brute (RFC 3164 / 5424).
    """
    source_ip, source_port = addr[0], addr[1]
    if source_ip in ("127.0.0.1", "::1", "localhost") and config.net_firewall_host:
        source_ip = config.net_firewall_host
    raw_text = raw_bytes.decode("utf-8", errors="replace").strip()

    prival = 13  # Default: user.notice
    remainder = raw_text

    match_pri = SYSLOG_PRIVAL_REGEX.match(raw_text)
    if match_pri:
        try:
            prival = int(match_pri.group(1))
        except ValueError:
            prival = 13
        remainder = match_pri.group(2).strip()

    facility = prival >> 3
    severity_num = prival & 0x07
    severity_label = SYSLOG_SEVERITY_MAP.get(severity_num, "INFO")

    hostname = source_ip
    message_body = remainder

    match_hdr = RFC3164_HEADER_REGEX.match(remainder)
    if match_hdr:
        hostname = match_hdr.group(1).strip()
        message_body = match_hdr.group(2).strip()

    # Détection des mots-clés critiques (insensible à la casse)
    lower_body = message_body.lower()
    matched_keyword: Optional[str] = None
    for kw in CRITICAL_NETWORK_KEYWORDS:
        if kw in lower_body:
            matched_keyword = kw.upper()
            break

    # Critique si un mot-clé critique est détecté ou si la sévérité Syslog <= 2 (Emergency, Alert, Critical)
    is_critical = bool(matched_keyword is not None or severity_num <= 2)

    return ParsedSyslogMessage(
        source_ip=source_ip,
        source_port=source_port,
        prival=prival,
        facility=facility,
        severity_num=severity_num,
        severity_label=severity_label,
        hostname=hostname,
        message_body=message_body,
        raw_frame=raw_text,
        is_critical=is_critical,
        matched_keyword=matched_keyword,
    )


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    """
    Protocole UDP asynchrone non-bloquant (asyncio.DatagramProtocol)
    pour l'ingestion en temps réel des logs d'équipements réseau (Stormshield, Zyxel, routeurs).
    """

    def __init__(self, receiver: "SyslogReceiverService") -> None:
        self.receiver = receiver
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore
        logger.info(
            "[SYSLOG] Serveur UDP Syslog en ecoute sur %s:%d (non-bloquant)",
            self.receiver.host,
            self.receiver.port,
        )

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        """Appelé par la boucle d'événements asyncio à chaque trame UDP reçue."""
        try:
            parsed = parse_syslog_datagram(data, addr)
            # Planifie le traitement dans la boucle asyncio sans bloquer la réception UDP
            asyncio.create_task(self.receiver.process_syslog_message(parsed))
        except Exception as exc:
            logger.error("[SYSLOG] Erreur lors du decodage de la trame UDP de %s: %s", addr, exc)

    def error_received(self, exc: Exception) -> None:
        logger.warning("[SYSLOG] Erreur socket UDP : %s", exc)


class SyslogReceiverService:
    """
    Gestionnaire du serveur UDP Syslog intégré au cycle de vie FastAPI.
    Diffuse les événements `[RESEAU]` dans le flux WebSocket du dashboard et déclenche
    `SupervisorAgent` + `MultiAgentOrchestrator` en cas d'alerte critique.
    """

    def __init__(self) -> None:
        self.host: str = config.syslog_host
        self.port: int = config.syslog_port
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.protocol: Optional[SyslogUDPProtocol] = None
        self.recent_messages: List[ParsedSyslogMessage] = []
        self._workflow_lock = asyncio.Lock()

    async def start(self) -> None:
        """Démarre l'écoute UDP asynchrone sur SYSLOG_PORT (1514 par défaut)."""
        self.host = "0.0.0.0"
        self.port = config.syslog_port
        loop = asyncio.get_running_loop()
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: SyslogUDPProtocol(self),
                local_addr=(self.host, self.port),
            )
            self.transport = transport  # type: ignore
            self.protocol = protocol  # type: ignore

            await orchestrator.emit_event(
                AgentEventLog(
                    agent="RESEAU",
                    stage=orchestrator.current_stage,
                    level="INFO",
                    message=(
                        f"[RESEAU] Connecteur Syslog UDP actif sur {self.host}:{self.port} "
                        f"(Prêt à recevoir les trames Stormshield, Zyxel, Routeurs)."
                    ),
                )
            )
        except Exception as exc:
            logger.error(
                "[SYSLOG] Impossible de demarrer le serveur UDP sur %s:%d -> %s",
                self.host,
                self.port,
                exc,
            )

    async def stop(self) -> None:
        """Ferme proprement le socket UDP lors de l'arrêt de FastAPI."""
        if self.transport:
            self.transport.close()
            self.transport = None
            logger.info("[SYSLOG] Serveur UDP Syslog arrete.")

    async def process_syslog_message(self, parsed: ParsedSyslogMessage) -> None:
        """
        Enregistre la trame, l'affiche en temps réel dans le Dashboard Web avec le tag [RESEAU],
        et déclenche le workflow multi-agents si le message est critique.
        """
        self.recent_messages.insert(0, parsed)
        if len(self.recent_messages) > 100:
            self.recent_messages = self.recent_messages[:100]

        level = "WARN" if parsed.is_critical else "INFO"
        kw_tag = f" [Mot-clé: {parsed.matched_keyword}]" if parsed.matched_keyword else ""

        # Diffusion immédiate dans le flux WebSocket du Dashboard avec le tag [RESEAU]
        await orchestrator.emit_event(
            AgentEventLog(
                agent="RESEAU",
                stage=orchestrator.current_stage,
                level=level,
                message=(
                    f"[RESEAU] Trame Syslog UDP de {parsed.hostname} ({parsed.source_ip}) "
                    f"| PRIVAL={parsed.prival} ({parsed.severity_label}){kw_tag} -> {parsed.message_body}"
                ),
                details=parsed.model_dump(),
            )
        )

        if not parsed.is_critical:
            return

        # Si critique ("VPN Down", "Link down", "Failed login", etc.), transmission à SupervisorAgent & Orchestrator
        if self._workflow_lock.locked():
            logger.info(
                "[SYSLOG] Un diagnostic multi-agents est deja en cours, alerte %s enregistree.",
                parsed.source_ip,
            )
            return

        async with self._workflow_lock:
            incident = await supervisor_agent.ingest_syslog_alert(
                source_ip=parsed.source_ip,
                prival=parsed.prival,
                severity_num=parsed.severity_num,
                severity_label=parsed.severity_label,
                facility_num=parsed.facility,
                hostname=parsed.hostname,
                message_body=parsed.message_body,
                raw_frame=parsed.raw_frame,
                matched_keyword=parsed.matched_keyword,
                emit=orchestrator.emit_event,
            )
            await orchestrator.handle_syslog_incident(incident)


syslog_receiver = SyslogReceiverService()
