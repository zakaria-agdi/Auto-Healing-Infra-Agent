import logging
import os
import re
from pathlib import Path
from typing import List, Literal
from dotenv import load_dotenv
from pydantic import BaseModel, Field

# Configuration du logger pour le diagnostic de démarrage
logger = logging.getLogger("auto_healing.config")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    )

# Résolution explicite du fichier .env à la racine du projet
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE_PATH = PROJECT_ROOT / ".env"


def _mask_secret(value: str) -> str:
    """Masque une clé secrète tout en confirmant sa présence (ex: 'abcd...wxyz')."""
    if not value:
        return "<NON_DEFINI>"
    clean = value.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}...{clean[-4:]} (len={len(clean)})"


def initialize_environment() -> bool:
    """
    Charge le fichier .env tout en haut du cycle d'initialisation avant tout os.getenv()
    et affiche dans la console les clés détectées (sans exposer les secrets complets).
    """
    if ENV_FILE_PATH.is_file():
        loaded = load_dotenv(dotenv_path=ENV_FILE_PATH, override=True)
        logger.info(
            "[ENV] Fichier .env detecte et charge depuis : %s (override=%s)",
            ENV_FILE_PATH,
            loaded,
        )
    else:
        logger.warning(
            "[ENV] Fichier .env introuvable a l'emplacement '%s'. "
            "Astuce : copiez '.env.example' vers '.env' pour configurer vos acces reels. "
            "Bascule sur les variables d'environnement systeme / mode Fallback Demo.",
            ENV_FILE_PATH,
        )

    expected_keys: List[tuple[str, bool]] = [
        ("AZURE_OPENAI_ENDPOINT", False),
        ("AZURE_OPENAI_API_KEY", True),
        ("AZURE_OPENAI_DEPLOYMENT", False),
        ("AZURE_OPENAI_API_VERSION", False),
        ("AZURE_ROUTER_MODE", False),
        ("PROXMOX_HOST", False),
        ("PROXMOX_USER", False),
        ("PROXMOX_TOKEN_NAME", False),
        ("PROXMOX_TOKEN_VALUE", True),
        ("PROXMOX_PASSWORD", True),
        ("PROXMOX_DEFAULT_NODE", False),
        ("ESXI_HOST", False),
        ("ESXI_USER", False),
        ("ESXI_PASS", True),
        ("SYSLOG_PORT", False),
        ("NET_FIREWALL_HOST", False),
        ("NET_ADMIN_USER", False),
        ("NET_ADMIN_PASS", True),
        ("NAS_HOST", False),
        ("NAS_PORT", False),
        ("NAS_USER", False),
        ("NAS_PASS", True),
        ("NAS_VOLUME_PATH", False),
    ]

    found_keys: List[str] = []
    missing_or_placeholder_keys: List[str] = []

    placeholders = (
        "your-foundry-resource",
        "your-azure-api-key",
        "xxxxxxxx-xxxx",
        "your-network-ssh-password",
        "your-esxi-password",
        "your-nas-password",
    )

    for key_name, is_secret in expected_keys:
        raw_val = os.getenv(key_name, "").strip()
        is_placeholder = any(ph in raw_val for ph in placeholders)
        if raw_val and not is_placeholder:
            display_val = _mask_secret(raw_val) if is_secret else raw_val
            found_keys.append(f"{key_name}={display_val}")
        else:
            missing_or_placeholder_keys.append(key_name)

    if found_keys:
        logger.info(
            "[ENV] Cles de configuration trouvees (%d) : %s",
            len(found_keys),
            " | ".join(found_keys),
        )
    if missing_or_placeholder_keys:
        logger.info(
            "[ENV] Cles absentes ou valeurs d'exemple ignorees (%d) : %s",
            len(missing_or_placeholder_keys),
            ", ".join(missing_or_placeholder_keys),
        )

    return ENV_FILE_PATH.is_file()


# Appel immédiat avant toute définition de classe ou lecture os.getenv()
initialize_environment()


class RuntimeConfig(BaseModel):
    """Configuration dynamique du système Multi-Agents et des connecteurs."""

    # Azure AI Foundry - Model Router (2025-11-18)
    azure_openai_endpoint: str = Field(
        default_factory=lambda: os.getenv("AZURE_OPENAI_ENDPOINT", "").strip()
    )
    azure_openai_api_key: str = Field(
        default_factory=lambda: os.getenv("AZURE_OPENAI_API_KEY", "").strip()
    )
    azure_openai_deployment: str = Field(
        default_factory=lambda: os.getenv("AZURE_OPENAI_DEPLOYMENT", "model-router").strip()
    )
    azure_openai_api_version: str = Field(
        default_factory=lambda: os.getenv("AZURE_OPENAI_API_VERSION", "2025-01-01-preview").strip()
    )
    azure_router_mode: Literal["Balanced", "Quality", "Cost"] = Field(
        default_factory=lambda: os.getenv("AZURE_ROUTER_MODE", "Balanced").strip()  # type: ignore
    )

    # Proxmox VE API
    proxmox_host: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_HOST", "https://proxmox.example.invalid:8006").strip()
    )
    proxmox_user: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_USER", "automation@pam").strip()
    )
    proxmox_token_name: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_TOKEN_NAME", "").strip()
    )
    proxmox_token_value: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_TOKEN_VALUE", "").strip()
    )
    proxmox_password: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_PASSWORD", "").strip()
    )
    proxmox_verify_ssl: bool = Field(
        default_factory=lambda: os.getenv("PROXMOX_VERIFY_SSL", "false").strip().lower() == "true"
    )
    proxmox_default_node: str = Field(
        default_factory=lambda: os.getenv("PROXMOX_DEFAULT_NODE", "pve-demo").strip()
    )

    # VMware ESXi / vSphere API (pyVmomi SOAP)
    esxi_host: str = Field(
        default_factory=lambda: os.getenv("ESXI_HOST", "esxi.example.invalid").strip()
    )
    esxi_user: str = Field(
        default_factory=lambda: os.getenv("ESXI_USER", "automation").strip()
    )
    esxi_pass: str = Field(
        default_factory=lambda: os.getenv("ESXI_PASS", "").strip()
    )
    esxi_port: int = Field(
        default_factory=lambda: int(os.getenv("ESXI_PORT", "443").strip())
    )

    # Sécurité & Exécution
    execution_approval_mode: Literal["hitl", "auto"] = Field(
        default_factory=lambda: os.getenv("EXECUTION_APPROVAL_MODE", "hitl").strip()  # type: ignore
    )
    dry_run_mode: bool = Field(
        default_factory=lambda: os.getenv("DRY_RUN_MODE", "true").strip().lower() == "true"
    )
    enable_demo_fallback: bool = Field(
        default_factory=lambda: os.getenv("ENABLE_DEMO_FALLBACK", "true").strip().lower() == "true"
    )

    # Seuils de supervision
    storage_alert_threshold_percent: float = Field(
        default_factory=lambda: float(os.getenv("STORAGE_ALERT_THRESHOLD_PERCENT", "90.0"))
    )
    cpu_alert_threshold_percent: float = Field(
        default_factory=lambda: float(os.getenv("CPU_ALERT_THRESHOLD_PERCENT", "90.0"))
    )
    ram_alert_threshold_percent: float = Field(
        default_factory=lambda: float(os.getenv("RAM_ALERT_THRESHOLD_PERCENT", "92.0"))
    )
    monitoring_interval_seconds: int = Field(
        default_factory=lambda: int(os.getenv("MONITORING_INTERVAL_SECONDS", "30"))
    )

    # Récepteur Syslog Réseau & Administration SSH CLI (Netmiko)
    syslog_host: str = Field(
        default_factory=lambda: os.getenv("SYSLOG_HOST", "0.0.0.0").strip()
    )
    syslog_port: int = Field(
        default_factory=lambda: int(os.getenv("SYSLOG_PORT", "1514").strip())
    )
    net_firewall_host: str = Field(
        default_factory=lambda: os.getenv(
            "NET_FIREWALL_HOST",
            os.getenv("SYSLOG_HOST", "firewall.example.invalid")
            if os.getenv("SYSLOG_HOST", "0.0.0.0").strip() != "0.0.0.0"
            else "firewall.example.invalid",
        ).strip()
    )
    net_admin_user: str = Field(
        default_factory=lambda: os.getenv("NET_ADMIN_USER", "infra-agent").strip()
    )
    net_admin_pass: str = Field(
        default_factory=lambda: os.getenv("NET_ADMIN_PASS", "").strip()
    )
    net_ssh_port: int = Field(
        default_factory=lambda: int(os.getenv("NET_SSH_PORT", "22").strip())
    )

    # Serveur NAS Synology DSM / TrueNAS (Storage Layer)
    nas_host: str = Field(
        default_factory=lambda: os.getenv("NAS_HOST", "nas.example.invalid").strip()
    )
    nas_port: int = Field(
        default_factory=lambda: int(os.getenv("NAS_PORT", "5000").strip())
    )
    nas_ssh_port: int = Field(
        default_factory=lambda: int(os.getenv("NAS_SSH_PORT", "22").strip())
    )
    nas_user: str = Field(
        default_factory=lambda: os.getenv("NAS_USER", "demo-user").strip()
    )
    nas_pass: str = Field(
        default_factory=lambda: os.getenv("NAS_PASS", "").strip()
    )
    nas_volume_path: str = Field(
        default_factory=lambda: os.getenv("NAS_VOLUME_PATH", "/volume1/demo-backups").strip()
    )
    nas_keep_last_backups: int = Field(
        default_factory=lambda: int(os.getenv("NAS_KEEP_LAST_BACKUPS", "3").strip())
    )

    # ChatOps (Webhook Teams / Discord / Slack)
    chatops_webhook_url: str = Field(
        default_factory=lambda: os.getenv("CHATOPS_WEBHOOK_URL", "").strip()
    )
    chatops_platform: Literal["teams", "discord", "slack"] = Field(
        default_factory=lambda: (os.getenv("CHATOPS_PLATFORM", "teams").strip().lower() or "teams")  # type: ignore
    )
    chatops_enabled: bool = Field(
        default_factory=lambda: os.getenv("CHATOPS_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
    )

    @property
    def is_chatops_configured(self) -> bool:
        url = (self.chatops_webhook_url or "").strip()
        return bool(re.match(r"^https?://[^\s/]+\.[^\s]+", url) or re.match(r"^https?://(localhost|\d{1,3}(\.\d{1,3}){3})(:\d+)?/\S*", url))

    @property
    def is_azure_configured(self) -> bool:
        return bool(
            self.azure_openai_endpoint
            and self.azure_openai_api_key
            and "your-foundry-resource" not in self.azure_openai_endpoint
            and "your-azure-api-key" not in self.azure_openai_api_key
        )

    @property
    def is_proxmox_configured(self) -> bool:
        has_token = bool(
            self.proxmox_token_name
            and self.proxmox_token_value
            and "xxxxxxxx" not in self.proxmox_token_value
        )
        has_password = bool(self.proxmox_password)
        return bool(self.proxmox_host and (has_token or has_password))

    @property
    def is_esxi_configured(self) -> bool:
        return bool(
            self.esxi_host
            and self.esxi_user
            and self.esxi_pass
            and "your-esxi-password" not in self.esxi_pass
        )

    @property
    def is_network_ssh_configured(self) -> bool:
        return bool(
            self.net_admin_user
            and self.net_admin_pass
            and "your-network-ssh-password" not in self.net_admin_pass
        )

    @property
    def is_nas_configured(self) -> bool:
        return bool(
            self.nas_host
            and self.nas_user
            and self.nas_pass
            and "your-nas-password" not in self.nas_pass
        )

    def log_startup_summary(self) -> None:
        """Affiche l'état effectif des connecteurs Proxmox VE et Azure AI Foundry."""
        if self.is_azure_configured:
            logger.info(
                "[CONFIG] Connecteur Azure AI Foundry ACTIF -> Endpoint=%s | Deployment=%s | Mode=%s | Key=%s",
                self.azure_openai_endpoint,
                self.azure_openai_deployment,
                self.azure_router_mode,
                _mask_secret(self.azure_openai_api_key),
            )
        else:
            logger.warning(
                "[CONFIG] Connecteur Azure AI Foundry NON CONFIGURE -> Bascule en mode Fallback Demo (Moteur ReAct local)."
            )

        if self.is_proxmox_configured:
            auth_type = (
                f"Token API ({self.proxmox_user}!{self.proxmox_token_name}={_mask_secret(self.proxmox_token_value)})"
                if self.proxmox_token_value
                else f"Password ({self.proxmox_user})"
            )
            logger.info(
                "[CONFIG] Connecteur Proxmox VE ACTIF -> Host=%s | Node=%s | Auth=%s",
                self.proxmox_host,
                self.proxmox_default_node,
                auth_type,
            )
        else:
            logger.warning(
                "[CONFIG] Connecteur Proxmox VE NON CONFIGURE -> Bascule en mode Fallback Demo (Telemetrie simulee)."
            )


# Singleton de configuration initialisé après load_dotenv()
config = RuntimeConfig()
config.log_startup_summary()
