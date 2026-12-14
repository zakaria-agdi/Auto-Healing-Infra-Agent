import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple

from netmiko import ConnectHandler, SSHDetect
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoBaseException,
    NetmikoTimeoutException,
)

from app.config import config

logger = logging.getLogger("auto_healing.network_client")


class NetworkClient:
    """
    Connecteur SSH sécurisé basé sur Netmiko pour l'Agent Exécuteur (ExecutorAgent).
    Permet d'appliquer dynamiquement des commandes CLI de remédiation sur des
    équipements réseau (pare-feux Stormshield, Zyxel, routeurs/switchs Cisco IOS, Linux, etc.).
    """

    def __init__(
        self,
        username: Optional[str] = None,
        password: Optional[str] = None,
        port: Optional[int] = None,
    ) -> None:
        self.username = username or config.net_admin_user
        self.password = password or config.net_admin_pass
        self.port = port or config.net_ssh_port

    async def test_connection(
        self, host: Optional[str] = None
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Teste de manière asynchrone (via asyncio.to_thread) la connexion SSH Netmiko
        vers le pare-feu Zyxel USG FLEX 100 (firewall.example.invalid:22 par défaut, `device_type="zyxel_os"`).
        """
        target_host = (host or config.net_firewall_host or "firewall.example.invalid").strip()
        return await asyncio.to_thread(self._sync_test_connection, target_host)

    def _sync_test_connection(
        self, host: str
    ) -> Tuple[bool, str, Dict[str, Any]]:
        if not config.is_network_ssh_configured:
            return (
                False,
                f"Identifiants SSH réseau non configurés pour {host}:{self.port}.",
                {"host": host, "port": self.port, "configured": False},
            )
        conn_params: Dict[str, Any] = {
            "device_type": "zyxel_os",
            "host": host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "conn_timeout": 6,
            "auth_timeout": 6,
            "banner_timeout": 6,
        }
        try:
            with ConnectHandler(**conn_params) as net_connect:
                prompt = net_connect.find_prompt().strip()
                return (
                    True,
                    f"Connecté en SSH (Netmiko `zyxel_os`) à {host}:{self.port} — Prompt: `{prompt}` (User: {self.username})",
                    {
                        "host": host,
                        "port": self.port,
                        "device_type": "zyxel_os",
                        "prompt": prompt,
                        "user": self.username,
                    },
                )
        except Exception as exc:
            return (
                False,
                f"Erreur de connexion SSH Netmiko sur {host}:{self.port} : {exc}",
                {"host": host, "port": self.port, "error": str(exc)},
            )

    async def execute_cli_commands(
        self,
        host: str,
        device_type: str,
        commands: List[str],
        dry_run: Optional[bool] = None,
    ) -> Tuple[bool, str]:
        """
        Exécute de manière asynchrone (via asyncio.to_thread) une liste de commandes CLI
        sur un équipement réseau via SSH (Netmiko).
        - Supporte `device_type="autodetect"` (via SSHDetect) ou un type explicite (`cisco_ios`, `linux`, etc.).
        - Si `DRY_RUN_MODE=true` (ou `dry_run=True`), ouvre réellement la session SSH pour vérifier
          l'accès et le prompt, mais N'ENVOIE AUCUNE commande de configuration et logge l'opération.
        - Capture rigoureusement `NetmikoTimeoutException`, `NetmikoAuthenticationException` et `NetmikoBaseException`.
        """
        is_dry_run = config.dry_run_mode if dry_run is None else dry_run
        clean_host = (
            host.replace("network-device://", "")
            .replace("https://", "")
            .replace("http://", "")
            .split("/")[0]
            .split(":")[0]
            .strip()
        )
        normalized_device_type = (device_type or "autodetect").strip().lower()
        clean_commands = [str(cmd).strip() for cmd in commands if str(cmd).strip()]

        return await asyncio.to_thread(
            self._sync_execute_cli_commands,
            clean_host,
            normalized_device_type,
            clean_commands,
            is_dry_run,
        )

    def _sync_execute_cli_commands(
        self,
        host: str,
        device_type: str,
        commands: List[str],
        is_dry_run: bool,
    ) -> Tuple[bool, str]:
        if not self.username or not self.password:
            msg = (
                f"[SSH-ERROR] Identifiants SSH réseau (NET_ADMIN_USER / NET_ADMIN_PASS) "
                f"non configurés pour se connecter à {host}:{self.port}."
            )
            logger.error(msg)
            return False, msg

        base_params: Dict[str, Any] = {
            "host": host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "conn_timeout": 8,
            "auth_timeout": 8,
            "banner_timeout": 8,
        }

        try:
            resolved_type = device_type
            if resolved_type in ("autodetect", "auto", "", "zyxel", "zywall", "usg"):
                logger.info(
                    "[NETMIKO] Auto-detection / resolution du device_type SSH sur %s:%d (user=%s)...",
                    host,
                    self.port,
                    self.username,
                )
                if resolved_type in ("zyxel", "zywall", "usg"):
                    resolved_type = "zyxel_os"
                else:
                    try:
                        guesser = SSHDetect(**{**base_params, "device_type": "autodetect"})
                        best_match = guesser.autodetect()
                        resolved_type = best_match or "zyxel_os"
                    except Exception:
                        resolved_type = "zyxel_os"
                logger.info(
                    "[NETMIKO] Type d'equipement retenu pour %s : %s",
                    host,
                    resolved_type,
                )

            conn_params = {**base_params, "device_type": resolved_type}
            logger.info(
                "[NETMIKO] Ouverture de la session SSH vers %s:%d (device_type=%s, dry_run=%s)...",
                host,
                self.port,
                resolved_type,
                is_dry_run,
            )

            with ConnectHandler(**conn_params) as net_connect:
                prompt = net_connect.find_prompt()

                if is_dry_run:
                    dry_msg = (
                        f"[DRY-RUN SSH OK] Connexion SSH établie et vérifiée sur {host}:{self.port} "
                        f"(device_type={resolved_type}, prompt='{prompt}'). "
                        f"DRY_RUN_MODE=true : aucune commande de configuration envoyée. "
                        f"Commandes validées prêtes à être poussées : {commands}"
                    )
                    logger.info(dry_msg)
                    return True, dry_msg

                outputs: List[str] = []
                for cmd in commands:
                    cmd_out = net_connect.send_command(cmd, expect_string=r"[#>$%]")
                    outputs.append(f"{prompt} {cmd}\n{cmd_out.strip()}")

                combined_output = "\n\n".join(outputs).strip()
                success_msg = (
                    f"[LIVE-SSH OK] {len(commands)} commande(s) CLI exécutée(s) sur {host}:{self.port} "
                    f"(device_type={resolved_type}, prompt='{prompt}') :\n{combined_output}"
                )
                logger.info(success_msg)
                return True, success_msg

        except NetmikoTimeoutException as exc:
            err_msg = (
                f"[SSH-TIMEOUT] Équipement réseau {host}:{self.port} injoignable "
                f"(NetmikoTimeoutException) : {exc}"
            )
            logger.error(err_msg)
            return False, err_msg

        except NetmikoAuthenticationException as exc:
            err_msg = (
                f"[SSH-AUTH-FAILED] Échec d'authentification SSH sur {host}:{self.port} "
                f"avec l'utilisateur '{self.username}' (NetmikoAuthenticationException) : {exc}"
            )
            logger.error(err_msg)
            return False, err_msg

        except NetmikoBaseException as exc:
            err_msg = (
                f"[SSH-NETMIKO-ERROR] Erreur Netmiko sur {host}:{self.port} "
                f"(device_type={device_type}) : {exc}"
            )
            logger.error(err_msg)
            return False, err_msg

        except Exception as exc:
            err_msg = (
                f"[SSH-UNEXPECTED-ERROR] Erreur lors de la connexion SSH à {host}:{self.port} : {exc}"
            )
            logger.error(err_msg)
            return False, err_msg


network_client = NetworkClient()
