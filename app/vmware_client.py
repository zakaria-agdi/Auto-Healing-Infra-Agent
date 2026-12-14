import asyncio
import logging
import ssl
from typing import Any, Dict, List, Optional, Tuple

import pyVim.connect as pyvim_connect
from pyVim.connect import Disconnect, SmartConnect
from pyVim.task import WaitForTask
from pyVmomi import vim, vmodl

from app.config import config

logger = logging.getLogger("auto_healing.vmware_client")


def SmartConnectNoSSL(**kwargs: Any) -> Any:
    """
    Wrapper compatible pyVmomi 8.x et 9.x pour se connecter en SOAP à ESXi
    en ignorant les certificats auto-signés.
    """
    if hasattr(pyvim_connect, "SmartConnectNoSSL"):
        return getattr(pyvim_connect, "SmartConnectNoSSL")(**kwargs)
    return SmartConnect(disableSslCertValidation=True, **kwargs)


class VMwareClient:
    """
    Connecteur asynchrone pour VMware ESXi / vSphere via l'API SOAP pyVmomi.
    Utilise `pyVim.connect.SmartConnectNoSSL` pour ignorer les certificats auto-signés
    et encapsule toutes les opérations bloquantes dans `asyncio.to_thread` afin de ne
    jamais bloquer l'Event Loop de FastAPI.
    """

    def __init__(
        self,
        host: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        port: Optional[int] = None,
    ) -> None:
        self.host = self._clean_host(host or config.esxi_host)
        self.user = user or config.esxi_user
        self.password = password or config.esxi_pass
        self.port = port or config.esxi_port

    @staticmethod
    def _clean_host(raw_host: str) -> str:
        return (
            raw_host.replace("https://", "")
            .replace("http://", "")
            .replace("esxi://", "")
            .replace("vmware://", "")
            .split("/")[0]
            .split(":")[0]
            .strip()
        )

    def _connect(self) -> Any:
        """Établit une connexion SOAP SmartConnectNoSSL vers l'hôte ESXi."""
        if not self.host or not self.user or not self.password:
            raise ValueError(
                f"Identifiants ESXi incomplets pour {self.host} (ESXI_HOST, ESXI_USER, ESXI_PASS)."
            )
        return SmartConnectNoSSL(
            host=self.host,
            user=self.user,
            pwd=self.password,
            port=self.port,
            connectionPoolTimeout=10,
        )

    async def test_connection(self) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Teste de manière asynchrone (via asyncio.to_thread) la connexion SOAP pyVmomi
        à l'hôte VMware ESXi et retourne la version d'ESXi et l'état du datastore principal.
        """
        return await asyncio.to_thread(self._sync_test_connection)

    def _sync_test_connection(self) -> Tuple[bool, str, Dict[str, Any]]:
        if not config.is_esxi_configured:
            return (
                False,
                f"Identifiants VMware ESXi non configurés pour {self.host}.",
                {"host": self.host, "configured": False},
            )
        si = None
        container = None
        try:
            si = self._connect()
            content = si.RetrieveContent()
            full_name = str(content.about.fullName)
            container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.Datastore], True
            )
            ds_names = [ds.summary.name for ds in container.view]
            return (
                True,
                f"Connecté à {full_name} ({self.host}:{self.port}) — Datastore(s): {', '.join(ds_names) or 'N/A'}",
                {
                    "host": self.host,
                    "port": self.port,
                    "esxi_version": full_name,
                    "datastores": ds_names,
                },
            )
        except Exception as exc:
            return (
                False,
                f"Erreur de connexion SOAP ESXi ({self.host}:{self.port}) : {exc}",
                {"host": self.host, "error": str(exc)},
            )
        finally:
            if container is not None:
                try:
                    container.Destroy()
                except Exception:
                    pass
            if si is not None:
                try:
                    Disconnect(si)
                except Exception:
                    pass

    async def get_datastore_usage(self, datastore_name: str) -> Dict[str, Any]:
        """
        Récupère de manière asynchrone (via asyncio.to_thread) l'état de capacité
        d'un datastore VMFS/NFS sur l'hôte ESXi.
        """
        return await asyncio.to_thread(
            self._sync_get_datastore_usage, datastore_name
        )

    def _sync_get_datastore_usage(self, datastore_name: str) -> Dict[str, Any]:
        si = None
        content = None
        container = None
        try:
            si = self._connect()
            content = si.RetrieveContent()
            container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.Datastore], True
            )

            target_ds = None
            for ds in container.view:
                if ds.summary.name == datastore_name:
                    target_ds = ds
                    break
            if target_ds is None and container.view:
                target_ds = container.view[0]

            if target_ds is None:
                return {
                    "ok": False,
                    "error": f"[VMWARE-ERROR] Aucun datastore '{datastore_name}' trouvé sur {self.host}.",
                }

            capacity_bytes = float(target_ds.summary.capacity or 0)
            free_bytes = float(target_ds.summary.freeSpace or 0)
            used_bytes = max(capacity_bytes - free_bytes, 0.0)

            total_gb = round(capacity_bytes / (1024**3), 2) if capacity_bytes else 0.0
            free_gb = round(free_bytes / (1024**3), 2) if free_bytes else 0.0
            used_gb = round(used_bytes / (1024**3), 2) if used_bytes else 0.0
            used_pct = (
                round((used_bytes / capacity_bytes) * 100.0, 1)
                if capacity_bytes > 0
                else 0.0
            )

            return {
                "ok": True,
                "datastore": target_ds.summary.name,
                "type": target_ds.summary.type,
                "total_gb": total_gb,
                "used_gb": used_gb,
                "avail_gb": free_gb,
                "used_percent": used_pct,
                "accessible": bool(target_ds.summary.accessible),
            }

        except vim.fault.InvalidLogin as exc:
            msg = f"[VMWARE-ERROR] Échec d'authentification SOAP sur ESXi {self.host} (InvalidLogin) : {exc.msg}"
            logger.error(msg)
            return {"ok": False, "error": msg}
        except vmodl.MethodFault as exc:
            msg = f"[VMWARE-ERROR] Fault SOAP VMware sur {self.host} (vmodl.MethodFault) : {exc.msg}"
            logger.error(msg)
            return {"ok": False, "error": msg}
        except Exception as exc:
            msg = f"[VMWARE-ERROR] Impossible d'interroger le datastore '{datastore_name}' sur {self.host} : {exc}"
            logger.error(msg)
            return {"ok": False, "error": msg}
        finally:
            if container is not None:
                try:
                    container.Destroy()
                except Exception:
                    pass
            if si is not None:
                try:
                    Disconnect(si)
                except Exception:
                    pass

    async def find_vm_by_name(self, vm_name: str) -> Dict[str, Any]:
        """
        Recherche de manière asynchrone (via asyncio.to_thread) une machine virtuelle
        par son nom sur l'hôte ESXi et inventorie son arbre de snapshots.
        """
        return await asyncio.to_thread(self._sync_find_vm_by_name, vm_name)

    def _sync_find_vm_by_name(self, vm_name: str) -> Dict[str, Any]:
        si = None
        container = None
        try:
            si = self._connect()
            content = si.RetrieveContent()
            container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.VirtualMachine], True
            )

            vm_obj = self._locate_vm_in_view(container.view, vm_name)
            if vm_obj is None:
                return {
                    "ok": False,
                    "found": False,
                    "vm_name": vm_name,
                    "error": f"[VMWARE-ERROR] Machine virtuelle '{vm_name}' introuvable sur l'hôte ESXi {self.host}.",
                }

            snapshots: List[Dict[str, Any]] = []
            if vm_obj.snapshot and vm_obj.snapshot.rootSnapshotList:
                snapshots = self._flatten_snapshots(vm_obj.snapshot.rootSnapshotList)

            return {
                "ok": True,
                "found": True,
                "vm_name": vm_obj.name,
                "power_state": str(vm_obj.runtime.powerState),
                "guest_os": str(vm_obj.config.guestFullName if vm_obj.config else ""),
                "snapshots": snapshots,
            }

        except vim.fault.InvalidLogin as exc:
            msg = f"[VMWARE-ERROR] Échec d'authentification SOAP sur ESXi {self.host} (InvalidLogin) : {exc.msg}"
            logger.error(msg)
            return {"ok": False, "found": False, "error": msg}
        except vmodl.MethodFault as exc:
            msg = f"[VMWARE-ERROR] Fault SOAP VMware lors de la recherche de '{vm_name}' sur {self.host} : {exc.msg}"
            logger.error(msg)
            return {"ok": False, "found": False, "error": msg}
        except Exception as exc:
            msg = f"[VMWARE-ERROR] Erreur de connexion ESXi ({self.host}) lors de la recherche de '{vm_name}' : {exc}"
            logger.error(msg)
            return {"ok": False, "found": False, "error": msg}
        finally:
            if container is not None:
                try:
                    container.Destroy()
                except Exception:
                    pass
            if si is not None:
                try:
                    Disconnect(si)
                except Exception:
                    pass

    async def remove_snapshot(
        self,
        vm_name: str,
        snapshot_name: str,
        dry_run: Optional[bool] = None,
        remove_children: bool = False,
        consolidate: bool = True,
    ) -> Tuple[bool, str]:
        """
        Supprime de manière asynchrone (via asyncio.to_thread) un snapshot sur une VM ESXi.
        - Si `DRY_RUN_MODE=true` (ou `dry_run=True`), se connecte réellement à l'hôte ESXi,
          localise la VM et le snapshot dans l'arbre `rootSnapshotList`, mais N'APPELLE PAS
          `RemoveSnapshot_Task`.
        - Ferme systématiquement la session via `Disconnect(si)` dans le bloc `finally`.
        """
        is_dry_run = config.dry_run_mode if dry_run is None else dry_run
        return await asyncio.to_thread(
            self._sync_remove_snapshot,
            vm_name,
            snapshot_name,
            is_dry_run,
            remove_children,
            consolidate,
        )

    async def prepare_live_esxi_incident(self) -> Dict[str, Any]:
        """
        Inspecte l'hôte ESXi réel (ex: esxi.example.invalid) :
        - Récupère le vrai datastore VMFS/NFS (ex: `shared-datastore`)
        - Identifie une vraie VM de test (ex: `demo-vm-02`)
        - Crée un vrai snapshot de test orphelin (`snap-test-pre-migration-orphan`) via `CreateSnapshot_Task`
          s'il n'existe pas encore, afin de pouvoir tester la suppression réelle de bout en bout.
        """
        return await asyncio.to_thread(self._sync_prepare_live_esxi_incident)

    def _sync_prepare_live_esxi_incident(self) -> Dict[str, Any]:
        si = None
        ds_container = None
        vm_container = None
        try:
            si = self._connect()
            content = si.RetrieveContent()
            full_name = str(content.about.fullName)

            # 1. Datastore réel
            ds_container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.Datastore], True
            )
            datastore_name = "datastore1"
            total_gb = 2500.0
            for ds in ds_container.view:
                datastore_name = ds.summary.name
                total_gb = round(float(ds.summary.capacity or 0) / (1024**3), 2)
                break

            # 2. Recherche d'une VM de test réelle (priorité aux VMs contenant 'test' dans leur nom)
            vm_container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.VirtualMachine], True
            )
            target_vm = None
            for vm in vm_container.view:
                if "test" in (vm.name or "").lower():
                    target_vm = vm
                    break
            if target_vm is None and vm_container.view:
                target_vm = vm_container.view[0]

            if target_vm is None:
                return {
                    "ok": False,
                    "error": f"[VMWARE-ERROR] Aucune VM trouvée sur l'hôte ESXi {self.host}.",
                }

            vm_name = target_vm.name
            snapshot_name = "snap-test-pre-migration-orphan"

            # 3. Vérifie si un snapshot existe déjà ou crée le snapshot de test sur la vraie VM
            existing_snap = None
            if target_vm.snapshot and target_vm.snapshot.rootSnapshotList:
                existing_snap = self._find_snapshot_in_tree(
                    target_vm.snapshot.rootSnapshotList, snapshot_name
                )
                if existing_snap is None and target_vm.snapshot.rootSnapshotList:
                    existing_snap = target_vm.snapshot.rootSnapshotList[0]
                    snapshot_name = existing_snap.name

            if existing_snap is None:
                logger.info(
                    "[VMWARE] Creation d'un vrai snapshot de test '%s' sur la VM '%s' (ESXi %s)...",
                    snapshot_name,
                    vm_name,
                    self.host,
                )
                task = target_vm.CreateSnapshot_Task(
                    name=snapshot_name,
                    description="Snapshot temporaire de test pre-migration (Orphelin a purger)",
                    memory=False,
                    quiesce=False,
                )
                WaitForTask(task)
                logger.info(
                    "[VMWARE] Snapshot '%s' cree avec succes sur '%s' (ESXi %s).",
                    snapshot_name,
                    vm_name,
                    self.host,
                )

            return {
                "ok": True,
                "esxi_version": full_name,
                "esxi_host": self.host,
                "datastore_name": datastore_name,
                "total_gb": total_gb,
                "vm_name": vm_name,
                "snapshot_name": snapshot_name,
            }
        except Exception as exc:
            msg = f"[VMWARE-ERROR] Erreur lors de la préparation sur ESXi {self.host} : {exc}"
            logger.error(msg)
            return {"ok": False, "error": msg}
        finally:
            if ds_container is not None:
                try:
                    ds_container.Destroy()
                except Exception:
                    pass
            if vm_container is not None:
                try:
                    vm_container.Destroy()
                except Exception:
                    pass
            if si is not None:
                try:
                    Disconnect(si)
                except Exception:
                    pass

    def _sync_remove_snapshot(
        self,
        vm_name: str,
        snapshot_name: str,
        is_dry_run: bool,
        remove_children: bool,
        consolidate: bool,
    ) -> Tuple[bool, str]:
        si = None
        container = None
        try:
            logger.info(
                "[VMWARE] Connexion SOAP SmartConnectNoSSL vers ESXi %s:%d (user=%s, dry_run=%s)...",
                self.host,
                self.port,
                self.user,
                is_dry_run,
            )
            si = self._connect()
            content = si.RetrieveContent()
            container = content.viewManager.CreateContainerView(
                content.rootFolder, [vim.VirtualMachine], True
            )

            vm_obj = self._locate_vm_in_view(container.view, vm_name)
            if vm_obj is None:
                msg = f"[VMWARE-ERROR] VM '{vm_name}' introuvable sur l'hôte ESXi {self.host}."
                logger.error(msg)
                return False, msg

            if not vm_obj.snapshot or not vm_obj.snapshot.rootSnapshotList:
                msg = f"[VMWARE-ERROR] La VM '{vm_obj.name}' sur {self.host} ne possède aucun snapshot actif."
                logger.error(msg)
                return False, msg

            snap_tree_entry = self._find_snapshot_in_tree(
                vm_obj.snapshot.rootSnapshotList, snapshot_name
            )
            if snap_tree_entry is None:
                msg = (
                    f"[VMWARE-ERROR] Snapshot '{snapshot_name}' introuvable sur la VM "
                    f"'{vm_obj.name}' (ESXi {self.host})."
                )
                logger.error(msg)
                return False, msg

            if is_dry_run:
                dry_msg = (
                    f"[DRY-RUN VMWARE OK] Connecté à ESXi {self.host}:{self.port} — "
                    f"VM '{vm_obj.name}' et snapshot '{snap_tree_entry.name}' (id={snap_tree_entry.id}) localisés avec succès. "
                    f"DRY_RUN_MODE=true : tâche SOAP RemoveSnapshot_Task NON déclenchée."
                )
                logger.info(dry_msg)
                return True, dry_msg

            # Exécution réelle de la tâche SOAP RemoveSnapshot_Task
            task = snap_tree_entry.snapshot.RemoveSnapshot_Task(
                removeChildren=remove_children, consolidate=consolidate
            )
            WaitForTask(task)
            ok_msg = (
                f"[LIVE-VMWARE OK] Snapshot '{snap_tree_entry.name}' supprimé et consolidé avec succès "
                f"sur la VM '{vm_obj.name}' (ESXi {self.host}). Task state: {task.info.state}"
            )
            logger.info(ok_msg)
            return True, ok_msg

        except vim.fault.InvalidLogin as exc:
            err = f"[VMWARE-ERROR] Authentification refusée sur ESXi {self.host}:{self.port} (InvalidLogin) : {exc.msg}"
            logger.error(err)
            return False, err
        except vmodl.MethodFault as exc:
            err = f"[VMWARE-ERROR] Exception SOAP VMware (vmodl.MethodFault) sur {self.host}:{self.port} : {exc.msg}"
            logger.error(err)
            return False, err
        except Exception as exc:
            err = f"[VMWARE-ERROR] Impossible de contacter l'hôte ESXi {self.host}:{self.port} pour supprimer '{snapshot_name}' sur '{vm_name}' : {exc}"
            logger.error(err)
            return False, err
        finally:
            if container is not None:
                try:
                    container.Destroy()
                except Exception:
                    pass
            if si is not None:
                try:
                    Disconnect(si)
                    logger.info("[VMWARE] Session SOAP ESXi (%s) fermee proprement via Disconnect(si).", self.host)
                except Exception:
                    pass

    @staticmethod
    def _locate_vm_in_view(view_list: Any, vm_name: str) -> Any:
        target_lower = vm_name.strip().lower()
        for vm in view_list:
            if vm.name and vm.name.strip().lower() == target_lower:
                return vm
        return None

    @classmethod
    def _flatten_snapshots(
        cls, snap_list: Any
    ) -> List[Dict[str, Any]]:
        result: List[Dict[str, Any]] = []
        for item in snap_list:
            result.append(
                {
                    "name": item.name,
                    "id": item.id,
                    "description": item.description,
                    "create_time": str(item.createTime),
                    "state": str(item.state),
                }
            )
            if item.childSnapshotList:
                result.extend(cls._flatten_snapshots(item.childSnapshotList))
        return result

    @classmethod
    def _find_snapshot_in_tree(
        cls, snap_list: Any, snapshot_name: str
    ) -> Any:
        target_lower = snapshot_name.strip().lower()
        for item in snap_list:
            if item.name and item.name.strip().lower() == target_lower:
                return item
            if item.childSnapshotList:
                found = cls._find_snapshot_in_tree(
                    item.childSnapshotList, snapshot_name
                )
                if found is not None:
                    return found
        return None


vmware_client = VMwareClient()
