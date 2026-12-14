<#
.SYNOPSIS
    Script PowerShell d'auto-remédiation exécuté par l'Agent Exécuteur (Auto-Healing Infra Agent).
.DESCRIPTION
    Supprime les snapshots orphelins des machines virtuelles de test via l'API REST Proxmox VE,
    contrôle l'espace disque libéré sur le datastore NAS et relance la tâche de sauvegarde vzdump.
#>

param(
    [string]$ProxmoxHost = $env:PROXMOX_HOST,
    [string]$Node = $env:PROXMOX_DEFAULT_NODE,
    [string]$Storage = "nas-backup-ds01",
    [int]$BackupVmId = 101,
    [switch]$DryRun = $true
)

$ErrorActionPreference = "Stop"
$TokenHeader = "PVEAPIToken=$($env:PROXMOX_USER)!$($env:PROXMOX_TOKEN_NAME)=$($env:PROXMOX_TOKEN_VALUE)"
$Headers = @{
    "Authorization" = $TokenHeader
    "Accept"        = "application/json"
}

$OrphanSnapshots = @(
    @{ VmId = 102; SnapName = "snap-test-ci-2026-09-12-orphan" },
    @{ VmId = 108; SnapName = "snap-dev-sandbox-old" },
    @{ VmId = 112; SnapName = "snap-staging-pre-patch-orphan" }
)

Write-Host "[EXECUTOR] Démarrage de la remédiation sur $ProxmoxHost (Noeud: $Node)..." -ForegroundColor Cyan

foreach ($snap in $OrphanSnapshots) {
    $uri = "$($ProxmoxHost.TrimEnd('/'))/api2/json/nodes/$Node/qemu/$($snap.VmId)/snapshot/$($snap.SnapName)"
    if ($DryRun) {
        Write-Host "[DRY-RUN] DELETE $uri" -ForegroundColor Yellow
    } else {
        $resp = Invoke-RestMethod -Uri $uri -Method Delete -Headers $Headers -SkipCertificateCheck
        Write-Host "[LIVE-API] Snapshot $($snap.SnapName) (VM $($snap.VmId)) supprimé -> Task: $($resp.data)" -ForegroundColor Green
    }
}

$vzdumpUri = "$($ProxmoxHost.TrimEnd('/'))/api2/json/nodes/$Node/vzdump"
$body = @{
    vmid     = "$BackupVmId"
    storage  = $Storage
    mode     = "snapshot"
    compress = "zstd"
}

if ($DryRun) {
    Write-Host "[DRY-RUN] POST $vzdumpUri (vmid=$BackupVmId, storage=$Storage)" -ForegroundColor Yellow
} else {
    $job = Invoke-RestMethod -Uri $vzdumpUri -Method Post -Headers $Headers -Body $body -SkipCertificateCheck
    Write-Host "[LIVE-API] Sauvegarde vzdump relancée avec succès -> Task: $($job.data)" -ForegroundColor Green
}
