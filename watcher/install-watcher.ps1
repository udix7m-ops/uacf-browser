<#
.SYNOPSIS
  Installs the UACF watcher as a per-user scheduled task.

.DESCRIPTION
  * Repo root is derived from this script's location ($PSScriptRoot's
    parent).
  * Canonical data root: ~/Documents/UACF (%USERPROFILE%\Documents\UACF)
    - broker DB (uacf-broker.sqlite3), watcher token, logs and heartbeat
    all live there, matching broker/native-host/admin defaults.
    Override only deliberately and consistently everywhere (-DataRoot
    or UACF_DATA_ROOT); it is created if missing.
  * Python is discovered via the py launcher ("py -3", any 3.x - never a
    pinned minor version), falling back to python.exe on PATH.
  * The watcher principal is registered with the broker core with the
    single scope "intent" - it can report launch intents and nothing else.
    (This script uses broker.core.Broker.register with scopes=('intent',)
    against the canonical DB; agent/human provisioning is broker.admin.)
  * The token file is created empty and ACL'd (icacls, current user's
    SID only, inheritance removed) BEFORE the token is written into it,
    so the secret never sits in a file with inherited ACLs. An existing
    token file is JSON-validated (token present, principal
    uacf-watcher, scope intent) and re-ACL'd; an invalid one fails
    loudly with rotate/remove instructions. The token is never printed.
  * Every step checks its exit code and fails loudly (throw) instead of
    claiming success.
  * Scheduled task: starts at logon, restarts on failure, no execution
    time limit, ignores duplicate instances.
  * After starting, broker /health is probed if reachable and verified:
    ok must be true AND service must identify the UACF broker (a random
    process squatting on the port is called out, not trusted). If it is
    not reachable this script says so - it does not claim the broker
    is up.
    The watcher itself keeps running and retries retryable intent
    failures with backoff while the browser process stays alive (see
    docs/SECURITY.md); a launch whose browser exits during an outage
    is lost.

  Uninstall: see docs/SECURITY.md ("Uninstall") - in short:
    Stop-ScheduledTask -TaskName 'UACF Watcher'
    Unregister-ScheduledTask -TaskName 'UACF Watcher' -Confirm:$false
    then revoke the uacf-watcher principal in the broker and delete the
    token file. Deleting the task alone does not revoke the token.

  NOTE: Windows PowerShell. Not executed on the Linux dev VM - physical
  Windows proof is NOT RUN (see README.md).
#>
[CmdletBinding()]
param(
    [string]$DataRoot,
    [int]$Port = 0,
    [switch]$SkipHealthCheck
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "UACF watcher install failed at step '$Step' (exit code $LASTEXITCODE)." }
}

$watcherDir = $PSScriptRoot
if (-not $watcherDir) { $watcherDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $watcherDir
$watcherScript = Join-Path $watcherDir 'uacf_watcher.ps1'
if (-not (Test-Path -LiteralPath $watcherScript)) { throw "Watcher script not found: $watcherScript" }

if (-not $DataRoot) { $DataRoot = $env:UACF_DATA_ROOT }
if (-not $DataRoot) {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if (-not $docs) { $docs = Join-Path $env:USERPROFILE 'Documents' }
    $DataRoot = Join-Path $docs 'UACF'
}
if ($Port -ne 0 -and ($Port -lt 1 -or $Port -gt 65535)) {
    throw "UACF watcher install: -Port must be 1-65535, got $Port."
}
if ($Port -le 0 -and $env:UACF_BROKER_PORT) {
    $parsedPort = 0
    if (-not [int]::TryParse($env:UACF_BROKER_PORT, [ref]$parsedPort) -or
        $parsedPort -lt 1 -or $parsedPort -gt 65535) {
        throw "UACF watcher install: UACF_BROKER_PORT must be an integer 1-65535, got '$env:UACF_BROKER_PORT'."
    }
    $Port = $parsedPort
}
if ($Port -le 0) { $Port = 8765 }

foreach ($d in @($DataRoot, (Join-Path $DataRoot 'logs'))) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        Write-Host "Created $d"
    }
}

# ------------------------------------------------------------- discover py -
$pythonExe = $null; $pythonArgs = @()
$pyCmd = Get-Command 'py.exe' -ErrorAction SilentlyContinue
if ($pyCmd) {
    & $pyCmd.Source -3 --version | Out-Null
    if ($LASTEXITCODE -eq 0) { $pythonExe = $pyCmd.Source; $pythonArgs = @('-3') }
}
if (-not $pythonExe) {
    $pythonCmd = Get-Command 'python.exe' -ErrorAction SilentlyContinue
    if ($pythonCmd) {
        & $pythonCmd.Source --version | Out-Null
        if ($LASTEXITCODE -eq 0) { $pythonExe = $pythonCmd.Source; $pythonArgs = @() }
    }
}
if (-not $pythonExe) {
    throw 'No Python 3 found (tried "py -3" and python.exe on PATH). Install Python 3, then re-run.'
}
Write-Host "Using Python: $pythonExe $($pythonArgs -join ' ')"

# ---------------------------------------------- register watcher principal -
$tokenPath = Join-Path $DataRoot 'token.uacf-watcher.local.json'
$dbPath = Join-Path $DataRoot 'uacf-broker.sqlite3'
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$currentUser = "$env:USERDOMAIN\$env:USERNAME"
function Set-TokenFileAcl {
    # SID-based grant (domain/name independent), inheritance removed.
    & icacls.exe $tokenPath /inheritance:r /grant:r "*${currentSid}:(R,W)" | Out-Null
    Assert-LastExitCode 'icacls token file ACL'
}
function Assert-TokenFileValid([string]$When) {
    try { $parsed = Get-Content -LiteralPath $tokenPath -Raw | ConvertFrom-Json }
    catch {
        throw ("Watcher token file $tokenPath is not valid JSON ($When). If the " +
               "uacf-watcher principal exists, rotate it (py -3 -m broker.admin " +
               "rotate uacf-watcher) and write the new token into this file, or " +
               "delete the file and re-run this installer after revoking the " +
               "principal. Do not reuse another agent's token.")
    }
    if ($parsed.PSObject.Properties.Name -notcontains 'token' -or
        $parsed.token -isnot [string] -or $parsed.token.Length -lt 16) {
        throw ("Watcher token file $tokenPath has no usable 'token' string ($When). " +
               "Rotate uacf-watcher or delete the file and re-run after revoking; " +
               "see docs/SECURITY.md.")
    }
    if ($parsed.PSObject.Properties.Name -contains 'principal' -and
        $parsed.principal -ne 'uacf-watcher') {
        throw "Watcher token file $tokenPath names principal '$($parsed.principal)', expected 'uacf-watcher'. Refusing to use another principal's token."
    }
    if ($parsed.PSObject.Properties.Name -contains 'scopes') {
        $scopeList = @($parsed.scopes)
        if ($scopeList.Count -ne 1 -or $scopeList[0] -ne 'intent') {
            throw "Watcher token file $tokenPath does not carry exactly the 'intent' scope. Refusing; re-provision uacf-watcher with scope intent only."
        }
    }
}

if (-not (Test-Path -LiteralPath $tokenPath)) {
    # Create + ACL BEFORE any secret is written.
    New-Item -ItemType File -Path $tokenPath | Out-Null
    Set-TokenFileAcl
    $env:UACF_BROKER_DB = $dbPath
    $env:UACF_WATCHER_TOKEN_PATH = $tokenPath
    $env:UACF_REPO_ROOT = $repoRoot
    # Scope "intent" ONLY: the watcher may report launch intents, nothing
    # else (no browser control, no approval, no admin). Writing into the
    # pre-created file preserves its ACL.
    $registerCode = @'
import json, os, sys
sys.path.insert(0, os.environ["UACF_REPO_ROOT"])
from broker.core import Broker
broker = Broker(os.environ["UACF_BROKER_DB"])
token = broker.register("uacf-watcher", actor_type="watcher", scopes=("intent",))
with open(os.environ["UACF_WATCHER_TOKEN_PATH"], "w", encoding="utf-8") as fh:
    json.dump({"token": token, "principal": "uacf-watcher", "scopes": ["intent"]}, fh)
'@
    & $pythonExe @pythonArgs -c $registerCode
    if ($LASTEXITCODE -ne 0) {
        # Remove the still-empty placeholder so a re-run starts clean.
        if ((Get-Item -LiteralPath $tokenPath).Length -eq 0) {
            Remove-Item -LiteralPath $tokenPath -Force
        }
        throw ("Registering the uacf-watcher principal failed (exit code $LASTEXITCODE). " +
               "If the principal already exists but its token file was deleted, rotate it " +
               "(py -3 -m broker.admin rotate uacf-watcher) and write the new token to " +
               "$tokenPath yourself - do not reuse another agent's token.")
    }
    Assert-TokenFileValid 'after registration'
    Write-Host "Registered uacf-watcher principal (scope: intent only); token file created, ACL'd to your SID, then written (not printed)."
} else {
    Assert-TokenFileValid 'existing file'
    Set-TokenFileAcl
    Write-Host "Watcher token file already exists and validated; ACL restricted to your SID: $tokenPath"
}

# ------------------------------------------------------------ scheduled task
$argument = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$watcherScript`" -DataRoot `"$DataRoot`" -Port $Port"
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $argument -WorkingDirectory $repoRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
$principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'UACF Watcher' -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal -Force | Out-Null
Write-Host "Scheduled task 'UACF Watcher' registered (logon trigger, restart on failure, no time limit)."

Start-ScheduledTask -TaskName 'UACF Watcher'
Start-Sleep -Seconds 2
$task = Get-ScheduledTask -TaskName 'UACF Watcher'
if ($task.State -ne 'Running') {
    Write-Warning "Scheduled task state is '$($task.State)', not 'Running'. Check Task Scheduler history and $(Join-Path $DataRoot 'logs\watcher.log.jsonl')."
} else {
    Write-Host 'Scheduled task is Running.'
}

# ------------------------------------------------------------- health probe -
if (-not $SkipHealthCheck) {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -Method Get -TimeoutSec 3
        if ($health.PSObject.Properties.Name -contains 'ok' -and
            $health.ok -eq $true -and
            $health.PSObject.Properties.Name -contains 'service' -and
            ([string]$health.service) -like 'uacf*') {
            Write-Host "Broker /health verified on port $Port (ok=true, service=$($health.service))."
        } else {
            Write-Warning ("Something answered http://127.0.0.1:$Port/health but it did NOT " +
                "verify as the UACF broker (expected ok=true and a uacf* service name; got: " +
                "$($health | ConvertTo-Json -Compress)). Another process may be squatting " +
                "on the port - intents will fail until the real broker owns it.")
        }
    } catch {
        Write-Warning ("Broker /health NOT reachable at http://127.0.0.1:$Port/health ($($_.Exception.Message)). " +
                       'The watcher is installed but intents will be retried with backoff until the broker is running. ' +
                       'This installer does not start the broker.')
    }
}

Write-Host ''
Write-Host 'UACF watcher install finished.'
Write-Host "  Repo root : $repoRoot"
Write-Host "  Data root : $DataRoot"
Write-Host "  Log       : $(Join-Path $DataRoot 'logs\watcher.log.jsonl')"
Write-Host "  Heartbeat : $(Join-Path $DataRoot 'watcher.heartbeat.json')"
Write-Host 'Uninstall: Stop/Unregister the "UACF Watcher" task, revoke the uacf-watcher'
Write-Host 'principal in the broker, and delete the token file (docs/SECURITY.md).'
