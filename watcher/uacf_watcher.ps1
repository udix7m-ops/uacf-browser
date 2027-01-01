<#
.SYNOPSIS
  UACF Watcher - attributes direct agent browser launches to an agent and
  posts an intent (URL + agent) to the local UACF broker.

.DESCRIPTION
  Security rules enforced here (see docs/SECURITY.md):
  * NO wildcard intent. A browser launch with automation flags but no URL
    is logged only and is NEVER posted to the broker. There is no synthetic
    or catch-all URL.
  * Exact process-name attribution only. An ancestor process counts as an
    agent only when its executable name is exactly one of:
        hermes.exe, claude.exe, codex.exe, cursor.exe, antigravity.exe
    or when the ancestor is node.exe / python.exe / pythonw.exe AND one of
    its command-line tokens is a script whose file name is exactly one of:
        hermes.js, hermes.py, claude.js, claude.py, codex.js, codex.py,
        cursor.js, cursor.py, antigravity.js, antigravity.py
    Token boundaries are exact: "myhermes.exe", "hermes-helper.exe",
    "notclaude.py" or a path merely containing the word "hermes" do NOT
    match. Substring matching over name+command line is deliberately absent.
  * Browser child processes (command line contains a --type= token, e.g.
    --type=renderer / --type=gpu-process) are excluded; only the main
    browser process is considered.
  * ALL http(s) URLs on the launch command line are extracted and each one
    gets its own intent.
  * Seen-set key is "PID|CreationDate", so a reused PID is a new launch.
    Entries are pruned every poll to processes still alive.
  * Ancestor walk requires monotonic CreationDate: a parent created after
    its child means PID reuse / a broken chain, and the walk stops.
  * Single instance via a Local\ named mutex (per logon session).
  * UACF_BROKER_URL, if set, must be a loopback http URL
    (127.0.0.1 / localhost / ::1, no userinfo/query/fragment); anything
    else fails loudly at startup - the watcher token is never sent to a
    non-loopback host. Config values are type/range validated and bad
    config fails loudly instead of being silently ignored.
  * Structured JSON-lines log file + heartbeat file under the data root.
    URLs are logged as scheme+host only (query strings may carry secrets).
  * Intent POST: a launch is marked seen only when every URL intent
    succeeded or failed permanently (4xx except 408/429, logged loudly
    as intent_post_permanent_failure). 5xx / 408 / 429 / network errors
    leave the launch unseen and it is retried on later polls with
    backoff (per-URL completion is tracked, so succeeded URLs are not
    re-posted) for as long as the browser process stays alive.

  Configuration (all optional), watcher/config.json next to this script:
    {
      "port": 8765,
      "dataRoot": "C:\\path\\to\\uacf-data",
      "agentMap": { "hermes.exe": "hermes-a", "codex.exe": "codex" },
      "pollSeconds": 1
    }
  agentMap keys must be exact allowlisted executable names above; they only
  rename the agent_id reported for that executable. Unknown keys are
  ignored. Environment overrides: UACF_BROKER_PORT,
  UACF_BROKER_URL, UACF_DATA_ROOT. Command-line parameters win over both.

  Canonical data root: ~/Documents/UACF (i.e.
  %USERPROFILE%\Documents\UACF) - the broker DB
  (uacf-broker.sqlite3), the watcher token, logs and heartbeat all live
  there, matching the broker/native-host/admin defaults. Override only
  deliberately and consistently everywhere (-DataRoot parameter,
  UACF_DATA_ROOT, or config dataRoot).
  The watcher token is read from <dataRoot>\token.uacf-watcher.local.json
  and is never logged or printed.

  NOTE: Windows PowerShell. Not executed on the Linux dev VM - physical
  Windows proof is NOT RUN (see README.md).
#>
[CmdletBinding()]
param(
    [string]$DataRoot,
    [int]$Port = 0,
    [string]$ConfigPath
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Version Latest

# ---------------------------------------------------------------- paths ---
$watcherDir = $PSScriptRoot
if (-not $watcherDir) { $watcherDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$repoRoot = Split-Path -Parent $watcherDir
if (-not $ConfigPath) { $ConfigPath = Join-Path $watcherDir 'config.json' }

$config = $null
if (Test-Path -LiteralPath $ConfigPath) {
    try { $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json }
    catch { throw "UACF watcher: config $ConfigPath is not valid JSON ($($_.Exception.Message)). Fix or remove it; refusing to guess." }
    if ($null -ne $config -and $config -isnot [System.Management.Automation.PSCustomObject]) {
        throw "UACF watcher: config $ConfigPath must be a JSON object."
    }
    if ($null -eq $config) { throw "UACF watcher: config $ConfigPath must be a JSON object." }
    foreach ($prop in $config.PSObject.Properties) {
        if (@('port','dataRoot','agentMap','pollSeconds') -notcontains $prop.Name) {
            Write-Warning "UACF watcher: unknown config key '$($prop.Name)' in $ConfigPath (ignored)."
        }
    }
}
function Get-ConfigValue([string]$Name) {
    if ($null -ne $config -and $config.PSObject.Properties.Name -contains $Name) { return $config.$Name }
    return $null
}
function Assert-ConfigInt($Value, [string]$Name, [int]$Min, [int]$Max) {
    # JSON numbers arrive as int/long/double; strings/bools are config bugs.
    if ($Value -is [bool] -or $Value -is [string] -or $null -eq $Value) {
        throw "UACF watcher: config '$Name' must be an integer $Min-$Max, got '$Value'."
    }
    $n = [double]$Value
    if ($n -ne [math]::Floor($n) -or $n -lt $Min -or $n -gt $Max) {
        throw "UACF watcher: config '$Name' must be an integer $Min-$Max, got '$Value'."
    }
    return [int]$n
}
function Get-CanonicalDataRoot {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if (-not $docs) { $docs = Join-Path $env:USERPROFILE 'Documents' }
    return (Join-Path $docs 'UACF')
}

if (-not $DataRoot) { $DataRoot = $env:UACF_DATA_ROOT }
if (-not $DataRoot) {
    $cfgRoot = Get-ConfigValue 'dataRoot'
    if ($null -ne $cfgRoot) {
        if ($cfgRoot -isnot [string] -or -not $cfgRoot.Trim()) {
            throw "UACF watcher: config 'dataRoot' must be a non-empty string path."
        }
        $DataRoot = $cfgRoot
    }
}
if (-not $DataRoot) { $DataRoot = Get-CanonicalDataRoot }

if ($Port -ne 0 -and ($Port -lt 1 -or $Port -gt 65535)) {
    throw "UACF watcher: -Port must be 1-65535, got $Port."
}
if ($Port -le 0 -and $env:UACF_BROKER_PORT) {
    $parsedPort = 0
    if (-not [int]::TryParse($env:UACF_BROKER_PORT, [ref]$parsedPort) -or
        $parsedPort -lt 1 -or $parsedPort -gt 65535) {
        throw "UACF watcher: UACF_BROKER_PORT must be an integer 1-65535, got '$env:UACF_BROKER_PORT'."
    }
    $Port = $parsedPort
}
if ($Port -le 0) {
    $cfgPort = Get-ConfigValue 'port'
    if ($null -ne $cfgPort) { $Port = Assert-ConfigInt $cfgPort 'port' 1 65535 }
}
if ($Port -le 0) { $Port = 8765 }

$brokerBase = $env:UACF_BROKER_URL
if (-not $brokerBase) { $brokerBase = "http://127.0.0.1:$Port" }
$brokerBase = $brokerBase.TrimEnd('/')
# Loopback validation, fail loudly: the watcher token must never be sent
# to a non-loopback host because of a stray environment variable.
$brokerUri = $null
if (-not [Uri]::TryCreate($brokerBase, [UriKind]::Absolute, [ref]$brokerUri) -or
    $brokerUri.Scheme -ne 'http' -or
    @('127.0.0.1','localhost','::1','[::1]') -notcontains $brokerUri.Host.ToLowerInvariant() -or
    $brokerUri.UserInfo -or $brokerUri.Query -or $brokerUri.Fragment -or
    $brokerUri.Authority -notmatch ':\d+$' -or
    ($brokerUri.AbsolutePath -and $brokerUri.AbsolutePath -ne '/')) {
    throw ("UACF watcher: UACF_BROKER_URL '$brokerBase' is not a loopback http URL " +
           "(expected e.g. http://127.0.0.1:8765). Refusing to start; the watcher " +
           "token is never sent off-loopback.")
}

$pollSeconds = 1
$cfgPoll = Get-ConfigValue 'pollSeconds'
if ($null -ne $cfgPoll) { $pollSeconds = Assert-ConfigInt $cfgPoll 'pollSeconds' 1 60 }

$tokenPath     = Join-Path $DataRoot 'token.uacf-watcher.local.json'
$logDir        = Join-Path $DataRoot 'logs'
$logPath       = Join-Path $logDir 'watcher.log.jsonl'
$heartbeatPath = Join-Path $DataRoot 'watcher.heartbeat.json'
foreach ($d in @($DataRoot, $logDir)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

# ------------------------------------------------------- agent allowlist --
# Exact executable name -> default agent_id. This is the complete list.
$script:AgentExeMap = @{
    'hermes.exe'      = 'hermes-a'
    'claude.exe'      = 'claude'
    'codex.exe'       = 'codex'
    'cursor.exe'      = 'cursor'
    'antigravity.exe' = 'antigravity'
}
# node/python interpreters attribute only via an exact script file name.
$script:InterpreterExes = @('node.exe', 'python.exe', 'pythonw.exe')
# Script file name -> the agent exe key whose (possibly config-renamed)
# agent_id applies. Default ids match the provisioning docs:
# hermes-a, claude, codex, cursor, antigravity.
$script:ScriptNameMap = @{
    'hermes.js' = 'hermes.exe';      'hermes.py' = 'hermes.exe'
    'claude.js' = 'claude.exe';      'claude.py' = 'claude.exe'
    'codex.js' = 'codex.exe';        'codex.py' = 'codex.exe'
    'cursor.js' = 'cursor.exe';      'cursor.py' = 'cursor.exe'
    'antigravity.js' = 'antigravity.exe'; 'antigravity.py' = 'antigravity.exe'
}
$script:BrowserExes = @('chrome.exe', 'opera.exe', 'brave.exe', 'msedge.exe')

$configAgentMap = Get-ConfigValue 'agentMap'
if ($null -ne $configAgentMap) {
    if ($configAgentMap -isnot [System.Management.Automation.PSCustomObject]) {
        throw "UACF watcher: config 'agentMap' must be a JSON object of exe name -> agent_id."
    }
    foreach ($prop in $configAgentMap.PSObject.Properties) {
        $key = $prop.Name.ToLowerInvariant()
        if (-not $script:AgentExeMap.ContainsKey($key)) {
            Write-Warning "UACF watcher: agentMap key '$($prop.Name)' is not an allowlisted agent exe (ignored)."
            continue
        }
        if ($prop.Value -isnot [string] -or
            $prop.Value -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') {
            throw ("UACF watcher: agentMap['$($prop.Name)'] must be a provisioned " +
                   "principal id ([A-Za-z0-9][A-Za-z0-9_.-]{0,63}), got '$($prop.Value)'.")
        }
        $script:AgentExeMap[$key] = [string]$prop.Value
    }
}

# ---------------------------------------------------------------- logging -
function Write-WatcherLog {
    param([string]$Level, [string]$Event, [hashtable]$Fields = @{})
    $entry = [ordered]@{
        ts    = (Get-Date).ToUniversalTime().ToString('o')
        level = $Level
        event = $Event
        pid   = $PID
    }
    foreach ($k in $Fields.Keys) { $entry[$k] = $Fields[$k] }
    try {
        # Rotate at 5 MB, keeping one backup (watcher.log.jsonl.1).
        if ((Test-Path -LiteralPath $logPath) -and
            (Get-Item -LiteralPath $logPath).Length -ge 5MB) {
            Move-Item -LiteralPath $logPath -Destination "$logPath.1" -Force
        }
        ($entry | ConvertTo-Json -Compress -Depth 4) |
            Out-File -LiteralPath $logPath -Append -Encoding utf8
    } catch { Write-Warning "UACF watcher: log write failed: $($_.Exception.Message)" }
}

# Rate-limit repeated noisy events (token missing, poll failing): first
# occurrence logs immediately, repeats within 60 s are counted and the
# count rides along on the next emitted line. Heartbeat still updates
# every poll, so liveness is never hidden by the rate limit.
$script:RateLimitState = @{}   # event -> @{ last=[datetime]; suppressed=[int] }
function Write-WatcherLogRateLimited {
    param([string]$Level, [string]$Event, [hashtable]$Fields = @{})
    $now = Get-Date
    $st = $script:RateLimitState[$Event]
    if ($st -and ($now - $st.last).TotalSeconds -lt 60) {
        $st.suppressed++
        return
    }
    if ($st -and $st.suppressed -gt 0) { $Fields['suppressed_repeats'] = $st.suppressed }
    $script:RateLimitState[$Event] = @{ last = $now; suppressed = 0 }
    Write-WatcherLog $Level $Event $Fields
}

function Get-UrlHostOnly([string]$Url) {
    try { $u = [Uri]$Url; return "$($u.Scheme)://$($u.Host)" } catch { return '(unparseable-url)' }
}

function Write-Heartbeat {
    param([string]$State, [int]$SeenCount)
    $hb = [ordered]@{
        ts         = (Get-Date).ToUniversalTime().ToString('o')
        pid        = $PID
        state      = $State
        broker     = $brokerBase
        seen_count = $SeenCount
    }
    $tmp = "$heartbeatPath.tmp.$PID"
    try {
        ($hb | ConvertTo-Json -Compress) | Out-File -LiteralPath $tmp -Encoding utf8
        Move-Item -LiteralPath $tmp -Destination $heartbeatPath -Force
    } catch { Write-Warning "UACF watcher: heartbeat write failed: $($_.Exception.Message)" }
}

# ------------------------------------------------------------ attribution -
function Split-CommandLineTokens([string]$CommandLine) {
    # Quote-aware token split; returns bare tokens without surrounding quotes.
    $tokens = @()
    if (-not $CommandLine) { return $tokens }
    foreach ($m in [regex]::Matches($CommandLine, '"([^"]*)"|(\S+)')) {
        if ($m.Groups[1].Success) { $tokens += $m.Groups[1].Value }
        else { $tokens += $m.Groups[2].Value }
    }
    return $tokens
}

function Get-AgentForAncestor($Proc) {
    # Returns agent_id or $null. Exact names / exact script tokens only.
    $exe = ([string]$Proc.Name).ToLowerInvariant()
    if ($script:AgentExeMap.ContainsKey($exe)) { return $script:AgentExeMap[$exe] }
    if ($script:InterpreterExes -contains $exe) {
        foreach ($token in (Split-CommandLineTokens ([string]$Proc.CommandLine))) {
            $leaf = ($token -split '[\\/]')[-1].ToLowerInvariant()
            if ($script:ScriptNameMap.ContainsKey($leaf)) {
                # ScriptNameMap yields the exe key; the (possibly
                # config-renamed) agent_id for that exe applies.
                return $script:AgentExeMap[$script:ScriptNameMap[$leaf]]
            }
        }
    }
    return $null
}

function Resolve-OwningAgent($BrowserProc, [hashtable]$ByPid) {
    # Walk ancestors (max 12). Parent must not be younger than its child:
    # a younger "parent" means the PID was reused and the chain is broken.
    $child = $BrowserProc
    for ($i = 0; $i -lt 12; $i++) {
        $parentId = [int]$child.ParentProcessId
        if ($parentId -le 0 -or -not $ByPid.ContainsKey($parentId)) { return $null }
        $parent = $ByPid[$parentId]
        if ($parent.CreationDate -and $child.CreationDate -and
            $parent.CreationDate -gt $child.CreationDate) {
            Write-WatcherLog 'warn' 'ancestor_chain_broken_pid_reuse' @{
                browser_pid = [int]$BrowserProc.ProcessId; parent_pid = $parentId
            }
            return $null
        }
        $agent = Get-AgentForAncestor $parent
        if ($agent) { return $agent }
        $child = $parent
    }
    return $null
}

# ----------------------------------------------------------------- intent -
function Get-HttpStatusCode($ErrorRecord) {
    # Works on Windows PowerShell 5.1 and PowerShell 7 error shapes.
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp -and $resp.StatusCode) { return [int]$resp.StatusCode }
    } catch { }
    return $null
}

function Send-Intent {
    # Returns 'success', 'permanent' (4xx except 408/429: retrying the
    # same launch cannot help - logged loudly), or 'retryable'
    # (5xx / 408 / 429 / network: caller leaves the launch unseen).
    param([string]$Token, [string]$Url, [string]$AgentId)
    $body = @{ url = $Url; agent_id = $AgentId; conversation_id = 'auto-watch' } |
        ConvertTo-Json -Compress
    $headers = @{ Authorization = "Bearer $Token" }
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        try {
            Invoke-RestMethod -Uri "$brokerBase/v1/intent" -Method Post -Body $body `
                -ContentType 'application/json' -Headers $headers -TimeoutSec 5 | Out-Null
            Write-WatcherLog 'info' 'intent_posted' @{
                agent_id = $AgentId; url_host = (Get-UrlHostOnly $Url); attempt = $attempt
            }
            return 'success'
        } catch {
            $status = Get-HttpStatusCode $_
            $permanent = ($null -ne $status -and $status -ge 400 -and $status -lt 500 -and
                          $status -ne 408 -and $status -ne 429)
            if ($permanent) {
                # Loud: a 4xx here usually means the agent_id is not
                # provisioned (agent_not_found), the watcher token was
                # revoked, or the URL was rejected. Fix provisioning;
                # this launch will not be retried.
                Write-WatcherLog 'error' 'intent_post_permanent_failure' @{
                    agent_id = $AgentId; url_host = (Get-UrlHostOnly $Url)
                    http_status = $status; error = $_.Exception.Message
                }
                Write-Warning ("UACF watcher: intent for agent '$AgentId' permanently " +
                    "rejected (HTTP $status). Is '$AgentId' provisioned as an agent " +
                    "principal and the watcher token valid? See docs/SECURITY.md.")
                return 'permanent'
            }
            if ($attempt -eq 1) { Start-Sleep -Milliseconds 750 }  # one immediate retry
            else {
                Write-WatcherLogRateLimited 'warn' 'intent_post_retryable_failure' @{
                    agent_id = $AgentId; url_host = (Get-UrlHostOnly $Url)
                    http_status = $status; error = $_.Exception.Message
                }
            }
        }
    }
    return 'retryable'
}

function Get-WatcherToken {
    if (-not (Test-Path -LiteralPath $tokenPath)) { return $null }
    try {
        $parsed = Get-Content -LiteralPath $tokenPath -Raw | ConvertFrom-Json
        if ($parsed.PSObject.Properties.Name -contains 'token' -and $parsed.token) {
            return [string]$parsed.token
        }
    } catch {
        Write-WatcherLog 'error' 'token_read_failed' @{ error = $_.Exception.Message }
    }
    return $null
}

# ----------------------------------------------------------- single instance
$mutex = New-Object System.Threading.Mutex($false, 'Local\UACFWatcher')
$acquired = $false
try { $acquired = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $acquired = $true }
if (-not $acquired) {
    Write-WatcherLog 'warn' 'already_running_exit' @{}
    Write-Host 'UACF watcher: another instance is already running; exiting.'
    exit 0
}

Write-WatcherLog 'info' 'watcher_started' @{
    broker = $brokerBase; data_root = $DataRoot; repo_root = $repoRoot
}
Write-Host "UACF watcher running. Broker $brokerBase, log $logPath"

$seen = @{}   # "PID|CreationDateISO" -> $true, pruned to live processes
$intentDone = @{}   # "PID|CreationDateISO|url" -> $true (success/permanent)
$retryState = @{}   # launch key -> @{ attempts=[int]; next=[datetime] }
try {
    while ($true) {
        try {
            $token = Get-WatcherToken
            if (-not $token) {
                Write-WatcherLogRateLimited 'warn' 'token_missing_waiting' @{ token_path = $tokenPath }
                Write-Heartbeat 'waiting_for_token' $seen.Count
                Start-Sleep -Seconds 5
                continue
            }

            $all = @(Get-CimInstance Win32_Process -ErrorAction Stop)
            $byPid = @{}
            foreach ($p in $all) { $byPid[[int]$p.ProcessId] = $p }

            $liveKeys = @{}
            $browsers = $all | Where-Object { $script:BrowserExes -contains ([string]$_.Name).ToLowerInvariant() }
            foreach ($pr in $browsers) {
                $created = if ($pr.CreationDate) { $pr.CreationDate.ToUniversalTime().ToString('o') } else { 'unknown' }
                $key = "$($pr.ProcessId)|$created"
                $liveKeys[$key] = $true
                if ($seen.ContainsKey($key)) { continue }

                $cmd = [string]$pr.CommandLine
                $tokens = Split-CommandLineTokens $cmd
                # Exclude browser child processes (--type=renderer etc.).
                if ($tokens | Where-Object { $_ -like '--type=*' }) { $seen[$key] = $true; continue }

                $urls = @()
                foreach ($m in [regex]::Matches($cmd, 'https?://[^\s"]+')) {
                    $u = $m.Value.TrimEnd('.', ',', ';', ')', ']', '}')
                    if ($urls -notcontains $u) { $urls += $u }
                }
                $isAutomation = [bool]($tokens | Where-Object {
                    $_ -like '--remote-debugging*' -or $_ -eq '--enable-automation' -or $_ -like '--test-type*'
                })

                if ($urls.Count -eq 0 -and -not $isAutomation) {
                    # Plain browser launch, nothing to attribute. Mark seen
                    # so we do not re-scan it every poll.
                    $seen[$key] = $true
                    continue
                }

                $agent = Resolve-OwningAgent $pr $byPid
                if (-not $agent) {
                    $seen[$key] = $true
                    # Human launch, or unattributable: untouched, log only.
                    Write-WatcherLog 'info' 'launch_no_agent' @{
                        browser_pid = [int]$pr.ProcessId; url_count = $urls.Count
                        automation = $isAutomation
                    }
                    continue
                }

                if ($urls.Count -eq 0) {
                    # URL-less automation launch: log ONLY. Never post an
                    # intent, never invent a wildcard URL.
                    $seen[$key] = $true
                    Write-WatcherLog 'warn' 'automation_launch_no_url_log_only' @{
                        agent_id = $agent; browser_pid = [int]$pr.ProcessId
                    }
                    continue
                }

                # Respect retry backoff for a launch whose intents are
                # still failing retryably; it stays unseen meanwhile.
                $rs = $retryState[$key]
                if ($rs -and (Get-Date) -lt $rs.next) { continue }

                $allDone = $true
                foreach ($url in $urls) {
                    $doneKey = "$key|$url"
                    if ($intentDone.ContainsKey($doneKey)) { continue }
                    $result = Send-Intent -Token $token -Url $url -AgentId $agent
                    if ($result -eq 'retryable') { $allDone = $false }
                    else { $intentDone[$doneKey] = $true }
                }
                if ($allDone) {
                    # Seen ONLY on success / permanent failure (above).
                    $seen[$key] = $true
                    $retryState.Remove($key)
                } else {
                    $attempts = if ($rs) { $rs.attempts + 1 } else { 1 }
                    $delaySec = [math]::Min(30, [math]::Pow(2, $attempts))
                    $retryState[$key] = @{
                        attempts = $attempts
                        next = (Get-Date).AddSeconds($delaySec)
                    }
                    Write-WatcherLogRateLimited 'warn' 'intent_retry_scheduled' @{
                        agent_id = $agent; browser_pid = [int]$pr.ProcessId
                        attempts = $attempts; retry_in_seconds = $delaySec
                    }
                }
            }

            # Prune seen-set to browser processes still alive; a reused PID
            # gets a different CreationDate and therefore a different key.
            foreach ($k in @($seen.Keys)) {
                if (-not $liveKeys.ContainsKey($k)) { $seen.Remove($k) }
            }
            foreach ($k in @($intentDone.Keys)) {
                $launchKey = ($k -split '\|', 3)[0..1] -join '|'
                if (-not $liveKeys.ContainsKey($launchKey)) { $intentDone.Remove($k) }
            }
            foreach ($k in @($retryState.Keys)) {
                if (-not $liveKeys.ContainsKey($k)) { $retryState.Remove($k) }
            }
            Write-Heartbeat 'running' $seen.Count
        } catch {
            Write-WatcherLogRateLimited 'error' 'poll_failed' @{ error = $_.Exception.Message }
            Write-Heartbeat 'degraded' $seen.Count
        }
        Start-Sleep -Seconds ([int]$pollSeconds)
    }
} finally {
    Write-WatcherLog 'info' 'watcher_stopped' @{}
    try { $mutex.ReleaseMutex() } catch { }
    $mutex.Dispose()
}
