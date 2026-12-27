# UACF Watcher: catches agents launching Chrome directly (bypass) and tells
# the broker "agent X is opening URL" BEFORE the tab settles, so UACF itself
# assigns the tab to X's group. Human launches match no agent parent -> untouched.
$ErrorActionPreference='SilentlyContinue'
$root="$env:USERPROFILE\Documents\UACF"
$token=(Get-Content "$root\token.uacf-watcher.local.json" -Raw | ConvertFrom-Json).token
$map=@{hermes='hermes-conv1b';antigravity='antigravity';codex='codex-session9b';claude='claude';cursor='cursor'}
$seen=@{}
while($true){
  $procs=Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('chrome.exe','opera.exe','brave.exe','msedge.exe') -and ($_.CommandLine -match 'https?://' -or $_.CommandLine -match 'remote-debugging|enable-automation|test-type') }
  foreach($pr in $procs){
    if($seen.ContainsKey($pr.ProcessId)){continue}; $seen[$pr.ProcessId]=1
    $url=[regex]::Match($pr.CommandLine,'https?://[^\s"]+').Value
    if(-not $url){$url='https://uacf-wildcard.invalid/'}
    # walk parent chain to find owning agent process
    $agent=$null; $pid2=$pr.ParentProcessId
    for($i=0;$i -lt 8 -and $pid2;$i++){
      $parent=Get-CimInstance Win32_Process -Filter "ProcessId=$pid2"
      if(-not $parent){break}
      $hay=($parent.Name+' '+$parent.CommandLine).ToLower()
      foreach($k in $map.Keys){ if($hay -match $k){$agent=$map[$k];break} }
      if($agent){break}; $pid2=$parent.ParentProcessId
    }
    if($agent){
      $body=@{url=$url;agent_id=$agent;conversation_id='auto-watch'}|ConvertTo-Json
      Invoke-RestMethod 'http://127.0.0.1:8765/v1/intent' -Method Post -Body $body -ContentType 'application/json' -Headers @{Authorization="Bearer $token"} | Out-Null
    }
  }
  Start-Sleep -Seconds 1
}
