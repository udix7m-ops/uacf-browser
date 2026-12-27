$root="$env:USERPROFILE\Documents\UACF"
# register watcher principal once (token file only, never printed)
if(-not (Test-Path "$root\token.uacf-watcher.local.json")){
  $env:UACF_BROKER_DB="$root\uacf-broker.sqlite3"
  Push-Location "$root\uacf-extension-mvp"
  py -3.11 -c "from broker.core import Broker;import os,json;b=Broker(os.environ['UACF_BROKER_DB']);t=b.register('uacf-watcher');open(os.path.expandvars(r'$root\token.uacf-watcher.local.json'),'w').write(json.dumps({'token':t}))"
  Pop-Location
}
$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-WindowStyle Hidden -ExecutionPolicy Bypass -File `"$root\uacf-extension-mvp\watcher\uacf_watcher.ps1`""
$trigger=New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName 'UACF Watcher' -Action $action -Trigger $trigger -Force | Out-Null
Start-ScheduledTask -TaskName 'UACF Watcher'
Write-Host 'UACF Watcher running: agent Chrome launches auto-route into UACF groups.'
