# Installs the LogDrift agent on this PC. Run through install.cmd, as Administrator.
$ErrorActionPreference = 'Stop'
$usb = $PSScriptRoot
$dst = "$env:ProgramFiles\LogDriftAgent"
$oldDst = "$env:ProgramFiles\legacyagent"

try {
    # refuse before touching anything, so a refused install leaves the running agent alone
    if ((Test-Path "$dst\logdriftagent.exe") -and -not (Test-Path "$usb\uninstall.key")) { throw 'This PC already has a protected agent. Run the installer from the LogDrift stick (the one holding uninstall.key).' }
    # a PC that had the old name keeps its identity
    if (-not (Test-Path "$dst\agent.toml") -and (Test-Path "$oldDst\agent.toml")) {
        New-Item -ItemType Directory -Force $dst | Out-Null
        Copy-Item "$oldDst\agent.toml" $dst
    }
    $existing = Test-Path "$dst\agent.toml"
    if (-not $existing) {
        $pool = @(Get-Content "$usb\keys.txt" | Where-Object { $_ -match '^\S+ [0-9a-f]{48}$' })
        if ($pool.Count -eq 0) { throw 'No unused keys left in keys.txt.' }
        $name, $key = $pool[0] -split ' '

        # check the server accepts this key before changing anything
        $code = & curl.exe -s -m 10 -o NUL -w '%{http_code}' --ssl-no-revoke --cacert "$usb\ca.pem" -H "X-Api-Key: $key" -d '[]' https://10.0.0.20:8443/ingest
        if ($code -ne '200') { throw "Server did not accept the key (answer: $code). Is this PC on the office network?" }
    }

    # schtasks.exe, not the ScheduledTasks module - that module needs Windows 8+, and some PCs may still run Windows 7
    foreach ($taskName in 'LogDriftGuard', 'legacyagent', 'LogDriftAgent') {
        & schtasks.exe /end /tn $taskName | Out-Null
        & schtasks.exe /delete /tn $taskName /f | Out-Null
    }
    Get-Process legacyagent, logdriftagent -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1

    # an installed agent protects its own folder; only the stick that carries the removal key may open it again
    # (updates pushed from the dashboard need none of this)
    if (Test-Path "$dst\logdriftagent.exe") {
        if (-not (Test-Path "$usb\uninstall.key")) { throw 'This PC already has a protected agent. Run the installer from the LogDrift stick (the one holding uninstall.key).' }
        & takeown.exe /F $dst /R /D Y | Out-Null
        & icacls.exe $dst /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
        # the agent locks the folder again within a minute and treats that as the new normal
        Remove-Item "$dst\lock.sddl" -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Force $dst | Out-Null
    # for the moment Windows and administrators; within a minute the agent narrows administrators to read-and-run
    & icacls.exe $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not lock down the install folder.' }
    # a 64-bit build will not run at all on a 32-bit Windows install (wrong
    # machine type), so pick the matching one - same destination name either way
    $srcExe = if ([Environment]::Is64BitOperatingSystem) { "$usb\logdriftagent.exe" } else { "$usb\logdriftagent-x86.exe" }
    if (-not (Test-Path $srcExe)) { throw "$srcExe is missing from the stick - this PC needs the 32-bit build." }
    Copy-Item $srcExe "$dst\logdriftagent.exe" -Force
    Copy-Item "$usb\ca.pem" $dst -Force
    Remove-Item $oldDst -Recurse -Force -ErrorAction SilentlyContinue

    if (-not $existing) {
        @"
collector_url = "https://10.0.0.20:8443/ingest"
api_key = "$key"
ca_cert_path = "ca.pem"
poll_interval_secs = 10
max_queue_kb = 10240
events_per_tick = 200
"@ | Set-Content "$dst\agent.toml" -Encoding ascii
        # this key now belongs to this PC; take it out of the pool
        # (plain array slicing, not Select-Object -Skip - that needs PowerShell 3.0, Windows 7 ships with 2.0)
        $rest = if ($pool.Count -gt 1) { $pool[1..($pool.Count - 1)] } else { @() }
        Set-Content "$usb\keys.txt" -Value $rest -Encoding ascii
        Add-Content "$usb\installed.csv" "$name,$env:COMPUTERNAME,$(Get-Date -Format s)"
    }

    # built by hand as Task Scheduler XML and loaded with schtasks.exe, since the
    # New-ScheduledTask* cmdlets need a module Windows 7 does not have
    $startBoundary = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss')
    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger>
      <StartBoundary>$startBoundary</StartBoundary>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$dst\logdriftagent.exe</Command>
      <WorkingDirectory>$dst</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
    $taskXmlPath = "$dst\task.xml"
    $taskXml | Out-File -FilePath $taskXmlPath -Encoding unicode
    & schtasks.exe /create /tn LogDriftAgent /xml $taskXmlPath /f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not register the scheduled task.' }
    Remove-Item $taskXmlPath -Force -ErrorAction SilentlyContinue
    & schtasks.exe /run /tn LogDriftAgent | Out-Null
    Start-Sleep 5

    if (-not (Get-Process logdriftagent -ErrorAction SilentlyContinue)) { throw "Installed, but the agent is not running." }
    Write-Host "`nDONE. $env:COMPUTERNAME (agent $(& "$dst\logdriftagent.exe" --version)) is now sending to LogDrift. Check the Agents page." -ForegroundColor Green
}
catch {
    # the agent's own log is in a folder locked to admins only, and may not
    # even exist if it never got far enough to open it - so when something
    # goes wrong, gather what we can from here instead and save it somewhere
    # always readable: the stick this installer is running from, and the Desktop.
    $diag = New-Object System.Collections.Generic.List[string]
    $diag.Add("LogDrift install FAILED - $env:COMPUTERNAME - $(Get-Date -Format s)")
    $diag.Add("Error: $_")
    $diag.Add("")
    $diag.Add("logdriftagent.exe still present at ${dst}: $(Test-Path "$dst\logdriftagent.exe")")
    $diag.Add("")
    $diag.Add("Scheduled task status:")
    try { $diag.Add((& schtasks.exe /query /tn LogDriftAgent /v /fo list | Out-String)) } catch { $diag.Add("could not query the task: $_") }
    $diag.Add("Direct run attempt (logdriftagent.exe --version):")
    try { $diag.Add((& "$dst\logdriftagent.exe" --version | Out-String)) } catch { $diag.Add("could not run it directly: $_") }
    $text = $diag -join "`r`n"
    $savedTo = New-Object System.Collections.Generic.List[string]
    foreach ($path in @("$usb\install-error-$env:COMPUTERNAME.log", "$env:USERPROFILE\Desktop\logdrift-install-error.log")) {
        try { $text | Set-Content -Path $path -Encoding utf8; $savedTo.Add($path) } catch {}
    }
    Write-Host "`nFAILED: $_" -ForegroundColor Red
    if ($savedTo.Count -gt 0) { Write-Host "Full details saved to: $($savedTo -join ', ')" -ForegroundColor Yellow }
    Write-Host $text
}
Read-Host "`nPress Enter to close"
