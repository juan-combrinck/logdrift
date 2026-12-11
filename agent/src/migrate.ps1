# Moves an installed "legacyagent" to "LogDriftAgent". Run once, by the old agent.
# The old one is removed only after the new one is shown to work.
$ErrorActionPreference = 'Stop'
$old = Join-Path $env:ProgramFiles 'legacyagent'
$new = Join-Path $env:ProgramFiles 'LogDriftAgent'
$exe = Join-Path $new 'logdriftagent.exe'
try {
    New-Item -ItemType Directory -Force $new | Out-Null
    & icacls.exe $new /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'could not lock down the new folder' }
    Copy-Item (Join-Path $old 'legacyagent.exe') $exe -Force
    foreach ($f in 'agent.toml', 'ca.pem', 'bookmarks.json', 'settings.json', 'queue.jsonl') {
        $from = Join-Path $old $f
        if (Test-Path $from) { Copy-Item $from $new -Force }
    }
    Push-Location $new
    & $exe --selfcheck
    $ok = $LASTEXITCODE -eq 0
    Pop-Location
    if (-not $ok) { throw 'the renamed agent failed its start-up check' }

    $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $new
    $trigger = @(
        (New-ScheduledTaskTrigger -AtStartup),
        (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1))
    )
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName 'LogDriftAgent' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName 'LogDriftAgent'
    Start-Sleep 15
    if (-not (Get-Process logdriftagent -ErrorAction SilentlyContinue)) { throw 'the renamed agent did not stay running' }

    Unregister-ScheduledTask -TaskName 'legacyagent' -Confirm:$false
    exit 0
}
catch {
    Write-Output "$_"
    Unregister-ScheduledTask -TaskName 'LogDriftAgent' -Confirm:$false -ErrorAction SilentlyContinue
    Get-Process logdriftagent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue
    exit 1
}
