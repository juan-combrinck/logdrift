# LogDrift problem report: read-only. Runs only when someone presses
# "Get problem report" on the dashboard. Reads what Windows already recorded.
$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddDays(-7)

function Read-Log($filter, $max) {
    Get-WinEvent -FilterHashtable $filter -MaxEvents $max | ForEach-Object {
        $text = "$($_.Message)"
        if (-not $text) { $text = ($_.Properties | ForEach-Object { "$($_.Value)" }) -join ' | ' }
        if ($text.Length -gt 600) { $text = $text.Substring(0, 600) }
        @{
            time    = $_.TimeCreated.ToUniversalTime().ToString('s') + 'Z'
            log     = "$($_.LogName)"
            source  = "$($_.ProviderName)"
            id      = $_.Id
            level   = "$($_.Level)"
            message = $text
        }
    }
}

$events = @()
# program crashes, hangs and .NET failures, then any other application error
$events += @(Read-Log @{ LogName = 'Application'; Id = 1000, 1002, 1026; StartTime = $since } 60)
$events += @(Read-Log @{ LogName = 'Application'; Level = 1, 2; StartTime = $since } 60)
# Windows itself: services, disks, unexpected restarts, updates, drivers
$events += @(Read-Log @{ LogName = 'System'; Level = 1, 2; StartTime = $since } 80)
# printing: errors and warnings
$events += @(Read-Log @{ LogName = 'Microsoft-Windows-PrintService/Admin'; Level = 1, 2, 3; StartTime = $since } 60)

# Remote Desktop connections made from this PC: errors and warnings
$events += @(Read-Log @{ LogName = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'; Level = 1, 2, 3; StartTime = $since } 40)

Add-Type -AssemblyName System.Printing
$printers = @()
$server = New-Object System.Printing.LocalPrintServer
foreach ($queue in $server.GetPrintQueues()) {
    $printers += @{ name = "$($queue.Name)"; status = "$($queue.QueueStatus)"; jobs = $queue.NumberOfJobs
        port = "$($queue.QueuePort.Name)"; driver = "$($queue.QueueDriver.Name)" }
}

$drives = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } |
    ForEach-Object { @{ name = "$($_.Name)"; free = $_.AvailableFreeSpace; size = $_.TotalSize } })

@{
    collected = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    days      = 7
    events    = @($events)
    printers  = @($printers)
    spooler   = "$((Get-Service -Name Spooler).Status)"
    drives    = @($drives)
    booted    = (Get-Date).AddMilliseconds(-[double][Environment]::TickCount).ToUniversalTime().ToString('s') + 'Z'
} | ConvertTo-Json -Depth 4 -Compress
