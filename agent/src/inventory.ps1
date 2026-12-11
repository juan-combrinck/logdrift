# LogDrift inventory: read-only facts about this PC. Uses the registry, .NET and
# netstat rather than CIM modules, which flood the PowerShell log.
$ErrorActionPreference = 'SilentlyContinue'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$net = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } |
    ForEach-Object {
        $p = $_.GetIPProperties()
        @{
            name    = $_.Name
            mac     = $_.GetPhysicalAddress().ToString()
            ips     = @($p.UnicastAddresses | ForEach-Object { $_.Address.ToString() -replace '%\d+$', '' })
            gateway = @($p.GatewayAddresses | ForEach-Object { $_.Address.ToString() })
            dns     = @($p.DnsAddresses | ForEach-Object { $_.ToString() })
        }
    })

$apps = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
    Sort-Object DisplayName -Unique |
    Select-Object -First 400 |
    ForEach-Object { @{ name = "$($_.DisplayName)"; version = "$($_.DisplayVersion)"; publisher = "$($_.Publisher)"; installed = "$($_.InstallDate)" } })

$names = @{}
Get-Process | ForEach-Object { $names["$($_.Id)"] = $_.ProcessName }
$connections = @()
$listening = @()
foreach ($line in (netstat.exe -ano -p TCP) + (netstat.exe -ano -p TCPv6)) {
    $f = $line.Trim() -split '\s+'
    if ($f.Count -ne 5 -or $f[0] -ne 'TCP') { continue }
    $process = "$($names[$f[4]])"
    if ($f[3] -eq 'LISTENING') {
        $listening += @{ address = $f[1]; process = $process }
    }
    elseif ($f[3] -eq 'ESTABLISHED' -and $f[2] -notmatch '^(127\.|\[::1\])') {
        $connections += @{ local = $f[1]; remote = $f[2]; process = $process }
    }
}

$admins = @(net.exe localgroup Administrators | Select-Object -Skip 6 |
    Where-Object { $_ -and $_ -notmatch 'command completed' })

# what this PC offers to others: shared folders and printers (from the registry)
$shares = @()
$key = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares'
foreach ($name in $key.GetValueNames()) {
    $path = @($key.GetValue($name)) | Where-Object { $_ -like 'Path=*' } | Select-Object -First 1
    $shares += @{ name = "$name"; path = "$path" -replace '^Path=', '' }
}
$printers = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' |
    ForEach-Object { Get-ItemProperty $_.PSPath } |
    Where-Object { $_.Attributes -band 8 } |
    ForEach-Object { @{ name = "$($_.PSChildName)"; share = "$($_.'Share Name')" } })

# network printers installed here, with the address they print to
$tcp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports'
$netPrinters = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers' | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    $port = "$($p.Port)"
    $set = Get-ItemProperty -LiteralPath "$tcp\$port"
    $address = "$($set.HostName)"
    if (-not $address) { $address = "$($set.IPAddress)" }
    if (-not $address -and $port -match '^(\d{1,3}(\.\d{1,3}){3})') { $address = $Matches[1] }
    if ($address) { @{ name = "$($_.PSChildName)"; driver = "$($p.'Printer Driver')"; address = $address } }
})
# devices this PC has recently talked to, with their network card address
$neighbors = @(arp.exe -a | ForEach-Object {
    if ($_ -match '^\s+(\d{1,3}(\.\d{1,3}){3})\s+([0-9a-f]{2}(-[0-9a-f]{2}){5})\s+dynamic') { @{ ip = $Matches[1]; mac = $Matches[3] } }
} | Select-Object -First 200)

# does Windows record logons at all? (the number is the "Logon" audit setting)
$audit = auditpol.exe /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /r |
    Where-Object { $_ -match '0CCE9215' } | Select-Object -First 1
$logonAudit = if ($audit) { "$(($audit -split ',')[4])" } else { '' }

# does the LogDrift isolate-host command currently block this PC's network?
$isolated = [bool](@(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | Where-Object { $_.DefaultOutboundAction -eq 'Block' })
# Windows 7 has no Get-NetFirewallProfile: the command also leaves a flag file while it is isolating, and it only
# counts when the policy really blocks outbound traffic (read with netsh, which every Windows has)
if (-not $isolated -and (Test-Path (Join-Path $env:ProgramData 'LogDrift\isolated.flag'))) {
    $isolated = [bool]((& netsh.exe advfirewall show allprofiles firewallpolicy 2>$null) -match 'BlockOutbound')
}

@{
    shares      = @($shares)
    printers    = @($printers)
    logon_audit = $logonAudit
    isolated    = $isolated
    net_printers = @($netPrinters)
    neighbors   = @($neighbors)
    os          ="$($cv.ProductName)"
    release     = "$($cv.DisplayVersion)"
    build       = "$($cv.CurrentBuild).$($cv.UBR)"
    domain      = "$([System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName)"
    booted      = (Get-Date).AddMilliseconds(-[double][Environment]::TickCount).ToUniversalTime().ToString('s') + 'Z'
    last_user   = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI').LastLoggedOnUser)"
    network     = $net
    apps        = $apps
    connections = @($connections | Select-Object -First 200)
    listening   = @($listening | Select-Object -First 100)
    admins      = $admins
} | ConvertTo-Json -Depth 5 -Compress
