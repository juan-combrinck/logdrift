# ISOLATE: runs on the PC as SYSTEM through the agent. One statement per line, every line ends with ';' (the
# sync script joins the lines into the one-line text that the dashboard and the Console both carry).
$ErrorActionPreference = 'Stop';
$d = Join-Path $env:ProgramData 'LogDrift';
$snap = Join-Path $d 'firewall-before-isolation.wfw';
$flag = Join-Path $d 'isolated.flag';
function N { & netsh.exe @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh failed: ' + ($args -join ' ')) } };
function B { $b = [bool](@(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | Where-Object { $_.DefaultOutboundAction -eq 'Block' }); if (-not $b) { $b = [bool]((& netsh.exe advfirewall show allprofiles firewallpolicy) -match 'BlockOutbound') }; $b };
if ((Test-Path $flag) -and (B)) { 'Already isolated. The snapshot taken when it was first isolated was left untouched.'; return };
New-Item -ItemType Directory -Force $d | Out-Null;
& icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null;
N advfirewall export $snap;
try {
N advfirewall firewall set rule name=all new enable=no;
N advfirewall firewall add rule name=LogDrift-Isolate-Allow dir=out action=allow 'program=C:\Program Files\LogDriftAgent\logdriftagent.exe' remoteip=10.0.0.20 remoteport=8443 protocol=TCP profile=any;
N advfirewall firewall add rule name=LogDrift-Isolate-DHCP-Out dir=out action=allow protocol=UDP localport=68 remoteport=67 profile=any;
N advfirewall firewall add rule name=LogDrift-Isolate-DHCP-In dir=in action=allow protocol=UDP localport=68 remoteport=67 profile=any;
N advfirewall set allprofiles state on;
N advfirewall set allprofiles firewallpolicy 'blockinbound,blockoutbound';
Set-Content $flag (Get-Date -Format s)
} catch {
& netsh.exe advfirewall import $snap | Out-Null; Remove-Item $flag -ErrorAction SilentlyContinue; throw
};
'Host isolated. A snapshot of the whole firewall was saved first, so Un-isolate puts everything back exactly as it was. Only the LogDrift agent (and the PC address lease) can still talk on the network.'
