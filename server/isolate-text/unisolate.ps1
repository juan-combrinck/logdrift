# UN-ISOLATE: puts the firewall back exactly as the snapshot taken by ISOLATE. Never touches a PC that is not isolated.
$ErrorActionPreference = 'Stop';
$d = Join-Path $env:ProgramData 'LogDrift';
$snap = Join-Path $d 'firewall-before-isolation.wfw';
$flag = Join-Path $d 'isolated.flag';
function N { & netsh.exe @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('netsh failed: ' + ($args -join ' ')) } };
function B { $b = [bool](@(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | Where-Object { $_.DefaultOutboundAction -eq 'Block' }); if (-not $b) { $b = [bool]((& netsh.exe advfirewall show allprofiles firewallpolicy) -match 'BlockOutbound') }; $b };
if ((Test-Path $flag) -and (Test-Path $snap)) {
N advfirewall import $snap; Move-Item $snap ($snap + '.restored') -Force; Remove-Item $flag -ErrorAction SilentlyContinue;
'Host un-isolated: the firewall was put back exactly as it was before isolating, from the snapshot.'
} elseif (B) {
N advfirewall reset; Remove-Item $flag -ErrorAction SilentlyContinue;
'Host un-isolated, but it had been isolated the old way (no snapshot exists), so the firewall was reset to Windows defaults: inbound blocked, outbound allowed. Printing and file sharing should work; an app that added its own rule will add it again when it next runs.'
} else {
Remove-Item $flag -ErrorAction SilentlyContinue;
'This PC is not isolated, so nothing was changed.'
}
