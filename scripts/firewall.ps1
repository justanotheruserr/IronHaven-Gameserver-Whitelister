param(
  [Parameter(Mandatory = $true)]
  [ValidateSet("Add", "Remove")]
  [string]$Action,

  [Parameter(Mandatory = $true)]
  [ValidatePattern("^Gatekeeper-[a-f0-9-]{12}$")]
  [string]$RuleName,

  [Parameter(Mandatory = $true)]
  [string]$RemoteAddress,

  [Parameter(Mandatory = $true)]
  [ValidatePattern("^[0-9,-]+$")]
  [string]$Ports,

  [Parameter(Mandatory = $true)]
  [ValidatePattern("^(TCP|UDP)(,(TCP|UDP))*$")]
  [string]$Protocols
)

$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  throw "Gatekeeper must run as Administrator to update Windows Firewall."
}

if ($Action -eq "Remove") {
  Get-NetFirewallRule -DisplayName "$RuleName-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Write-Output "Removed firewall rules for $RuleName"
  exit 0
}

$parsedAddress = $null
if (-not [System.Net.IPAddress]::TryParse($RemoteAddress, [ref]$parsedAddress)) {
  throw "Invalid remote IP address."
}

$portValues = $Ports.Split(",")
$protocolValues = $Protocols.Split(",") | Select-Object -Unique

try {
  Get-NetFirewallRule -DisplayName "$RuleName-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  foreach ($protocol in $protocolValues) {
    New-NetFirewallRule `
      -DisplayName "$RuleName-$protocol" `
      -Description "Temporary Gatekeeper access for $RemoteAddress" `
      -Direction Inbound `
      -Action Allow `
      -Enabled True `
      -Profile Any `
      -Protocol $protocol `
      -LocalPort $portValues `
      -RemoteAddress $RemoteAddress | Out-Null
  }
  Write-Output "Added firewall rules for $RemoteAddress"
} catch {
  Get-NetFirewallRule -DisplayName "$RuleName-*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  throw
}
