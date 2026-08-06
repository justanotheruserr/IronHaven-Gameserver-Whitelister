param(
  [Parameter(Mandatory = $false)]
  [ValidateRange(1024, 32767)]
  [int]$MaxSizeKilobytes = 32767
)

$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  throw "Run this script from an Administrator PowerShell window."
}

$logPath = Join-Path $env:SystemRoot "System32\LogFiles\Firewall\pfirewall.log"
$logDirectory = Split-Path -Parent $logPath
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null

Set-NetFirewallProfile `
  -Profile Domain,Public,Private `
  -LogAllowed True `
  -LogBlocked True `
  -LogFileName $logPath `
  -LogMaxSizeKilobytes $MaxSizeKilobytes

& auditpol.exe /set /subcategory:"{0CCE9225-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Could not enable Filtering Platform Packet Drop auditing."
}

& auditpol.exe /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Could not enable Filtering Platform Connection auditing."
}

Write-Output "Windows Firewall text logging is enabled at $logPath"
Write-Output "Windows Security firewall event auditing is enabled."
