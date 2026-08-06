param(
  [Parameter(Mandatory = $false)]
  [ValidateRange(100, 10000)]
  [int]$MaxEvents = 2500,

  [Parameter(Mandatory = $false)]
  [ValidateRange(1, 720)]
  [int]$Hours = 24
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$startTime = (Get-Date).AddHours(-$Hours)
$events = @()
try {
  $events = @(Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = @(5152, 5156, 5157)
    StartTime = $startTime
  } -MaxEvents $MaxEvents -ErrorAction Stop)
} catch {
  if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
    throw
  }
}

if ($events.Count -eq 0) {
  Write-Output "[]"
  exit 0
}

$records = foreach ($event in $events) {
  $xml = [xml]$event.ToXml()
  $values = @{}
  foreach ($node in $xml.Event.EventData.Data) {
    if ($node.Name) {
      $values[$node.Name] = [string]$node.'#text'
    }
  }

  $action = switch ($event.Id) {
    5156 { "ALLOW" }
    5152 { "DROP" }
    5157 { "DROP" }
    default { "UNKNOWN" }
  }

  [PSCustomObject]@{
    timestamp = $event.TimeCreated.ToUniversalTime().ToString("o")
    action = $action
    protocol = $values["Protocol"]
    direction = $values["Direction"]
    sourceIp = $values["SourceAddress"]
    sourcePort = $values["SourcePort"]
    destinationIp = $values["DestAddress"]
    destinationPort = $values["DestPort"]
    application = $values["Application"]
    processId = $values["ProcessID"]
    eventId = $event.Id
  }
}

ConvertTo-Json -InputObject @($records) -Depth 3 -Compress
