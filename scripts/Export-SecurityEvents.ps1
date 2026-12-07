<#
.SYNOPSIS
  Export authentication-related Windows Security events to JSON Lines for auth-log-attack-detector.

.DESCRIPTION
  Reads Event IDs 4624, 4625, 4672, 4720, 4728, 4732, 4740, 4756 and 1102 from the
  local Security log, flattens each event's EventData into top-level fields and
  writes one compressed JSON object per line (UTF-8).

  Run from an elevated PowerShell prompt on a lab machine you own. Reading the
  Security log requires administrator rights.

.EXAMPLE
  .\Export-SecurityEvents.ps1 -Hours 24 -OutFile .\windows_security.jsonl

.NOTES
  Written for Windows PowerShell 5.1 / PowerShell 7. Test it in your own lab VM
  before relying on it; field names follow the Windows EventData schema.
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$OutFile = ".\windows_security.jsonl",
    [int[]]$EventIds = @(4624, 4625, 4672, 4720, 4728, 4732, 4740, 4756, 1102)
)

$filter = @{ LogName = 'Security'; Id = $EventIds; StartTime = (Get-Date).AddHours(-$Hours) }
$events = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue

$lines = foreach ($evt in $events) {
    $xml = [xml]$evt.ToXml()
    $record = [ordered]@{
        TimeCreated = $evt.TimeCreated.ToUniversalTime().ToString('o')
        EventID     = $evt.Id
        Computer    = $evt.MachineName
    }
    foreach ($data in $xml.Event.EventData.Data) {
        if ($data.Name) { $record[$data.Name] = $data.'#text' }
    }
    # Event 1102 stores its fields under UserData instead of EventData.
    if ($evt.Id -eq 1102 -and $xml.Event.UserData.LogFileCleared) {
        $record['SubjectUserName'] = $xml.Event.UserData.LogFileCleared.SubjectUserName
    }
    [pscustomobject]$record | ConvertTo-Json -Compress
}

$lines | Set-Content -Path $OutFile -Encoding UTF8
Write-Host ("Exported {0} events to {1}" -f @($lines).Count, (Resolve-Path $OutFile))
