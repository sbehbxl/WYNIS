#requires -Version 5.1
<#
  WinLynis - audit de durcissement Windows Server 2022, read-only, en français.
  Projet indépendant, sans lien avec CISOfy/Lynis.

  Exemples:
    .\WinLynis.ps1 -List
    .\WinLynis.ps1 -OutputDir C:\WinLynis-Reports
    .\WinLynis.ps1 -Category CRYP
    .\WinLynis.ps1 -ShowDetails AUTH-001
    .\WinLynis.ps1 -SelfTest
#>

[CmdletBinding()]
param(
    [switch]$List,
    [switch]$Version,
    [string]$ShowDetails = '',
    [string]$Category = '',
    [string]$OutputDir = '',
    [switch]$NoColor,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not $root) { $root = (Get-Location).Path }

. (Join-Path $root 'lib/common.ps1')
Get-ChildItem -Path (Join-Path $root 'lib') -Filter 'checks-*.ps1' | Sort-Object Name | ForEach-Object {
    . $_.FullName
}
$script:NoColor = $NoColor.IsPresent
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

function Show-CheckList {
    param($Definitions)

    Write-Host ''
    Write-Host "$($script:WinLynisName) $script:WinLynisVersion — checks disponibles" -ForegroundColor Cyan
    $Definitions |
        Select-Object Id,
            @{ Name = 'Catégorie'; Expression = { $script:WinLynisCategories[$_.Category] } },
            @{ Name = 'Contrôle'; Expression = { $_.Title } },
            @{ Name = 'Poids'; Expression = { $_.Weight } },
            @{ Name = 'Admin'; Expression = { if ($_.RequiresAdmin) { 'oui' } else { 'non' } } } |
        Format-Table -AutoSize |
        Out-String -Width 220 |
        Write-Host
    Write-Host 'Sans élévation administrateur, les checks marqués Admin=oui renvoient SKIP.' -ForegroundColor DarkGray
    Write-Host ''
}

function Show-ResultDetail {
    param($Result)

    $color = switch ($Result.Status) {
        'OK' { 'Green' }
        'ALERT' { 'Red' }
        'INFO' { 'Cyan' }
        'SKIP' { 'DarkGray' }
        default { 'Magenta' }
    }
    Write-Host ''
    Write-Host ("{0} — {1}" -f $Result.Id, $Result.Title) -ForegroundColor $color
    Write-Host ("Statut: {0} | Poids: {1} | Admin requis: {2}" -f `
        $Result.Status, $Result.Weight, $(if ($Result.RequiresAdmin) { 'oui' } else { 'non' }))
    Write-Host ("Détail: {0}" -f $Result.Detail)
    if ($Result.Evidence) { Write-Host ("Preuve: {0}" -f (Format-Short -Text $Result.Evidence -Max 2000)) }
    if ($Result.Remediation) { Write-Host ("Correction: {0}" -f (Format-Short -Text $Result.Remediation -Max 2000)) }
    if ($Result.SkipReason) { Write-Host ("Motif: {0}" -f $Result.SkipReason) }
}

function Write-WinLynisHeader {
    $os = Get-WinLynisOsInfo
    $admin = Test-IsAdmin
    $mode = if ($admin) { 'privilégié' } else { 'non privilégié' }
    $adminText = if ($admin) { 'oui' } else { 'non' }

    Write-ReportLine "$($script:WinLynisName) $script:WinLynisVersion — audit de durcissement Windows (read-only)" 'Cyan'
    Write-ReportLine ("Cible: {0} | {1} (build {2}) | {3}" -f $env:COMPUTERNAME, $os.Caption, $os.Build, $os.Architecture)
    Write-ReportLine ("Utilisateur: {0}\{1} | Admin: {2} | Mode: {3}" -f $env:USERDOMAIN, $env:USERNAME, $adminText, $mode)
    Write-ReportLine ("Date: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Write-ReportLine 'Lecture seule: aucune modification. Sans admin, les checks concernés sont SKIP.'
    Write-ReportLine ''
}

function Write-WinLynisResults {
    param($Results)

    foreach ($cat in $script:WinLynisCategories.Keys) {
        $catResults = @($Results | Where-Object { $_.Category -eq $cat })
        if ($catResults.Count -eq 0) { continue }

        Write-ReportLine ("=== {0} — {1} ===" -f $cat, $script:WinLynisCategories[$cat]) 'Cyan'
        foreach ($r in $catResults) {
            $label = switch ($r.Status) {
                'OK' { 'OK' }
                'ALERT' { 'ALERT' }
                'INFO' { 'INFO' }
                'SKIP' { 'SKIP' }
                default { 'ERREUR' }
            }
            $color = switch ($r.Status) {
                'OK' { 'Green' }
                'ALERT' { 'Red' }
                'INFO' { 'Cyan' }
                'SKIP' { 'DarkGray' }
                default { 'Magenta' }
            }

            Write-ReportLine ("  [{0}] {1}  (poids {2})  {3}" -f $label, $r.Id, $r.Weight, $r.Title) $color
            Write-ReportLine ("         {0}" -f (Format-Short -Text $r.Detail -Max 400))

            if ($r.Status -ne 'OK') {
                if ($r.Evidence) { Write-ReportLine ("         Preuve: {0}" -f (Format-Short -Text $r.Evidence -Max 800)) 'Gray' }
                if ($r.Remediation) { Write-ReportLine ("         Correction: {0}" -f (Format-Short -Text $r.Remediation -Max 800)) 'Yellow' }
                if ($r.SkipReason) { Write-ReportLine ("         Motif: {0}" -f (Format-Short -Text $r.SkipReason -Max 400)) 'DarkGray' }
            }
        }
        Write-ReportLine ''
    }
}

function Write-WinLynisSummary {
    param($Results, $Summary, $TextPath, $JsonPath)

    Write-ReportLine '=== Résumé ===' 'Cyan'
    Write-ReportLine ("Checks: {0} — OK {1}, ALERT {2}, INFO {3}, SKIP {4}, ERREUR {5}" -f `
        $Results.Count, $Summary.Counts.OK, $Summary.Counts.ALERT, $Summary.Counts.INFO, $Summary.Counts.SKIP, $Summary.Counts.ERROR)

    if ($null -ne $Summary.Index) {
        Write-ReportLine ("Index de durcissement: {0}/100 (poids OK {1} / poids évalué {2})" -f `
            $Summary.Index, $Summary.OKWeight, $Summary.TotalWeight) 'Green'
    }
    else {
        Write-ReportLine 'Index de durcissement: indisponible (aucun test évalué)' 'Yellow'
    }
    Write-ReportLine ("Tests évalués (OK+ALERT): {0}" -f $Summary.Evaluated)

    if ($Summary.Alerts.Count -gt 0) {
        Write-ReportLine 'Alertes:' 'Red'
        foreach ($a in $Summary.Alerts) { Write-ReportLine ("  - {0} {1}" -f $a.Id, $a.Title) }
    }
    else {
        Write-ReportLine 'Aucune alerte.' 'Green'
    }

    if ($Summary.Infos.Count -gt 0) {
        Write-ReportLine 'Suggestions:' 'Cyan'
        foreach ($i in $Summary.Infos) { Write-ReportLine ("  - {0} {1}" -f $i.Id, $i.Title) }
    }

    if ($Summary.Skips.Count -gt 0) {
        Write-ReportLine 'Non testés (SKIP):' 'DarkGray'
        foreach ($s in $Summary.Skips) {
            Write-ReportLine ("  - {0} {1} — {2}" -f $s.Id, $s.Title, (Format-Short -Text $s.SkipReason -Max 200))
        }
    }

    if ($Summary.Errors.Count -gt 0) {
        Write-ReportLine 'Erreurs:' 'Magenta'
        foreach ($e in $Summary.Errors) { Write-ReportLine ("  - {0} {1} — {2}" -f $e.Id, $e.Title, (Format-Short -Text $e.Detail -Max 200)) 'Magenta' }
    }

    Write-ReportLine ''
    Write-ReportLine ("Rapport texte: {0}" -f $TextPath)
    Write-ReportLine ("Rapport JSON:  {0}" -f $JsonPath)
}

function Write-WinLynisJson {
    param($Results, $Summary, $JsonPath)

    $payload = [pscustomobject]@{
        Tool             = $script:WinLynisName
        Version          = $script:WinLynisVersion
        Timestamp        = (Get-Date).ToString('s')
        Host             = $env:COMPUTERNAME
        User             = "$env:USERDOMAIN\$env:USERNAME"
        IsAdmin          = (Test-IsAdmin)
        OperatingSystem  = Get-WinLynisOsInfo
        Checks           = $Results
        Summary          = $Summary
    }
    $payload | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $JsonPath -Encoding UTF8
}

# ---------------------------------------------------------------------------
# Flux principal
# ---------------------------------------------------------------------------

$defs = Get-WinLynisCheckDefinitions
if (-not $defs -or $defs.Count -eq 0) {
    Write-Host 'Erreur: aucun check chargé (vérifier le dossier lib).' -ForegroundColor Red
    exit 2
}

if ($Version) {
    Write-Host "$($script:WinLynisName) $script:WinLynisVersion — audit de durcissement Windows (read-only)"
    exit 0
}

if ($SelfTest) {
    if (Invoke-WinLynisSelfTest) { exit 0 } else { exit 1 }
}

if ($List) {
    Show-CheckList -Definitions $defs
    exit 0
}

if ($Category -and -not $script:WinLynisCategories.Contains($Category)) {
    Write-Host "Catégorie inconnue: $Category" -ForegroundColor Red
    Write-Host "Catégories possibles: $(($script:WinLynisCategories.Keys) -join ', ')" -ForegroundColor Gray
    exit 2
}

if ($ShowDetails) {
    $match = @($defs | Where-Object { $_.Id -eq $ShowDetails })
    if ($match.Count -eq 0) {
        Write-Host "ID inconnu: $ShowDetails" -ForegroundColor Red
        Write-Host "IDs possibles: $(($defs | ForEach-Object { $_.Id }) -join ', ')" -ForegroundColor Gray
        exit 2
    }
    $result = Invoke-WinLynisCheck $match[0]
    Show-ResultDetail -Result $result
    if ($result.Status -eq 'ERROR') { exit 2 }
    exit 0
}

$results = @()
foreach ($def in $defs) {
    if ($Category -and $def.Category -ne $Category) { continue }
    $results += Invoke-WinLynisCheck $def
}

$summary = Get-WinLynisSummary -Results $results

if (-not $OutputDir) { $OutputDir = Join-Path $env:USERPROFILE 'WinLynis\Reports' }
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$textPath = Join-Path $OutputDir "WinLynis-$stamp.txt"
$jsonPath = Join-Path $OutputDir "WinLynis-$stamp.json"

$script:ReportLines = New-Object System.Collections.Generic.List[string]
Write-WinLynisHeader
Write-WinLynisResults -Results $results
Write-WinLynisSummary -Results $results -Summary $summary -TextPath $textPath -JsonPath $jsonPath

try {
    Write-WinLynisJson -Results $results -Summary $summary -JsonPath $jsonPath
    ($script:ReportLines -join "`r`n") | Set-Content -LiteralPath $textPath -Encoding UTF8
}
catch {
    Write-Host "Erreur écriture du rapport: $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}

if ($summary.Errors.Count -gt 0) { exit 2 }
if ($summary.Alerts.Count -gt 0) { exit 1 }
exit 0
