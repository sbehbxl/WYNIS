#requires -Version 5.1
<#
  WinLynis - bibliothèque commune
  Outil d'audit de durcissement Windows, read-only, en français.
  Projet indépendant, sans lien avec CISOfy/Lynis.
#>

$script:WinLynisName    = 'WinLynis'
$script:WinLynisVersion = '0.1.0'
$script:IsAdmin         = $null
$script:NoColor         = $false
$script:ReportLines     = New-Object System.Collections.Generic.List[string]

$script:WinLynisCategories = [ordered]@{
    'AUTH' = 'Comptes et authentification'
    'LOGG' = 'Journalisation et audit'
    'BOOT' = 'Démarrage et chiffrement du système'
    'CRYP' = 'Chiffrement et signatures réseau'
    'FIRE' = 'Pare-feu Windows'
    'NETW' = 'Réseau et services exposés'
    'INSE' = 'Services et permissions'
    'PKGS' = 'Correctifs et patch management'
    'MALW' = 'Protection antivirus'
}

function New-Result {
    param(
        [string]$Status = 'ERROR',
        [string]$Detail = '',
        [string]$Evidence = '',
        [string]$Remediation = '',
        [string]$SkipReason = '',
        [int]$Weight = 1
    )
    [pscustomobject]@{
        Id             = ''
        Category       = ''
        Title          = ''
        Status         = $Status
        Weight         = $Weight
        Detail         = $Detail
        Evidence       = $Evidence
        Remediation   = $Remediation
        SkipReason     = $SkipReason
        RequiresAdmin  = $false
        Timestamp      = (Get-Date).ToString('s')
    }
}

function Test-IsAdmin {
    if ($null -ne $script:IsAdmin) { return $script:IsAdmin }
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        $script:IsAdmin = $false
    }
    return $script:IsAdmin
}

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Error = $null }
    }
    try {
        $item = Get-Item -Path $Path -ErrorAction Stop
    }
    catch {
        return [pscustomobject]@{ Exists = $false; Value = $null; Error = $_.Exception.Message }
    }
    $names = @($item.GetValueNames())
    if ($names -notcontains $Name) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Error = $null }
    }
    return [pscustomobject]@{ Exists = $true; Value = $item.GetValue($Name); Error = $null }
}

function Get-InfValue {
    param([string]$Text, [string]$Name)
    if ($Text -match ("(?m)^\s*$([regex]::Escape($Name))\s*=\s*(.*?)\s*$")) {
        return $Matches[1]
    }
    return $null
}

function Get-WinLynisOsInfo {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $arch = if ($os.Architecture) { "$($os.Architecture)" } else { "$env:PROCESSOR_ARCHITECTURE" }
        return [pscustomobject]@{
            Caption      = "$($os.Caption)"
            Version      = "$($os.Version)"
            Build        = "$($os.BuildNumber)"
            Architecture = $arch
        }
    }
    catch {
        return [pscustomobject]@{
            Caption      = 'Information indisponible'
            Version      = ''
            Build        = ''
            Architecture = ''
        }
    }
}

function Get-WinLynisCheckDefinitions {
    return $script:WinLynisChecks
}

function Invoke-WinLynisCheck {
    param($Definition)

    if (-not (Test-IsAdmin) -and $Definition.RequiresAdmin) {
        $reason = 'Privilèges administrateur requis.'
        $r = New-Result -Status 'SKIP' -Detail $reason -SkipReason $reason -Weight $Definition.Weight
        $r.Id = $Definition.Id
        $r.Category = $Definition.Category
        $r.Title = $Definition.Title
        $r.RequiresAdmin = $true
        return $r
    }

    try {
        $raw   = & $Definition.Function
        $result = @($raw)[0]
        if ($null -eq $result) {
            throw 'Le check n a pas renvoyé de résultat.'
        }
        if ($result.PSObject.Properties['Status'] -eq $null) {
            throw 'Résultat invalide (objet sans statut).'
        }
        $result.Id            = $Definition.Id
        $result.Category      = $Definition.Category
        $result.Title         = $Definition.Title
        $result.Weight        = [int]$Definition.Weight
        $result.RequiresAdmin = [bool]$Definition.RequiresAdmin
        return $result
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Échec de l'exécution : $($_.Exception.Message)" -Weight $Definition.Weight
    }
}

function Get-WinLynisSummary {
    param([object[]]$Results)

    $counts = [ordered]@{ OK = 0; ALERT = 0; INFO = 0; SKIP = 0; ERROR = 0 }
    foreach ($r in $Results) {
        $s = "$($r.Status)"
        if ($counts.Contains($s)) { $counts[$s]++ } else { $counts.ERROR++ }
    }

    $okWeight   = 0
    $totalWeight = 0
    foreach ($r in $Results) {
        if ($r.Status -eq 'OK' -or $r.Status -eq 'ALERT') {
            $w = [int]$r.Weight
            $totalWeight += $w
            if ($r.Status -eq 'OK') { $okWeight += $w }
        }
    }

    $index = $null
    if ($totalWeight -gt 0) {
        $index = [int][math]::Round(($okWeight / $totalWeight) * 100)
    }

    [pscustomobject]@{
        Counts      = $counts
        Evaluated   = @($Results | Where-Object { $_.Status -eq 'OK' -or $_.Status -eq 'ALERT' }).Count
        OKWeight    = $okWeight
        TotalWeight = $totalWeight
        Index       = $index
        Alerts      = @($Results | Where-Object { $_.Status -eq 'ALERT' })
        Infos       = @($Results | Where-Object { $_.Status -eq 'INFO' })
        Skips       = @($Results | Where-Object { $_.Status -eq 'SKIP' })
        Errors      = @($Results | Where-Object { $_.Status -eq 'ERROR' })
    }
}

function Format-Short {
    param([string]$Text, [int]$Max = 500)
    if ($null -eq $Text) { return '' }
    $t = "$Text".Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max) + '...' }
    return $t
}

function Write-ReportLine {
    param([string]$Text = '', [string]$Color = '')
    $script:ReportLines.Add($Text)
    if ($script:NoColor) {
        Write-Host $Text
    }
    elseif ($Color) {
        Write-Host $Text -ForegroundColor $Color
    }
    else {
        Write-Host $Text
    }
}

function Invoke-WinLynisSelfTest {
    $results = @(
        (New-Result -Status 'OK'    -Weight 2),
        (New-Result -Status 'ALERT' -Weight 2),
        (New-Result -Status 'INFO'  -Weight 1),
        (New-Result -Status 'SKIP'  -Weight 1)
    )
    $s = Get-WinLynisSummary -Results $results

    $checks = @(
        @{ Name = 'Index = 50/100';                 OK = ($s.Index -eq 50) }
        @{ Name = 'OK = 1';                         OK = ($s.Counts.OK -eq 1) }
        @{ Name = 'ALERT = 1';                      OK = ($s.Counts.ALERT -eq 1) }
        @{ Name = 'INFO = 1';                       OK = ($s.Counts.INFO -eq 1) }
        @{ Name = 'SKIP = 1';                       OK = ($s.Counts.SKIP -eq 1) }
        @{ Name = 'Évalué = 2';                     OK = ($s.Evaluated -eq 2) }
        @{ Name = 'Poids OK = 2';                   OK = ($s.OKWeight -eq 2) }
        @{ Name = 'Poids évalué = 4';                OK = ($s.TotalWeight -eq 4) }
    )

    Write-Host ''
    Write-Host 'Auto-test WinLynis' -ForegroundColor Cyan
    $allOk = $true
    foreach ($c in $checks) {
        $color = 'Green'
        if (-not $c.OK) { $color = 'Red'; $allOk = $false }
        Write-Host ("  [{0}] {1}" -f $(if ($c.OK) { 'OK' } else { 'FAIL' }), $c.Name) -ForegroundColor $color
    }
    return $allOk
}
