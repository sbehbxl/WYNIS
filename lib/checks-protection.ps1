#requires -Version 5.1
<#
  Checks PKGS et MALW : redémarrage pending, Defender, exclusions.
#>

function Test-Updates-PendingReboot {
    try {
        $keys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )
        $pending = @($keys | Where-Object { Test-Path -LiteralPath $_ })
        $evidence = ($pending -join '; ')
        if ($pending.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "Un redémarrage est en attente (clé(s): $($pending -join ', '))." `
                -Evidence $evidence `
                -Remediation 'Planifier un redémarrage de maintenance, puis vérifier que les correctifs sont bien appliqués.'
        }
        return New-Result -Status 'OK' -Detail 'Aucun redémarrage pending détecté.' -Evidence 'Aucune clé de redémarrage pending présente.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse du redémarrage pending impossible : $($_.Exception.Message)"
    }
}

function Test-Malware-Defender {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $defenderEnabled = ($mp.AMServiceEnabled -eq $true)
        $rtp = ($mp.RealTimeProtectionEnabled -eq $true)
        $sigAge = 0
        try { $sigAge = [int]$mp.AntivirusSignatureAge } catch { }

        $evidence = "AMServiceEnabled=$defenderEnabled; RealTimeProtectionEnabled=$rtp; AntivirusSignatureAge=$sigAge; AMRunningMode=$($mp.AMRunningMode)"

        if ($defenderEnabled -and $rtp -and $sigAge -le 7) {
            return New-Result -Status 'OK' `
                -Detail "Defender actif, temps réel actif, signatures à jour ($sigAge jour(s))." `
                -Evidence $evidence
        }

        if (-not $defenderEnabled) {
            $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)
            $other = @($av | Where-Object { "$($_.displayName)" -notmatch 'Windows Defender' })
            if ($other.Count -gt 0) {
                $names = (($other | ForEach-Object { $_.displayName }) -join '; ')
                return New-Result -Status 'OK' -Detail "Defender non actif, mais antivirus tiers détecté: $names." `
                    -Evidence $evidence
            }
        }

        $issues = @()
        if (-not $defenderEnabled) { $issues += 'Defender non actif' }
        if (-not $rtp) { $issues += 'protection temps réel désactivée' }
        if ($sigAge -gt 7) { $issues += "signatures à jour: $sigAge jour(s)" }
        return New-Result -Status 'ALERT' `
            -Detail ('Problème Defender: ' + ($issues -join '; ')) `
            -Evidence $evidence `
            -Remediation 'Vérifier le service Defender, la protection temps réel et la mise à jour des signatures; si antivirus tiers, s''assurer qu''il est actif et à jour.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de Defender impossible : $($_.Exception.Message)"
    }
}

function Test-Malware-DefenderExclusions {
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $paths = @($pref.ExclusionPath | Where-Object { $_ -and ([string]$_).Trim() -ne '' })
        $suspect = @($paths | Where-Object {
            $p = [string]$_
            $p = $p.Trim().TrimEnd('\')
            $p -match '^[A-Za-z]:$' -or $p -eq '' -or $p -eq '*' -or $p -like '\*'
        })

        if ($suspect.Count -gt 0) {
            $evidence = ($suspect -join '; ')
            return New-Result -Status 'ALERT' `
                -Detail "$($suspect.Count) exclusion(s) Defender trop large(s): $($suspect -join '; ')." `
                -Evidence $evidence `
                -Remediation 'Supprimer ou resserrer les exclusions (chemins spécifiques, pas tout le disque), et documenter le raisonnement.'
        }
        $evidence = "ExclusionPath count: $($paths.Count)"
        return New-Result -Status 'OK' -Detail 'Aucune exclusion Defender de type disque entier ou générique détectée.' -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture des exclusions Defender impossible : $($_.Exception.Message)"
    }
}
