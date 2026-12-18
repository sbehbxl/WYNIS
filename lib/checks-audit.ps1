#requires -Version 5.1
<#
  Checks LOGG : journalisation, audit avancé, journaux d'événements.
#>

function Test-Logging-AdvancedAudit {
    try {
        $output = & auditpol.exe /get /category:* /r 2>&1
        if ($LASTEXITCODE -ne 0) {
            return New-Result -Status 'SKIP' `
                -Detail "auditpol a refusé l'exécution (code $LASTEXITCODE)." `
                -SkipReason 'Privilèges administrateur requis ou politique d''audit inaccessible.'
        }

        $text = $output | Out-String
        $successPatterns = @('Success and Failure', 'Success, Failure', 'Succès et échec', 'Succes et echec')

        $labels = @(
            @{ Name = 'Logon';                          Patterns = @('Logon', 'Ouverture de session') }
            @{ Name = 'Logoff';                         Patterns = @('Logoff', 'Fermeture de session') }
            @{ Name = 'Account Lockout';                Patterns = @('Account Lockout', 'Verrouillage de compte') }
            @{ Name = 'User Account Management';        Patterns = @('User Account Management', 'Gestion des comptes') }
            @{ Name = 'Audit Policy Change';            Patterns = @('Audit Policy Change', "Modification de la stratégie d'audit") }
            @{ Name = 'Sensitive Privilege Use';        Patterns = @('Sensitive Privilege Use', 'Utilisation de privilèges sensibles') }
        )

        $enabled = 0
        $disabled = 0
        $missing = 0
        $found = @()

        foreach ($item in $labels) {
            $line = $null
            foreach ($pattern in $item.Patterns) {
                $line = ($text -split "`r?`n" | Where-Object { $_ -match [regex]::Escape($pattern) } | Select-Object -First 1)
                if ($line) { break }
            }
            if (-not $line) {
                $missing++
                continue
            }
            $isEnabled = $false
            foreach ($p in $successPatterns) {
                if ($line -match [regex]::Escape($p)) { $isEnabled = $true; break }
            }
            if ($isEnabled) { $enabled++ } else { $disabled++ }
            $found += "$($item.Name)=$($isEnabled.ToString().ToLower())"
        }

        $evidence = 'Audit avancé (sous-catégories clés): ' + ($found -join '; ')

        if ($enabled -eq 0 -and $missing -gt 0) {
            return New-Result -Status 'SKIP' `
                -Detail 'Format de sortie auditpol non reconnu.' `
                -Evidence (Format-Short -Text $text -Max 500) `
                -SkipReason "Analyse automatique impossible; vérifier la politique d'audit manuellement."
        }

        if ($disabled -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "$disabled sous-catégorie(s) clé(s) sans audit success/failure (en place: $enabled)." `
                -Evidence $evidence `
                -Remediation "Activer l'audit avancé sur les catégories critiques (validation d'identifiants, gestion des comptes, modification de la stratégie, utilisation de privilèges) via GPO ou auditpol, puis contrôler."
        }

        if ($missing -gt 0) {
            return New-Result -Status 'INFO' `
                -Detail "$enabled sous-catégories en audit; $missing introuvable dans la sortie." `
                -Evidence $evidence `
                -Remediation 'Contrôler manuellement les sous-catégories manquantes (auditpol /get /category:*).'
        }

        return New-Result -Status 'OK' -Detail "Les $enabled sous-catégories clés sont en audit success/failure." -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse d'auditpol impossible : $($_.Exception.Message)"
    }
}

function Test-Logging-PowerShellScriptBlock {
    $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    try {
        $reg = Get-RegistryValue -Path $path -Name 'EnableScriptBlockLogging'
        if ($reg.Error) {
            return New-Result -Status 'SKIP' -Detail "Accès au registre impossible : $($reg.Error)" `
                -SkipReason 'Privilèges administrateur requis ou clé inaccessible.'
        }
        if ($reg.Exists -and "$($reg.Value)" -eq '1') {
            return New-Result -Status 'OK' -Detail 'Journalisation des blocs de code PowerShell activée.' `
                -Evidence "$path\EnableScriptBlockLogging=1"
        }
        return New-Result -Status 'ALERT' `
            -Detail 'Journalisation des blocs de code PowerShell désactivée ou absente.' `
            -Evidence "$path\EnableScriptBlockLogging=$($reg.Value)" `
            -Remediation 'Activer ScriptBlockLogging via GPO (Computer Configuration > Administrative Templates > Windows Components > PowerShell) et vérifier l''adoption sur le serveur.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de la journalisation PowerShell impossible : $($_.Exception.Message)"
    }
}

function Test-Logging-SecurityLogSize {
    try {
        $log = Get-WinEvent -ListLog Security -ErrorAction Stop
        $max = [int64]$log.MaximumSizeInBytes
        $mb = [math]::Round($max / 1MB, 1)
        $evidence = "MaximumSizeInBytes=$max; RecordCount=$($log.RecordCount); Taille=$mb Mo"

        if ($max -ge 1GB) {
            return New-Result -Status 'OK' -Detail "Journal Sécurité: taille maximale $mb Mo." -Evidence $evidence
        }
        return New-Result -Status 'ALERT' `
            -Detail "Taille maximale du journal Sécurité trop faible ($mb Mo; recommandation: au moins 1024 Mo)." `
            -Evidence $evidence `
            -Remediation 'Augmenter la taille maximale du journal Sécurité (wevtutil sl Security /ms:1073741824) ou via GPO, et planifier la rétention/export.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture du journal Sécurité impossible : $($_.Exception.Message)"
    }
}
