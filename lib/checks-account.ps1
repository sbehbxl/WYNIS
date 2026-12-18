#requires -Version 5.1
<#
  Checks AUTH : comptes locaux, politique de mot de passe, groupes d'administration.
#>

function Test-Auth-NoPasswordRequired {
    try {
        $users = @(Get-LocalUser -ErrorAction Stop)
        $risky = @($users | Where-Object {
            $_.Enabled -eq $true -and $_.PasswordRequired -eq $false
        })

        if ($risky.Count -gt 0) {
            $evidence = ($risky | ForEach-Object {
                $last = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd') } else { 'indéterminé' }
                "$($_.Name) (mot de passe requis: non; dernier définition: $last)"
            }) -join '; '
            return New-Result -Status 'ALERT' `
                -Detail "$($risky.Count) compte(s) local(aux) actif(s) n'exige(nt) pas de mot de passe." `
                -Evidence $evidence `
                -Remediation 'Définir un mot de passe ou désactiver le compte. Les comptes de service doivent utiliser un compte de délégation dédié, pas un compte générique.'
        }
        return New-Result -Status 'OK' -Detail 'Tous les comptes locaux actifs exigent un mot de passe.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture des comptes locaux impossible : $($_.Exception.Message)"
    }
}

function Test-Auth-AdministratorAccount {
    try {
        $admin = Get-LocalUser | Where-Object {
            ($_.SID -and $_.SID.Value -match '-500$') -or $_.Name -in @('Administrator', 'Administrateur')
        } | Select-Object -First 1

        if (-not $admin) {
            return New-Result -Status 'SKIP' -Detail 'Compte intégré Administrator (RID 500) introuvable.'
        }

        if ($admin.Enabled -eq $true) {
            return New-Result -Status 'ALERT' `
                -Detail "Le compte intégré Administrator est activé ($($admin.Name))." `
                -Evidence "Nom: $($admin.Name); Enabled: True; Description: $($admin.Description)" `
                -Remediation 'Renommer ou désactiver le compte intégré après avoir vérifié un autre compte administrateur, et conserver un plan de récupération documenté.'
        }
        return New-Result -Status 'OK' -Detail "Le compte intégré Administrator est désactivé ($($admin.Name))."
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture du compte Administrator impossible : $($_.Exception.Message)"
    }
}

function Test-Auth-PasswordPolicy {
    $cfg = Join-Path $env:TEMP ("winlynis-secpol-{0}.inf" -f $PID)
    try {
        $output = & secedit.exe /export /cfg $cfg /areas POLICY_PASSWORD,LOCKOUT 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cfg)) {
            return New-Result -Status 'SKIP' -Detail "secedit n a pas pu exporter la politique (code $LASTEXITCODE)." `
                -SkipReason 'Privilèges administrateur requis ou politique inaccessible.'
        }

        $text = Get-Content -LiteralPath $cfg -Raw
        $minLength = Get-InfValue -Text $text -Name 'MinimumPasswordLength'
        $complexity = Get-InfValue -Text $text -Name 'ComplexityEnabled'
        $maxAge = Get-InfValue -Text $text -Name 'MaximumPasswordAge'
        $lockout = Get-InfValue -Text $text -Name 'LockoutBadCount'

        $issues = @()
        $min = 0
        if (-not [int]::TryParse([string]$minLength, [ref]$min)) {
            $issues += 'Longueur minimale absente ou illisible.'
        }
        elseif ($min -lt 12) {
            $issues += "Longueur minimale $min (recommandation: 12 ou plus)."
        }

        $complexityValue = 0
        $hasComplexity = [int]::TryParse([string]$complexity, [ref]$complexityValue)
        if (-not $hasComplexity -or $complexityValue -ne 1) {
            $issues += 'Complexité de mot de passe non activée.'
        }

        $evidence = "MinLength=$minLength; Complexity=$complexity; MaxAgeDays=$maxAge; LockoutBadCount=$lockout"

        if ($issues.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail ($issues -join ' ') `
                -Evidence $evidence `
                -Remediation 'Appliquer une politique de mot de passe cohérente (longueur >= 12, complexité activée) via GPO ou secpol.msc, puis vérifier la liaison sur le serveur.'
        }

        $notes = @()
        $age = 0
        if ([int]::TryParse([string]$maxAge, [ref]$age)) {
            if ($age -eq 0) { $notes += 'rotation désactivée (0)' }
            elseif ($age -gt 365) { $notes += "rotation de $age jours" }
        }
        $lock = 0
        $lockState = 'inconnue'
        if ([int]::TryParse([string]$lockout, [ref]$lock)) {
            $lockState = "$lock"
            if ($lock -eq 0) { $notes += 'aucun verrouillage de compte' }
            elseif ($lock -lt 5) { $notes += "seuil bas ($lock)" }
            elseif ($lock -gt 20) { $notes += "seuil élevé ($lock)" }
        }

        $detail = 'Politique de mot de passe conforme aux repères (longueur >= 12, complexité activée).'
        if ($notes.Count -gt 0) { $detail += ' Remarques: ' + ($notes -join '; ') + '.' }
        return New-Result -Status 'OK' -Detail $detail -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse de la politique de mot de passe impossible : $($_.Exception.Message)"
    }
    finally {
        Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue
    }
}

function Test-Auth-AdministratorsGroup {
    try {
        $group = Get-LocalGroup | Where-Object { $_.SID -eq 'S-1-5-32-544' } | Select-Object -First 1
        if (-not $group) {
            return New-Result -Status 'SKIP' -Detail 'Groupe local Administrateurs (SID S-1-5-32-544) introuvable.'
        }

        $members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop)
        $suspicious = @()
        foreach ($m in $members) {
            $name = "$($m.Name)"
            if ($name -match '\\(Guest|Everyone|ANONYMOUS LOGON)$' -or $name -in @('Guest', 'Everyone', 'ANONYMOUS LOGON')) {
                $suspicious += $name
            }
        }

        $evidence = "$($members.Count) membre(s): " + (($members | ForEach-Object { $_.Name }) -join '; ')
        if ($suspicious.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "Le groupe Administrateurs contient un compte non prévu: $($suspicious -join '; ')." `
                -Evidence $evidence `
                -Remediation 'Retirer Guest/Everyone et les comptes génériques; n''accorder Admin qu''à des comptes nominatifs dédiés, avec parcours de revue.'
        }
        if ($members.Count -gt 5) {
            return New-Result -Status 'ALERT' `
                -Detail "$($members.Count) membres dans le groupe Administrateurs (seuil de relevé: 5)." `
                -Evidence $evidence `
                -Remediation 'Réduire le groupe aux administrateurs nominatifs nécessaires et documenter chaque compte.'
        }
        return New-Result -Status 'OK' -Detail "Groupe Administrateurs à $($members.Count) membre(s), sans compte générique." -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture du groupe Administrateurs impossible : $($_.Exception.Message)"
    }
}
