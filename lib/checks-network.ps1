#requires -Version 5.1
<#
  Checks FIRE, NETW et INSE : pare-feu, RDP, LLMNR/NetBIOS, chemins de service, sessions NULL.
#>

function Test-Firewall-ProfilesEnabled {
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $disabled = @($profiles | Where-Object { $_.Enabled -eq $false })
        $evidence = (($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join '; ')

        if ($disabled.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "Profil(s) de pare-feu désactivé(s): $(($disabled.Name) -join ', ')." `
                -Evidence $evidence `
                -Remediation 'Activer le pare-feu sur les profils Domain/Private/Public (GPO ou netsh advfirewall) et vérifier les règles.'
        }
        return New-Result -Status 'OK' -Detail 'Le pare-feu est activé sur tous les profils.' -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture du pare-feu impossible : $($_.Exception.Message)"
    }
}

function Test-Firewall-DefaultInbound {
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        $allow = @($profiles | Where-Object { "$($_.DefaultInboundAction)" -eq 'Allow' })
        $notConfigured = @($profiles | Where-Object { "$($_.DefaultInboundAction)" -eq 'NotConfigured' })
        $evidence = (($profiles | ForEach-Object { "$($_.Name)=$($_.DefaultInboundAction)" }) -join '; ')

        if ($allow.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "Action inbound par défaut = Allow sur: $(($allow.Name) -join ', ')." `
                -Evidence $evidence `
                -Remediation "Passer l'action inbound par défaut sur Block (GPO/Netsh) et n'ouvrir que les ports nécessaires par règle explicite."
        }
        $note = 'Action inbound par défaut = Block.'
        if ($notConfigured.Count -gt 0) { $note += ' NonConfigured signifie le comportement par défaut du système (blocage).' }
        return New-Result -Status 'OK' -Detail $note -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de l'action inbound par défaut impossible : $($_.Exception.Message)"
    }
}

function Test-Network-Rdp {
    try {
        $ts = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        $deny = $ts.fDenyTSConnections
        $nla = $null
        try {
            $nla = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
        }
        catch { }
        $nlaRequired = $null
        if ($nla) { $nlaRequired = $nla.UserAuthenticationRequired }

        $evidence = "fDenyTSConnections=$deny; UserAuthenticationRequired=$nlaRequired"

        if ($deny -eq 1) {
            return New-Result -Status 'OK' -Detail 'RDP est désactivé (fDenyTSConnections=1).' -Evidence $evidence
        }
        if ($nlaRequired -eq 1) {
            return New-Result -Status 'INFO' `
                -Detail 'RDP est activé avec NLA; contrôler les sources d accès et le réseau de management.' `
                -Evidence $evidence `
                -Remediation 'Restreindre RDP par pare-feu/GPO aux sources administrées, utiliser NLA et des comptes dédiés.'
        }
        return New-Result -Status 'ALERT' `
            -Detail "RDP est activé sans NLA confirmée (UserAuthenticationRequired=$nlaRequired)." `
            -Evidence $evidence `
            -Remediation 'Activer NLA (UserAuthenticationRequired=1) ou désactiver RDP; restreindre ensuite les sources.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de la configuration RDP impossible : $($_.Exception.Message)"
    }
}

function Test-Network-LlmnrNetbios {
    try {
        $llmnr = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast'
        if ($llmnr.Error) {
            return New-Result -Status 'SKIP' -Detail "Accès au registre LLMNR impossible : $($llmnr.Error)" `
                -SkipReason 'Privilèges administrateur requis ou clé inaccessible.'
        }

        $bindings = @()
        try {
            $bindings = @(Get-NetAdapterBinding -ErrorAction SilentlyContinue | Where-Object {
                $_.ComponentID -eq 'ms_netbios' -and $_.Enabled -eq $true
            })
        }
        catch { }

        $issues = @()
        if ($llmnr.Exists -and [int]$llmnr.Value -eq 1) { $issues += 'LLMNR activé (EnableMulticast=1)' }
        if ($bindings.Count -gt 0) { $issues += ('NetBIOS actif sur: ' + (($bindings | ForEach-Object { $_.Name }) -join ', ')) }

        $evidence = 'EnableMulticast=' + $(if ($llmnr.Exists) { $llmnr.Value } else { 'non défini' }) +
                    '; NetBIOS bindings=' + $bindings.Count

        if ($issues.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail ($issues -join '; ') `
                -Evidence $evidence `
                -Remediation 'Désactiver LLMNR (GPO/EnableMulticast=0) et NetBIOS sur les cartes (dé-binding ms_netbios) si non nécessaires.'
        }
        if ($llmnr.Exists -and [int]$llmnr.Value -eq 0 -and $bindings.Count -eq 0) {
            return New-Result -Status 'OK' -Detail 'LLMNR et NetBIOS sont désactivés.' -Evidence $evidence
        }
        return New-Result -Status 'INFO' `
            -Detail 'LLMNR non désactivé explicitement; NetBIOS non bindé. Valider avec les GPO en vigueur.' `
            -Evidence $evidence `
            -Remediation 'Expliciter la désactivation de LLMNR et vérifier le besoin réel de NetBIOS.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse LLMNR/NetBIOS impossible : $($_.Exception.Message)"
    }
}

function Test-Insecure-ServicePaths {
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
        $suspect = @($services | Where-Object {
            $raw = "$($_.PathName)"
            $quoted = $raw -match '^"([^"]*)"'
            if ($quoted) {
                $exe = $Matches[1]
            }
            elseif ($raw -match '^([^"]*?\.(exe|com))\b') {
                $exe = $Matches[1]
            }
            else {
                $exe = ($raw -split '\s+')[0]
            }
            $exe -match '\s' -and -not $quoted
        })

        if ($suspect.Count -gt 0) {
            $evidence = (($suspect | Select-Object -First 10 | ForEach-Object { "$($_.Name) => $($_.PathName)" }) -join '; ')
            if ($suspect.Count -gt 10) { $evidence += "; + $($suspect.Count - 10) autre(s)" }
            return New-Result -Status 'ALERT' `
                -Detail "$($suspect.Count) service(s) avec un chemin contenant un espace et non entre guillemets." `
                -Evidence $evidence `
                -Remediation 'Mettre le chemin entre guillemets ("C:\Program Files\...\svc.exe") et redémarrer le service en fenêtre de maintenance.'
        }
        return New-Result -Status 'OK' -Detail 'Aucun chemin de service évident non entre guillemets.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture des services impossible : $($_.Exception.Message)"
    }
}

function Test-Insecure-NullSessions {
    try {
        $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $restrict = Get-RegistryValue -Path $path -Name 'RestrictNullSessAccess'
        if ($restrict.Error) {
            return New-Result -Status 'SKIP' -Detail "Accès au registre SMB impossible : $($restrict.Error)" `
                -SkipReason 'Privilèges administrateur requis ou clé inaccessible.'
        }

        $issues = @()
        if ($restrict.Exists -and [int]$restrict.Value -ne 1) { $issues += "RestrictNullSessAccess=$($restrict.Value)" }

        $shares = Get-RegistryValue -Path $path -Name 'NullSessionShares'
        if ($shares.Error) { return New-Result -Status 'SKIP' -Detail "Accès à NullSessionShares impossible : $($shares.Error)" }
        if ($shares.Exists -and $shares.Value) {
            $v = "$($shares.Value)"
            if ($v -and $v -ne '') { $issues += "NullSessionShares=$v" }
        }

        $evidence = "RestrictNullSessAccess=$(if ($restrict.Exists) { $restrict.Value } else { 'non défini' }); NullSessionShares=$(if ($shares.Exists) { $shares.Value } else { 'non défini' })"

        if ($issues.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail ($issues -join '; ') `
                -Evidence $evidence `
                -Remediation 'Restreindre les sessions NULL (RestrictNullSessAccess=1) et supprimer les partages NULL inutiles.'
        }
        if (-not $restrict.Exists) {
            return New-Result -Status 'INFO' -Detail 'RestrictNullSessAccess non défini explicitement; valider la valeur effective.' -Evidence $evidence
        }
        return New-Result -Status 'OK' -Detail 'Les sessions NULL SMB sont restreintes.' -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse des sessions NULL impossible : $($_.Exception.Message)"
    }
}
