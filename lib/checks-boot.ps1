#requires -Version 5.1
<#
  Checks BOOT et CRYP : démarrage/Secure Boot, BitLocker, SMB, TLS.
#>

function Test-Boot-SecureBoot {
    try {
        $sb = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($sb -eq $true) {
            return New-Result -Status 'OK' -Detail 'Secure Boot est activé (UEFI).'
        }
        return New-Result -Status 'ALERT' `
            -Detail 'Secure Boot est désactivé.' `
            -Evidence 'Confirm-SecureBootUEFI returned False' `
            -Remediation 'Activer Secure Boot dans le firmware/UEFI (après vérification de la compatibilité des mises à jour et des clés de déchiffrement).'
    }
    catch {
        return New-Result -Status 'SKIP' `
            -Detail 'Secure Boot non interrogeable (BIOS/legacy, virtuel sans UEFI ou privilèges manquants).' `
            -SkipReason "Privilèges administrateur requis ou firmware non UEFI: $($_.Exception.Message)"
    }
}

function Test-Boot-BitLocker {
    try {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $status = "$($vol.VolumeStatus)"
        $protection = "$($vol.ProtectionStatus)"
        $percent = 0
        try { $percent = [int]$vol.EncryptionPercentage } catch { }
        $evidence = "Volume=$($env:SystemDrive); VolumeStatus=$status; ProtectionStatus=$protection; EncryptionPercentage=$percent"

        if ($protection -eq 'On' -and $percent -eq 100) {
            return New-Result -Status 'OK' -Detail 'BitLocker est actif sur le volume système, entièrement chiffré.' -Evidence $evidence
        }
        if ($protection -eq 'On') {
            return New-Result -Status 'INFO' -Detail "BitLocker est actif mais le chiffrement n est pas terminé ($percent %)." -Evidence $evidence `
                -Remediation 'Laisser le chiffrement se terminer, puis vérifier les protecteurs de clés et le démarrage.'
        }
        return New-Result -Status 'ALERT' `
            -Detail "BitLocker n est pas protégé sur le volume système (statut: $status / $protection)." `
            -Evidence $evidence `
            -Remediation 'Activer BitLocker sur le volume système avec protecteur TPM/PIN, puis vérifier le démarrage et la récupération.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de BitLocker impossible : $($_.Exception.Message)"
    }
}

function Test-Crypto-SmbSigning {
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $evidence = "RequireSecuritySignature=$($smb.RequireSecuritySignature); EnableSecuritySignature=$($smb.EnableSecuritySignature); EnableSMB1Protocol=$($smb.EnableSMB1Protocol)"
        if ($smb.RequireSecuritySignature -eq $true) {
            return New-Result -Status 'OK' -Detail 'La signature SMB est exigée par le serveur.' -Evidence $evidence
        }
        return New-Result -Status 'ALERT' `
            -Detail 'La signature SMB n est pas exigée par le serveur.' `
            -Evidence $evidence `
            -Remediation 'Appliquer Set-SmbServerConfiguration -RequireSecuritySignature $true (en maintenance), puis vérifier les connexions clientes.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de la configuration SMB impossible : $($_.Exception.Message)"
    }
}

function Test-Crypto-Smb1 {
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $evidence = "EnableSMB1Protocol=$($smb.EnableSMB1Protocol); EnableSMB2Protocol=$($smb.EnableSMB2Protocol)"
        if ($smb.EnableSMB1Protocol -eq $true) {
            return New-Result -Status 'ALERT' `
                -Detail 'SMB1 est activé (protocole obsolète et vulnérable).' `
                -Evidence $evidence `
                -Remediation 'Désactiver SMB1 (Disable-WindowsOptionalFeature -FeatureName SMB1Protocol -NoRestart ou GPO) après avoir vérifié les clients hérités.'
        }
        return New-Result -Status 'OK' -Detail 'SMB1 est désactivé.' -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture de SMB1 impossible : $($_.Exception.Message)"
    }
}

function Test-Crypto-Tls1011 {
    try {
        $rows = @()
        foreach ($name in @('TLS 1.0', 'TLS 1.1')) {
            $path = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$name\Enabled"
            $reg = Get-RegistryValue -Path $path -Name 'Enabled'
            if ($reg.Error) {
                return New-Result -Status 'SKIP' -Detail "Accès au registre TLS impossible : $($reg.Error)" `
                    -SkipReason 'Privilèges administrateur requis ou clé inaccessible.'
            }
            $state = $null
            if ($reg.Exists -and $null -ne $reg.Value) {
                try { $state = [int]$reg.Value } catch { $state = $null }
            }
            $rows += [pscustomobject]@{ Protocol = $name; Defined = $reg.Exists; State = $state }
        }

        $enabled = @($rows | Where-Object { $_.State -eq 1 })
        $undefined = @($rows | Where-Object { -not $_.Defined })
        $evidence = (($rows | ForEach-Object {
            "$($_.Protocol)=$(if ($_.Defined) { $_.State } else { 'non défini' })"
        }) -join '; ')

        if ($enabled.Count -gt 0) {
            return New-Result -Status 'ALERT' `
                -Detail "Protocole(s) TLS obsolète(s) explicitement activé(s): $(($enabled.Protocol) -join ', ')." `
                -Evidence $evidence `
                -Remediation 'Désactiver TLS 1.0/1.1 via GPO/registre (Enabled=0, DisabledByDefault=1) et vérifier les applications héritées.'
        }
        if ($undefined.Count -gt 0) {
            return New-Result -Status 'INFO' `
                -Detail "TLS 1.0/1.1 non configurés explicitement; valider le comportement par défaut avec les GPO en vigueur." `
                -Evidence $evidence
        }
        return New-Result -Status 'OK' -Detail 'TLS 1.0 et TLS 1.1 sont explicitement désactivés.' -Evidence $evidence
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Analyse TLS impossible : $($_.Exception.Message)"
    }
}

function Test-Crypto-SmbEncryption {
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        $evidence = "RejectUnencryptedAccess=$($smb.RejectUnencryptedAccess); EncryptData=$($smb.EncryptData)"
        if ($smb.RejectUnencryptedAccess -eq $true) {
            return New-Result -Status 'OK' -Detail 'L''accès SMB non chiffré est refusé.' -Evidence $evidence
        }
        return New-Result -Status 'INFO' `
            -Detail 'L''accès SMB non chiffré n''est pas refusé explicitement.' `
            -Evidence $evidence `
            -Remediation 'Considérer RejectUnencryptedAccess=true via GPO ou Set-SmbServerConfiguration, selon le contexte et les applications.'
    }
    catch {
        return New-Result -Status 'ERROR' -Detail "Lecture du chiffrement SMB impossible : $($_.Exception.Message)"
    }
}
