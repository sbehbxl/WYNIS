#requires -Version 5.1
<#
  Manuel des checks WinLynis.
  Chaque entrée décrit un test; la fonction correspondante renvoie un objet Result.
#>

$script:WinLynisChecks = @(
    [pscustomobject]@{ Id='AUTH-001'; Category='AUTH'; Title='Comptes locaux sans mot de passe obligatoire'; Weight=2; RequiresAdmin=$false; Function='Test-Auth-NoPasswordRequired' }
    [pscustomobject]@{ Id='AUTH-002'; Category='AUTH'; Title='Compte intégré Administrator activé'; Weight=2; RequiresAdmin=$false; Function='Test-Auth-AdministratorAccount' }
    [pscustomobject]@{ Id='AUTH-003'; Category='AUTH'; Title='Politique de mot de passe et verrouillage'; Weight=2; RequiresAdmin=$true; Function='Test-Auth-PasswordPolicy' }
    [pscustomobject]@{ Id='AUTH-004'; Category='AUTH'; Title='Membres du groupe Administrateurs locaux'; Weight=1; RequiresAdmin=$true; Function='Test-Auth-AdministratorsGroup' }
    [pscustomobject]@{ Id='LOGG-001'; Category='LOGG'; Title="Politique d'audit avancé (sous-catégories clés)"; Weight=2; RequiresAdmin=$true; Function='Test-Logging-AdvancedAudit' }
    [pscustomobject]@{ Id='LOGG-002'; Category='LOGG'; Title='Journalisation des blocs de code PowerShell'; Weight=2; RequiresAdmin=$false; Function='Test-Logging-PowerShellScriptBlock' }
    [pscustomobject]@{ Id='LOGG-003'; Category='LOGG'; Title='Taille maximale du journal Sécurité'; Weight=1; RequiresAdmin=$true; Function='Test-Logging-SecurityLogSize' }
    [pscustomobject]@{ Id='BOOT-001'; Category='BOOT'; Title='UEFI et Secure Boot'; Weight=2; RequiresAdmin=$true; Function='Test-Boot-SecureBoot' }
    [pscustomobject]@{ Id='BOOT-002'; Category='BOOT'; Title='BitLocker sur le volume système'; Weight=3; RequiresAdmin=$true; Function='Test-Boot-BitLocker' }
    [pscustomobject]@{ Id='CRYP-001'; Category='CRYP'; Title='Signature SMB exigée'; Weight=2; RequiresAdmin=$false; Function='Test-Crypto-SmbSigning' }
    [pscustomobject]@{ Id='CRYP-002'; Category='CRYP'; Title='SMB1 désactivé'; Weight=2; RequiresAdmin=$false; Function='Test-Crypto-Smb1' }
    [pscustomobject]@{ Id='CRYP-003'; Category='CRYP'; Title='TLS 1.0/1.1 désactivés'; Weight=1; RequiresAdmin=$false; Function='Test-Crypto-Tls1011' }
    [pscustomobject]@{ Id='CRYP-004'; Category='CRYP'; Title='Accès SMB non chiffré refusé'; Weight=1; RequiresAdmin=$false; Function='Test-Crypto-SmbEncryption' }
    [pscustomobject]@{ Id='FIRE-001'; Category='FIRE'; Title='Pare-feu activé sur tous les profils'; Weight=3; RequiresAdmin=$false; Function='Test-Firewall-ProfilesEnabled' }
    [pscustomobject]@{ Id='FIRE-002'; Category='FIRE'; Title='Inbound par défaut sur Block'; Weight=2; RequiresAdmin=$false; Function='Test-Firewall-DefaultInbound' }
    [pscustomobject]@{ Id='NETW-001'; Category='NETW'; Title='RDP et NLA'; Weight=2; RequiresAdmin=$false; Function='Test-Network-Rdp' }
    [pscustomobject]@{ Id='NETW-002'; Category='NETW'; Title='LLMNR et NetBIOS'; Weight=1; RequiresAdmin=$false; Function='Test-Network-LlmnrNetbios' }
    [pscustomobject]@{ Id='INSE-001'; Category='INSE'; Title='Chemins de service non entre guillemets'; Weight=2; RequiresAdmin=$false; Function='Test-Insecure-ServicePaths' }
    [pscustomobject]@{ Id='INSE-002'; Category='INSE'; Title='Sessions NULL SMB restreintes'; Weight=2; RequiresAdmin=$false; Function='Test-Insecure-NullSessions' }
    [pscustomobject]@{ Id='PKGS-001'; Category='PKGS'; Title='Redémarrage pending'; Weight=1; RequiresAdmin=$false; Function='Test-Updates-PendingReboot' }
    [pscustomobject]@{ Id='MALW-001'; Category='MALW'; Title='Defender actif et signatures à jour'; Weight=3; RequiresAdmin=$false; Function='Test-Malware-Defender' }
    [pscustomobject]@{ Id='MALW-002'; Category='MALW'; Title='Exclusions Defender trop larges'; Weight=1; RequiresAdmin=$false; Function='Test-Malware-DefenderExclusions' }
)
