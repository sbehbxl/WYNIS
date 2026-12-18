# WinLynis 0.1

Audit de durcissement **Windows Server 2022**, en lecture seule, avec une interface **française**, dans l'esprit de Lynis : tests identifiés, résultats OK/ALERT/INFO/SKIP, index de durcissement, alertes et suggestions, détail par test, export JSON.

Projet indépendant. Ce n'est ni Lynis ni un fork de Lynis ; aucun code source de CISOfy n'a été copié. Lynis ne supporte pas Windows nativement.

## Ce que c'est / ce que ce n'est pas

- **C'est** un socle d'audit Windows : 22 checks couvrant comptes, journalisation, démarrage/BitLocker, SMB/TLS, pare-feu, RDP/LLMNR, services, redémarrage pending et Defender.
- **Ce n'est pas** une réplique des 475 tests de Lynis. L'objectif est de construire un outil Windows lisible et étendu, avec la même philosophie (suggestion, pas de remédiation automatique), pas à copier intégralement.
- **Ce n'est pas** un scanner de vulnérabilités ni un remplaceur d'un benchmark CIS/PCI DSS. Il vérifie des configurations, pas toutes les exploitations.

## Démarrage

Aucun installateur. Copier le dossier, puis depuis PowerShell :

```powershell
# liste des checks (sans exécuter)
powershell.exe -ExecutionPolicy Bypass -File .\WinLynis.ps1 -List

# auto-test de la logique (index, compteurs)
.\WinLynis.ps1 -SelfTest

# audit d'une catégorie
.\WinLynis.ps1 -Category CRYP -OutputDir C:\WinLynis-Reports

# audit complet, en non privilégié
.\WinLynis.ps1 -OutputDir C:\WinLynis-Reports

# détail d'un test (le rejoue le check)
.\WinLynis.ps1 -ShowDetails AUTH-001
```

Pour obtenir les résultats complets, lancer PowerShell **en administrateur** : les checks marqués `Admin=oui` renvoient sinon `SKIP` explicitement, jamais `OK`.

Codes de sortie : `0` = aucune alerte, `1` = au moins une alerte, `2` = erreur d'exécution ou d'écriture.

Par défaut, les rapports sont écrits dans `%USERPROFILE%\WinLynis\Reports` (fichiers `.txt` et `.json` horodatés). `-OutputDir` change le dossier.

> Exécution : si le politique d'exécution bloque le script, utiliser `-ExecutionPolicy Bypass` pour la session, ou signer/débloquer le script selon votre politique. Un script d'audit lu est préférable à un script modifié.

## Les 22 checks

| ID | Contrôle | Admin | Résultat |
|---|---|---|---|
| AUTH-001 | Comptes locaux sans mot de passe obligatoire | non | ALERT si un compte actif n'exige pas de mot de passe |
| AUTH-002 | Compte intégré Administrator activé | non | ALERT si activé, OK si désactivé |
| AUTH-003 | Politique de mot de passe et verrouillage (`secedit`) | oui | ALERT si longueur < 12 ou complexité absent ; INFO sur les remarques |
| AUTH-004 | Membres du groupe Administrateurs locaux | oui | ALERT si Guest/Everyone ou plus de 5 membres |
| LOGG-001 | Politique d'audit avancé (sous-catégories clés) | oui | ALERT si une sous-catégorie clé n'est pas en audit ; best-effort sur la sortie `auditpol /r` |
| LOGG-002 | Journalisation des blocs de code PowerShell | non | ALERT si `EnableScriptBlockLogging` absent/≠ 1 |
| LOGG-003 | Taille maximale du journal Sécurité | oui | ALERT si < 1 Go |
| BOOT-001 | UEFI et Secure Boot | oui | ALERT si Secure Boot désactivé ; SKIP si non interrogeable |
| BOOT-002 | BitLocker sur le volume système | oui | ALERT si non protégé ; INFO si chiffrement en cours |
| CRYP-001 | Signature SMB exigée | non | ALERT si `RequireSecuritySignature` faux |
| CRYP-002 | SMB1 désactivé | non | ALERT si `EnableSMB1Protocol` vrai |
| CRYP-003 | TLS 1.0/1.1 désactivés | non | ALERT si explicitement activé ; INFO si non configuré |
| CRYP-004 | Accès SMB non chiffré refusé | non | OK si `RejectUnencryptedAccess` vrai, sinon INFO |
| FIRE-001 | Pare-feu activé sur tous les profils | non | ALERT si un profil est désactivé |
| FIRE-002 | Inbound par défaut sur Block | non | ALERT si `Allow` ; `NotConfigured` traité comme défaut blocage |
| NETW-001 | RDP et NLA | non | ALERT si RDP activé sans NLA ; INFO si RDP + NLA |
| NETW-002 | LLMNR et NetBIOS | non | ALERT si LLMNR/NetBIOS actifs ; INFO si non explicités |
| INSE-001 | Chemins de service non entre guillemets | non | ALERT si un exécutable de service avec espace n'est pas entre guillemets (l'argument `-k` de svchost est ignoré) |
| INSE-002 | Sessions NULL SMB restreintes | non | ALERT si `RestrictNullSessAccess` ≠ 1 ou partages NULL |
| PKGS-001 | Redémarrage pending | non | ALERT si une clé de redémarrage pending existe |
| MALW-001 | Defender actif et signatures à jour | non | ALERT si Defender/temps réel/signatures non conformes ; reconnaît un antivirus tiers via SecurityCenter2 |
| MALW-002 | Exclusions Defender trop larges | non | ALERT pour une exclusion de type disque entier/générique |

## Index de durcissement

- `OK` = poids entier, `ALERT` = 0.
- `INFO`, `SKIP`, `ERROR` sont exclus du dénominateur.
- `Index = arrondi(100 × somme des poids OK / somme des poids OK+ALERT)`.
- Ce n'est pas un score de sécurité : c'est un pourcentage d'accord avec les repères de WinLynis, sur les tests effectivement exécutés. Un index avec beaucoup de SKIP est un plancher, pas une mesure complète.
- Exemple mesuré sur le poste de dev (non privilégié, Windows 11) : **85/100** avec 12 OK, 2 ALERT, 2 INFO, 6 SKIP (23/27 en poids).

## Sorties

- Console française, avec couleurs (désactivables avec `-NoColor`).
- `.txt` : le rapport console, archivable.
- `.json` : tous les résultats, preuves, corrections, synthèse, OS, statut administrateur. Utile pour diff deux audits ou alimenter un PDF plus tard.
- `-ShowDetails <ID>` rejoue un check et affiche détail, preuve, correction, motif.

## Validation réelle

Commandes et résultats obtenus sur le poste de dev (Windows 11 Pro, build 26300, non privilégié) :

- analyse syntaxique : **8 fichiers OK** ;
- `-SelfTest` : **8/8** (index 50/100, compteurs, poids) ;
- `-List` : **22 checks** ;
- audit complet non privilégié : **22 checks — 12 OK, 2 ALERT, 2 INFO, 6 SKIP, 0 erreur, index 85/100** ; JSON relu et valide, 22 objets avec ID/titre ;
- les checks non admin (AUTH-001/002, LOGG-002, CRYP-001 à 004, FIRE-001/002, NETW-001/002, INSE-001/002, PKGS-001, MALW-001/002) ont été exécutés ;
- les 6 checks admin (AUTH-003/004, LOGG-001/003, BOOT-001/002) sont **SKIP** sans élévation : leur comportement réel n'est pas validé.

Les deux ALERT du poste de dev sont des constats réels sur cette machine (un compte local sans mot de passe obligatoire, et ScriptBlockLogging absent), pas des erreurs du tool. Le poste de dev est Windows 11, pas Windows Server 2022 : la validation complète sur Server 2022 (élévation, rôles, journaux, BitLocker, Secure Boot) reste à faire sur un VM ou un serveur de test.

## Limites et feuille de route

Manques connus par rapport à Lynis :

- couverture initiale : 22 tests contre ~475 ;
- pas de comparaison au dernier correctif Microsoft (le niveau de patch est connu, mais pas la date de la mise à jour la plus récente) ;
- pas d'analyse ACL détaillée des chemins critiques, ni de IIS/SSH conditionnels dans cette version ;
- `auditpol` est analysé de façon best-effort (localisation français/anglais) ;
- pas de mode remote, pas de profils CIS, pas de HTML/PDF, pas de diff automatique.

Prochaine batch (à caler avec toi) :

1. checks ACL/permissions et règles pare-feu détaillées ;
2. IIS/OpenSSH conditionnels si les rôles sont installés ;
3. niveau de correctifs et comparaison à la mise à jour Microsoft (si accès réseau/API) ;
4. profils (basique / CIS L1), HTML/PDF, diff entre deux rapports ;
5. packaging signé et tests Pester sur VM Server 2022.

## Sécurité

- Read-only : le script ne modifie ni registre, ni services, ni pare-feu. Les corrections proposées sont des suggestions, pas des exécutions.
- Il lit le registre, CIM/WMI, les comptes locaux, Defender et parfois les journaux ; lance-le uniquement sur un serveur/poste que tu as le droit d'auditer.
- Pas de télémétrie, pas d'envoi réseau.
- Le code est neuf ; licence MIT (voir LICENSE). Aucun code de Lynis n'est incorporé.
