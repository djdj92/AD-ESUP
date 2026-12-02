# Mise en œuvre Active Directory – ESUP

Projet BTS SIO (option SISR) – **Jawad ZEGHOUDI**, 1ʳᵉ année.

Déploiement d'une infrastructure Active Directory pour l'établissement fictif **ESUP**,
réparti sur trois campus (Paris, Lyon, Nantes), avec automatisation par scripts PowerShell
assistés par IA. Domaine : `esup.local`.

## Infrastructure

| Machine | Rôle | Système |
|---|---|---|
| SRV-DC01 (192.168.182.10) | Contrôleur de domaine principal, DNS, serveur de fichiers | Windows Server 2022 |
| SRV-DC02 (192.168.182.11) | Contrôleur de domaine secondaire, DNS, catalogue global | Windows Server 2022 |
| PC-CLIENT01 | Poste client de test | Windows 10 Professionnel |

Virtualisation : VMware Workstation, réseau NAT `192.168.182.0/24`.

## Les trois niveaux du projet

- **Niveau 1 – Socle :** installation du contrôleur de domaine, arborescence des OU,
  15 comptes créés à la main, Default Domain Policy (mots de passe 12 caractères,
  verrouillage après 5 échecs), jonction d'un poste client.
- **Niveau 2 – Automation :** import massif des utilisateurs par script PowerShell depuis
  un CSV, GPO de cartographie des lecteurs H: et P:, déploiement silencieux d'un logiciel
  (.msi), délégation de la réinitialisation des mots de passe au support pédagogique,
  ciblage des GPO par filtre WMI.
- **Niveau 3 – Expert / SecOps :** second contrôleur de domaine (haute disponibilité),
  mode Examen (Internet coupé, clés USB bloquées, AppLocker, scripts signés),
  audit des connexions et script de détection des attaques par force brute.

## Contenu du dépôt

```
.
├── README.md
├── .gitignore
├── scripts/
│   ├── Import-UtilisateursESUP.ps1   # Niveau 2 : import massif CSV -> AD
│   ├── Detect-BruteForce.ps1         # Niveau 3 : détection brute force + rapport HTML
│   └── Simuler-Attaques.ps1          # Niveau 3 : simulation d'attaques (test du labo)
├── data/
│   └── utilisateurs_esup.csv         # Exemple de fichier d'import (données fictives)
└── prompts/
    ├── prompt_import.txt             # Prompt IA ayant servi à générer le script d'import
    └── prompt_audit.txt              # Prompt IA ayant servi à générer le script de détection
```

## Utilisation des scripts

### Import des utilisateurs (Niveau 2)

À lancer sur un contrôleur de domaine, dans une console PowerShell en administrateur :

```powershell
# Simulation (n'écrit rien) :
.\scripts\Import-UtilisateursESUP.ps1 -CheminCsv .\data\utilisateurs_esup.csv -WhatIf
# Import réel :
.\scripts\Import-UtilisateursESUP.ps1 -CheminCsv .\data\utilisateurs_esup.csv
```

Le script est **réutilisable** (idempotent) : une ligne déjà importée est ignorée.
Les mots de passe initiaux sont tirés aléatoirement, jamais écrits en clair dans le journal
(seule leur empreinte SHA-256 l'est), et exportés dans un fichier réservé aux administrateurs.

### Détection des attaques (Niveau 3)

À lancer sur un contrôleur de domaine (l'audit doit être activé par GPO) :

```powershell
.\scripts\Detect-BruteForce.ps1 -Heures 24
```

Le script lit le journal Sécurité des deux DC, détecte les attaques par force brute et par
password spraying, et produit un rapport d'audit HTML dans `C:\Audit`.

### Simulation d'attaques (Niveau 3, test uniquement)

> ⚠️ À utiliser **uniquement** dans un laboratoire que vous administrez, pour alimenter les
> journaux d'audit et tester la détection.

```powershell
.\scripts\Simuler-Attaques.ps1
```

## Note sur l'assistance par IA

Les scripts `Import-UtilisateursESUP.ps1` et `Detect-BruteForce.ps1` ont été générés avec
l'aide d'une IA (Claude). Les prompts utilisés sont documentés dans le dossier `prompts/`,
conformément aux exigences du projet. Chaque script a ensuite été relu, adapté et testé.

## Sécurité

Aucun mot de passe réel n'est versionné dans ce dépôt. Le fichier `.gitignore` exclut les
journaux, les exports de mots de passe et les rapports d'audit générés à l'exécution.
