<#
.SYNOPSIS
    Import massif des utilisateurs ESUP dans Active Directory depuis un fichier CSV.

.DESCRIPTION
    Pour chaque ligne du CSV (Matricule;Prenom;Nom;Campus;Profil), le script :
      - vérifie les données (champs obligatoires, campus et profil autorisés) ;
      - ignore la ligne si le matricule existe déjà dans l'AD (le script peut donc être relancé sans créer de doublons) ;
      - génère un identifiant prenom.nom sans accents (avec suffixe 2, 3... en cas d'homonyme) ;
      - génère un mot de passe aléatoire robuste (14 caractères, 4 types de caractères) ;
      - crée le compte dans OU=<Profil>,OU=<Campus>,OU=ESUP et l'ajoute au groupe GG-<Profil> ;
      - écrit un journal horodaté. Le journal ne contient jamais de mot de passe en clair,
        seulement son empreinte SHA-256 (hachage) pour la traçabilité.
    Les mots de passe initiaux sont exportés dans un CSV séparé, lisible uniquement par les administrateurs,
    pour être remis aux utilisateurs (ils devront le changer à la première connexion).

.PARAMETER CheminCsv
    Chemin du fichier CSV à importer (séparateur ;, encodage UTF-8).

.PARAMETER DossierSortie
    Dossier où sont écrits le journal et le fichier des mots de passe initiaux.

.EXAMPLE
    .\Import-UtilisateursESUP.ps1 -CheminCsv .\utilisateurs_esup.csv -WhatIf
    Simulation : affiche ce qui serait créé, sans rien modifier dans l'AD.

.EXAMPLE
    .\Import-UtilisateursESUP.ps1 -CheminCsv .\utilisateurs_esup.csv
    Import réel.

.NOTES
    Projet  : Mise en œuvre Active Directory ESUP - Niveau 2
    Domaine : esup.local
    Prérequis : module ActiveDirectory (RSAT), droits d'administrateur du domaine.
    Script généré avec l'aide d'une IA (voir le prompt en annexe du dossier technique).
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CheminCsv,

    [string]$DossierSortie = "C:\Scripts\Sorties",

    [string]$Domaine = "esup.local",

    [string]$BaseDN = "OU=ESUP,DC=esup,DC=local"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'   # toute erreur devient bloquante et peut être interceptée par try/catch
Import-Module ActiveDirectory

# ---------------------------------------------------------------------------
# Paramètres métier
# ---------------------------------------------------------------------------
$campusValides     = @('Paris', 'Lyon', 'Nantes')
$profilsValides    = @('Etudiants', 'Intervenants', 'Administration', 'IT')
$colonnesAttendues = @('Matricule', 'Prenom', 'Nom', 'Campus', 'Profil')

# Fichiers de sortie (créés même en mode -WhatIf)
New-Item -ItemType Directory -Path $DossierSortie -Force -WhatIf:$false | Out-Null
$horodatage = Get-Date -Format 'yyyyMMdd_HHmmss'
$fichierLog = Join-Path $DossierSortie "import_$horodatage.log"
$fichierMdp = Join-Path $DossierSortie "mdp_initiaux_$horodatage.csv"

# Générateur aléatoire cryptographique (plus sûr que Get-Random pour des mots de passe)
$script:rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

# ---------------------------------------------------------------------------
# Fonctions
# ---------------------------------------------------------------------------

# Écrit une ligne dans le journal et à l'écran, avec une couleur selon le niveau.
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'OK', 'ATTENTION', 'ERREUR')][string]$Niveau = 'INFO'
    )
    $ligne = "{0} [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Niveau, $Message
    Add-Content -Path $fichierLog -Value $ligne -Encoding UTF8 -WhatIf:$false
    $couleurs = @{ INFO = 'Gray'; OK = 'Green'; ATTENTION = 'Yellow'; ERREUR = 'Red' }
    Write-Host $ligne -ForegroundColor $couleurs[$Niveau]
}

# Retire les accents : "Élodie" devient "Elodie".
function Remove-Accents {
    param([string]$Texte)
    $decompose = $Texte.Normalize([Text.NormalizationForm]::FormD)
    $resultat = New-Object System.Text.StringBuilder
    foreach ($c in $decompose.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$resultat.Append($c)
        }
    }
    return $resultat.ToString()
}

# Construit un identifiant unique prenom.nom (20 caractères max, limite de sAMAccountName).
function Get-LoginUnique {
    param([string]$Prenom, [string]$Nom)
    $base = (Remove-Accents "$Prenom.$Nom").ToLower() -replace '[^a-z0-9\.]', ''
    if ($base.Length -gt 18) { $base = $base.Substring(0, 18) }   # on garde 2 caractères pour un suffixe
    $login = $base
    $i = 2
    while (Get-ADUser -Filter "SamAccountName -eq '$login'") {
        $login = "$base$i"
        $i++
    }
    return $login
}

# Renvoie un entier aléatoire entre 0 et Max-1, tiré par le générateur cryptographique.
function Get-IndexAleatoire {
    param([int]$Max)
    $octets = New-Object byte[] 4
    $script:rng.GetBytes($octets)
    return [int]([BitConverter]::ToUInt32($octets, 0) % [uint32]$Max)
}

# Génère un mot de passe conforme à la Default Domain Policy (12 caractères minimum, complexité).
# Les caractères ambigus (0/O, 1/l/I) et le point-virgule (séparateur CSV) sont exclus.
function New-MotDePasse {
    param([int]$Longueur = 14)
    $majuscules = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $minuscules = 'abcdefghijkmnpqrstuvwxyz'
    $chiffres   = '23456789'
    $symboles   = '!@#$%&*?-_+='
    $tous       = $majuscules + $minuscules + $chiffres + $symboles

    # Au moins un caractère de chaque type...
    $car = New-Object System.Collections.Generic.List[char]
    foreach ($jeu in @($majuscules, $minuscules, $chiffres, $symboles)) {
        $car.Add($jeu[(Get-IndexAleatoire $jeu.Length)])
    }
    # ...puis des caractères au hasard jusqu'à la longueur voulue
    while ($car.Count -lt $Longueur) {
        $car.Add($tous[(Get-IndexAleatoire $tous.Length)])
    }
    # Mélange de Fisher-Yates pour que les 4 premiers caractères ne soient pas prévisibles
    for ($k = $car.Count - 1; $k -gt 0; $k--) {
        $j = Get-IndexAleatoire ($k + 1)
        $tmp = $car[$k]; $car[$k] = $car[$j]; $car[$j] = $tmp
    }
    return -join $car
}

# Empreinte SHA-256 d'un texte (hachage à sens unique : on ne peut pas retrouver le mot de passe).
function Get-EmpreinteSha256 {
    param([string]$Texte)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $octets = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Texte))
    return (($octets | ForEach-Object { $_.ToString('x2') }) -join '')
}

# Renvoie la valeur officielle d'une liste (insensible à la casse) : "paris" devient "Paris".
function Get-ValeurCanonique {
    param([string]$Valeur, [string[]]$Liste)
    foreach ($v in $Liste) { if ($v -eq $Valeur) { return $v } }
    return $null
}

# ---------------------------------------------------------------------------
# Programme principal
# ---------------------------------------------------------------------------
$mode = 'IMPORT RÉEL'
if ($WhatIfPreference) { $mode = 'SIMULATION (-WhatIf)' }
Write-Log "Début de l'import - fichier : $CheminCsv - mode : $mode"

# 1. Lecture du CSV
try {
    $lignes = @(Import-Csv -Path $CheminCsv -Delimiter ';' -Encoding UTF8)
}
catch {
    Write-Log "Lecture du CSV impossible : $($_.Exception.Message)" 'ERREUR'
    exit 1
}
if ($lignes.Count -eq 0) {
    Write-Log "Le fichier CSV est vide." 'ERREUR'
    exit 1
}

# 2. Vérification des colonnes
$colonnesPresentes = $lignes[0].PSObject.Properties.Name
$manquantes = @($colonnesAttendues | Where-Object { $_ -notin $colonnesPresentes })
if ($manquantes.Count -gt 0) {
    Write-Log "Colonnes manquantes dans le CSV : $($manquantes -join ', ')" 'ERREUR'
    exit 1
}
Write-Log "$($lignes.Count) ligne(s) à traiter."

# 3. Traitement ligne par ligne : une erreur sur une ligne n'arrête pas les suivantes
$stats = @{ Crees = 0; Ignores = 0; Erreurs = 0 }
$mdpAExporter = New-Object System.Collections.Generic.List[object]
$numLigne = 1   # la ligne 1 du fichier est l'en-tête

foreach ($l in $lignes) {
    $numLigne++
    try {
        $matricule = "$($l.Matricule)".Trim()
        $prenom    = "$($l.Prenom)".Trim()
        $nom       = "$($l.Nom)".Trim()
        $campus    = Get-ValeurCanonique ("$($l.Campus)".Trim()) $campusValides
        $profil    = Get-ValeurCanonique ("$($l.Profil)".Trim()) $profilsValides

        # Contrôles de validité
        if (-not $matricule -or -not $prenom -or -not $nom) { throw "champ obligatoire vide (Matricule, Prenom ou Nom)." }
        if ($matricule -notmatch '^[A-Za-z0-9-]+$')       { throw "matricule '$matricule' invalide (lettres, chiffres et tirets uniquement)." }
        if (-not $campus) { throw "campus '$($l.Campus)' inconnu (attendu : $($campusValides -join ', '))." }
        if (-not $profil) { throw "profil '$($l.Profil)' inconnu (attendu : $($profilsValides -join ', '))." }

        # Idempotence : le matricule est stocké dans l'attribut employeeID
        $existant = Get-ADUser -Filter "EmployeeID -eq '$matricule'" -Properties EmployeeID
        if ($existant) {
            Write-Log "Ligne $numLigne : matricule $matricule déjà présent ($($existant.SamAccountName)), ligne ignorée." 'ATTENTION'
            $stats.Ignores++
            continue
        }

        $ouCible = "OU=$profil,OU=$campus,$BaseDN"
        $login   = Get-LoginUnique $prenom $nom

        # Le nom affiché (CN) doit être unique dans l'OU : en cas d'homonyme, on ajoute le matricule
        $nomComplet = "$prenom $nom"
        $nomFiltre  = $nomComplet -replace "'", "''"
        if (Get-ADUser -Filter "Name -eq '$nomFiltre'" -SearchBase $ouCible -SearchScope OneLevel) {
            $nomComplet = "$prenom $nom ($matricule)"
        }

        $mdp = New-MotDePasse

        $parametres = @{
            Name                  = $nomComplet
            DisplayName           = "$prenom $nom"
            GivenName             = $prenom
            Surname               = $nom
            SamAccountName        = $login
            UserPrincipalName     = "$login@$Domaine"
            EmployeeID            = $matricule
            Department            = $profil
            Office                = $campus
            Path                  = $ouCible
            AccountPassword       = (ConvertTo-SecureString $mdp -AsPlainText -Force)
            Enabled               = $true
            ChangePasswordAtLogon = $true
        }

        if ($PSCmdlet.ShouldProcess("$login dans $ouCible", "Créer l'utilisateur")) {
            New-ADUser @parametres
            Add-ADGroupMember -Identity "GG-$profil" -Members $login
            $mdpAExporter.Add([pscustomobject]@{
                Matricule         = $matricule
                Login             = $login
                NomComplet        = "$prenom $nom"
                MotDePasseInitial = $mdp
            })
            Write-Log "Ligne $numLigne : $login créé dans $ouCible, ajouté à GG-$profil (SHA-256 du mot de passe : $(Get-EmpreinteSha256 $mdp))." 'OK'
            $stats.Crees++
        }
    }
    catch {
        Write-Log "Ligne $numLigne : ERREUR - $($_.Exception.Message)" 'ERREUR'
        $stats.Erreurs++
    }
}

# 4. Export des mots de passe initiaux, accessible aux seuls administrateurs (SID S-1-5-32-544)
if ($mdpAExporter.Count -gt 0) {
    $mdpAExporter | Export-Csv -Path $fichierMdp -Delimiter ';' -NoTypeInformation -Encoding UTF8 -WhatIf:$false
    icacls $fichierMdp /inheritance:r /grant:r "*S-1-5-32-544:F" | Out-Null
    Write-Log "Mots de passe initiaux exportés dans $fichierMdp (accès réservé aux administrateurs)."
}

# 5. Bilan
Write-Log ("Fin de l'import - créés : {0} - ignorés : {1} - erreurs : {2}" -f $stats.Crees, $stats.Ignores, $stats.Erreurs)
Write-Log "Journal : $fichierLog"
if ($stats.Erreurs -gt 0) { exit 2 } else { exit 0 }
