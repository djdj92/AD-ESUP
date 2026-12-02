<#
.SYNOPSIS
    Détecte les attaques par force brute sur l'Active Directory ESUP et produit un rapport d'audit HTML.

.DESCRIPTION
    Le script interroge le journal Sécurité de chaque contrôleur de domaine (par WinRM / Invoke-Command)
    et analyse les événements d'échec d'authentification et de verrouillage :
      - 4625 : échec d'ouverture de session
      - 4771 : échec de pré-authentification Kerberos
      - 4776 : échec de validation des informations d'identification (NTLM)
      - 4740 : compte verrouillé
    Il lève deux types d'alertes :
      - Force brute       : au moins -Seuil échecs sur un même compte dans une fenêtre de -FenetreMinutes ;
      - Password spraying : une même source qui échoue sur au moins -SeuilComptes comptes différents.
    Résultats : résumé coloré à l'écran, CSV des échecs et rapport d'audit HTML dans -DossierRapport.
    Code de retour : 0 = aucune alerte, 1 = au moins une alerte (utile pour une tâche planifiée).

.PARAMETER Heures
    Période analysée, en heures avant maintenant (24 par défaut).

.PARAMETER Seuil
    Nombre d'échecs sur un compte, dans la fenêtre, qui déclenche une alerte (5 = seuil de verrouillage du domaine).

.PARAMETER FenetreMinutes
    Largeur de la fenêtre glissante, en minutes (10 par défaut).

.PARAMETER SeuilComptes
    Nombre de comptes différents visés par une même source pour une alerte de password spraying (3 par défaut).

.EXAMPLE
    .\Detect-BruteForce.ps1
    Analyse les dernières 24 heures sur tous les contrôleurs de domaine.

.EXAMPLE
    .\Detect-BruteForce.ps1 -Heures 2 -Seuil 3 -FenetreMinutes 5

.NOTES
    Projet  : Mise en œuvre Active Directory ESUP - Niveau 3
    Prérequis : module ActiveDirectory, audit activé par GPO-Audit-ESUP, WinRM actif sur les DC (par défaut sur Windows Server).
    Script généré avec l'aide d'une IA (voir le prompt en annexe du rapport d'audit).
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 720)][int]$Heures = 24,
    [ValidateRange(2, 100)][int]$Seuil = 5,
    [ValidateRange(1, 1440)][int]$FenetreMinutes = 10,
    [ValidateRange(2, 100)][int]$SeuilComptes = 3,
    [string]$DossierRapport = "C:\Audit"
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$debut      = (Get-Date).AddHours(-$Heures)
$horodatage = Get-Date -Format 'yyyyMMdd_HHmmss'
New-Item -ItemType Directory -Path $DossierRapport -Force | Out-Null
$fichierHtml = Join-Path $DossierRapport "Rapport_Audit_$horodatage.html"
$fichierCsv  = Join-Path $DossierRapport "Echecs_Authentification_$horodatage.csv"

# Traduction des codes d'état les plus courants (NTLM et Kerberos)
$libellesStatut = @{
    '0xc000006a' = 'Mot de passe incorrect'
    '0xc0000064' = 'Compte inexistant'
    '0xc0000234' = 'Compte verrouillé'
    '0xc0000072' = 'Compte désactivé'
    '0xc000006d' = 'Identifiants incorrects'
    '0x18'       = 'Mot de passe incorrect (Kerberos)'
    '0x12'       = 'Compte verrouillé ou désactivé (Kerberos)'
    '0x6'        = 'Compte inexistant (Kerberos)'
}

# ---------------------------------------------------------------------------
# 1. Collecte sur chaque contrôleur de domaine
# ---------------------------------------------------------------------------
# Ce bloc s'exécute SUR le DC : il lit le journal et renvoie des objets simples
# (les objets EventLogRecord ne gardent pas leur XML une fois renvoyés par WinRM).
$collecte = {
    param([int[]]$Ids, [datetime]$Debut)
    $evenements = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $Ids; StartTime = $Debut } -ErrorAction SilentlyContinue
    foreach ($e in $evenements) {
        $xml = [xml]$e.ToXml()
        $d = @{}
        foreach ($champ in $xml.Event.EventData.Data) { $d[$champ.Name] = $champ.'#text' }

        # Origine de la tentative : adresse IP si connue, sinon nom du poste
        $ip = "$($d['IpAddress'])" -replace '^::ffff:', ''
        if ($ip -and $ip -ne '-' -and $ip -ne '::1' -and $ip -ne '127.0.0.1') { $source = $ip }
        elseif ($d['Workstation'])     { $source = $d['Workstation'] }
        elseif ($d['WorkstationName']) { $source = $d['WorkstationName'] }
        elseif ($e.Id -eq 4740)        { $source = $d['TargetDomainName'] }   # 4740 : poste appelant
        else                           { $source = 'Inconnue' }

        [pscustomobject]@{
            Heure  = $e.TimeCreated
            DC     = $env:COMPUTERNAME
            Id     = $e.Id
            Compte = "$($d['TargetUserName'])"
            Source = "$source".Trim()
            Statut = "$($d['Status'])".ToLower()
        }
    }
}

$dcs = @(Get-ADDomainController -Filter * | Select-Object -ExpandProperty HostName)
Write-Host "Analyse des $Heures dernières heures sur : $($dcs -join ', ')" -ForegroundColor Cyan

$tous = New-Object System.Collections.Generic.List[object]
$dcsInjoignables = @()
foreach ($dc in $dcs) {
    try {
        $resultat = Invoke-Command -ComputerName $dc -ScriptBlock $collecte -ArgumentList @(4625, 4771, 4776, 4740), $debut
        foreach ($r in @($resultat)) { if ($r) { $tous.Add($r) } }
        Write-Host "  $dc : $(@($resultat).Count) événement(s) lu(s)" -ForegroundColor Gray
    }
    catch {
        Write-Warning "$dc injoignable : $($_.Exception.Message)"
        $dcsInjoignables += $dc
    }
}

# ---------------------------------------------------------------------------
# 2. Préparation des données
# ---------------------------------------------------------------------------
# Échecs = 4625, 4771, et 4776 dont le statut n'est pas 0x0 (succès). Comptes machine (finissant par $) exclus.
$echecs = @($tous | Where-Object {
        $_.Id -ne 4740 -and -not ($_.Id -eq 4776 -and $_.Statut -eq '0x0') -and
        $_.Compte -and $_.Compte -ne '-' -and -not $_.Compte.EndsWith('$')
    } | ForEach-Object {
        $libelle = $libellesStatut[$_.Statut]
        if (-not $libelle) { $libelle = $_.Statut }
        $_ | Add-Member -NotePropertyName Motif -NotePropertyValue $libelle -PassThru
    } | Sort-Object Heure)

# Un verrouillage est journalisé par plusieurs DC : on garde un seul événement par compte et par minute
$verrouillages = @($tous | Where-Object { $_.Id -eq 4740 } |
    Sort-Object Heure |
    Group-Object { "$($_.Compte)|$($_.Heure.ToString('yyyyMMddHHmm'))" } |
    ForEach-Object { $_.Group[0] })
$comptesVerrouilles = @($verrouillages | Select-Object -ExpandProperty Compte -Unique)

# Plus grand nombre d'échecs contenus dans une fenêtre glissante de N minutes
function Get-MaxDansFenetre {
    param([datetime[]]$Heures, [int]$Minutes)
    $t = @($Heures | Sort-Object)
    $max = 0
    for ($i = 0; $i -lt $t.Count; $i++) {
        $fin = $t[$i].AddMinutes($Minutes)
        $n = 0
        for ($j = $i; $j -lt $t.Count -and $t[$j] -le $fin; $j++) { $n++ }
        if ($n -gt $max) { $max = $n }
    }
    return $max
}

# ---------------------------------------------------------------------------
# 3. Détection
# ---------------------------------------------------------------------------
$alertes = New-Object System.Collections.Generic.List[object]

# 3a. Force brute : beaucoup d'échecs rapprochés sur le même compte
foreach ($g in ($echecs | Group-Object Compte)) {
    $maxFenetre = Get-MaxDansFenetre -Heures ($g.Group | ForEach-Object { $_.Heure }) -Minutes $FenetreMinutes
    if ($maxFenetre -ge $Seuil) {
        $verrouille = $comptesVerrouilles -contains $g.Name
        $gravite = 'Moyenne'
        if ($verrouille -or $maxFenetre -ge 2 * $Seuil) { $gravite = 'Haute' }
        $alertes.Add([pscustomobject]@{
            Gravite    = $gravite
            Type       = 'Force brute'
            Cible      = $g.Name
            Echecs     = $g.Count
            MaxFenetre = "$maxFenetre en $FenetreMinutes min"
            Sources    = (($g.Group | Select-Object -ExpandProperty Source -Unique) -join ', ')
            Premier    = ($g.Group | Select-Object -First 1).Heure
            Dernier    = ($g.Group | Select-Object -Last 1).Heure
            Verrouille = $(if ($verrouille) { 'Oui' } else { 'Non' })
        })
    }
}

# 3b. Password spraying : une source qui essaie de nombreux comptes différents
foreach ($g in ($echecs | Where-Object { $_.Source -ne 'Inconnue' } | Group-Object Source)) {
    $comptes = @($g.Group | Select-Object -ExpandProperty Compte -Unique)
    if ($comptes.Count -ge $SeuilComptes) {
        $alertes.Add([pscustomobject]@{
            Gravite    = 'Haute'
            Type       = 'Password spraying'
            Cible      = "$($comptes.Count) comptes : $($comptes -join ', ')"
            Echecs     = $g.Count
            MaxFenetre = '-'
            Sources    = $g.Name
            Premier    = ($g.Group | Select-Object -First 1).Heure
            Dernier    = ($g.Group | Select-Object -Last 1).Heure
            Verrouille = '-'
        })
    }
}

# ---------------------------------------------------------------------------
# 4. Résumé à l'écran
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "Échecs d'authentification : $($echecs.Count)   Verrouillages : $($verrouillages.Count)   Alertes : $($alertes.Count)" -ForegroundColor Cyan
if ($alertes.Count -gt 0) {
    foreach ($a in $alertes) {
        $couleur = 'Yellow'; if ($a.Gravite -eq 'Haute') { $couleur = 'Red' }
        Write-Host ("[{0}] {1} sur {2} - {3} échec(s), max {4}, source(s) : {5}, verrouillé : {6}" -f
            $a.Gravite, $a.Type, $a.Cible, $a.Echecs, $a.MaxFenetre, $a.Sources, $a.Verrouille) -ForegroundColor $couleur
    }
}
else {
    Write-Host "Aucune attaque détectée sur la période." -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# 5. Rapport d'audit HTML et export CSV
# ---------------------------------------------------------------------------
$echecs | Select-Object Heure, DC, Id, Compte, Source, Motif |
    Export-Csv -Path $fichierCsv -Delimiter ';' -NoTypeInformation -Encoding UTF8

$css = @'
<style>
body { font-family: Segoe UI, Arial, sans-serif; margin: 30px; color: #222; }
h1 { color: #1F4E79; } h2 { color: #2E75B6; border-bottom: 2px solid #2E75B6; padding-bottom: 4px; }
table { border-collapse: collapse; margin-bottom: 20px; font-size: 13px; }
th { background: #1F4E79; color: #fff; padding: 6px 10px; text-align: left; }
td { border: 1px solid #ccc; padding: 5px 10px; }
tr:nth-child(even) td { background: #EEF3F8; }
.haute { color: #C00000; font-weight: bold; } .ok { color: #2E7D32; font-weight: bold; }
</style>
'@

$synthese = [pscustomobject]@{
    'Période analysée'          = "$($debut.ToString('dd/MM/yyyy HH:mm')) au $((Get-Date).ToString('dd/MM/yyyy HH:mm'))"
    'Contrôleurs analysés'      = ($dcs -join ', ')
    'Contrôleurs injoignables'  = $(if ($dcsInjoignables) { $dcsInjoignables -join ', ' } else { 'Aucun' })
    "Échecs d'authentification" = $echecs.Count
    'Comptes verrouillés'       = $comptesVerrouilles.Count
    'Alertes'                   = $alertes.Count
    'Règles de détection'       = "Force brute : $Seuil échecs en $FenetreMinutes min sur un compte. Spraying : $SeuilComptes comptes depuis une source."
}

$recommandations = @(
    'Débloquer les comptes légitimes (Unlock-ADAccount) après vérification auprès de l''utilisateur.'
    'Vérifier les postes ou adresses IP sources : poste compromis, script mal configuré ou tentative volontaire.'
    'Pour une source externe ou inconnue, bloquer l''adresse sur le pare-feu.'
    'Conserver ce rapport et le CSV comme preuves. Planifier ce script chaque jour (tâche planifiée).'
)

$corps = @()
$corps += "<h1>Rapport d'audit de sécurité - Active Directory ESUP</h1>"
$corps += "<p>Généré le $((Get-Date).ToString('dd/MM/yyyy à HH:mm')) par Detect-BruteForce.ps1 sur $env:COMPUTERNAME.</p>"
$corps += '<h2>Synthèse</h2>'
$corps += ($synthese | ConvertTo-Html -As List -Fragment)
$corps += '<h2>Alertes</h2>'
if ($alertes.Count -gt 0) {
    $corps += ($alertes | ConvertTo-Html -Fragment) -replace '<td>Haute</td>', '<td class="haute">Haute</td>'
}
else {
    $corps += '<p class="ok">Aucune attaque détectée sur la période.</p>'
}
$corps += '<h2>Comptes verrouillés (événement 4740)</h2>'
if ($verrouillages.Count -gt 0) {
    $corps += ($verrouillages | Select-Object Heure, Compte, @{ n = 'Poste appelant'; e = { $_.Source } }, DC | ConvertTo-Html -Fragment)
}
else { $corps += '<p>Aucun verrouillage.</p>' }
$corps += '<h2>Comptes les plus visés</h2>'
$corps += ($echecs | Group-Object Compte | Sort-Object Count -Descending | Select-Object -First 10 @{ n = 'Compte'; e = { $_.Name } }, @{ n = 'Échecs'; e = { $_.Count } } | ConvertTo-Html -Fragment)
$corps += '<h2>Sources les plus actives</h2>'
$corps += ($echecs | Group-Object Source | Sort-Object Count -Descending | Select-Object -First 10 @{ n = 'Source'; e = { $_.Name } }, @{ n = 'Échecs'; e = { $_.Count } } | ConvertTo-Html -Fragment)
$corps += '<h2>Recommandations</h2><ul>'
$corps += ($recommandations | ForEach-Object { "<li>$_</li>" })
$corps += '</ul>'
$corps += "<p>Détail de tous les échecs : $fichierCsv</p>"

ConvertTo-Html -Title "Rapport d'audit ESUP" -Head $css -Body ($corps -join "`n") |
    Out-File -FilePath $fichierHtml -Encoding UTF8

Write-Host ""
Write-Host "Rapport HTML : $fichierHtml" -ForegroundColor Cyan
Write-Host "Export CSV   : $fichierCsv" -ForegroundColor Cyan

if ($alertes.Count -gt 0) { exit 1 } else { exit 0 }
