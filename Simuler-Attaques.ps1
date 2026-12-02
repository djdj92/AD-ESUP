# Simuler-Attaques.ps1 - Labo ESUP Niveau 3
# Genere des echecs d'authentification pour alimenter les journaux d'audit.
# A lancer depuis PC-CLIENT01. Environnement de test uniquement.

param(
    [string]$Serveur = "SRV-DC01",
    [string]$CibleBruteForce = "emma.bernard",
    [int]$Tentatives = 6,
    [string[]]$ComptesSpraying = @("lea.moreau", "hugo.petit", "chloe.roux", "paul.simon")
)

function Test-Liaison {
    param([string]$Compte, [string]$MotDePasse)
    try {
        $e = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Serveur", "ESUP\$Compte", $MotDePasse)
        $null = $e.Name
        return $true
    }
    catch {
        return $false
    }
}

Write-Host "=== Simulation attaques (labo ESUP) - cible $Serveur ===" -ForegroundColor Cyan

Write-Host "[1] Force brute sur $CibleBruteForce ($Tentatives essais)" -ForegroundColor Yellow
for ($i = 1; $i -le $Tentatives; $i++) {
    if (Test-Liaison -Compte $CibleBruteForce -MotDePasse "MauvaisMdp_$i!") {
        Write-Host "   Essai $i : liaison reussie - arret" -ForegroundColor Red
        break
    }
    Write-Host "   Essai $i : echec attendu" -ForegroundColor Gray
    Start-Sleep -Milliseconds 400
}

Write-Host "[2] Password spraying : 1 essai sur $($ComptesSpraying.Count) comptes" -ForegroundColor Yellow
foreach ($c in $ComptesSpraying) {
    $null = Test-Liaison -Compte $c -MotDePasse "Spray_Faux_2026!"
    Write-Host "   $c : echec attendu" -ForegroundColor Gray
    Start-Sleep -Milliseconds 400
}

Write-Host "Termine. Compte $CibleBruteForce probablement verrouille." -ForegroundColor Cyan
Write-Host "Lancez Detect-BruteForce.ps1 sur le DC, puis Unlock-ADAccount $CibleBruteForce" -ForegroundColor Cyan
