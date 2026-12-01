# Lot 3a : installation, service, droits du dossier de données, compte standard, dossier précréé par un compte
# standard (fichiers à DACL vide, fichier tenu ouvert pendant le démarrage, redémarrage), mise à niveau depuis
# une version plus ancienne pendant laquelle un compte standard a posé un piège, désinstallations. Runner jetable
# seulement (voir commun.ps1).
#
# Chaque « jamais chargé » a son témoin positif : une configuration légitime (propriétaire Administrateurs) ouvre
# un port témoin quand elle est chargée, des comptes autorisés légitimes donnent une entrée de lecture. Un port
# fermé ou une entrée absente ne prouvent donc quelque chose que si le témoin s'est ouvert ailleurs.
param(
    [Parameter(Mandatory)] [string]$Msi,
    [Parameter(Mandatory)] [string]$MsiAncien,
    [Parameter(Mandatory)] [string]$Version,
    [string]$Journaux = (Join-Path $env:RUNNER_TEMP 'journaux-msi')
)
. (Join-Path $PSScriptRoot 'commun.ps1')
New-Item -ItemType Directory -Force -Path $Journaux | Out-Null

# Configuration légitime : API sur le port témoin, ouverte au réseau pour une adresse de documentation
# (192.0.2.10) afin que le service crée ses règles de pare-feu (désinstallation vérifiée sur des règles réelles)
$PortTemoin = 18998
$ConfigLegitime = '{"Api":{"Actif":true,"Port":' + $PortTemoin + ',"Reseau":true,"Adresses":"192.0.2.10"}}'
# Configuration piégée posée par le compte standard pendant que la 4.1.0 tourne
$PortPiege = 18997
$ConfigPiegee = '{"Api":{"Actif":true,"Port":' + $PortPiege + ',"Reseau":false,"Adresses":""}}'
# TrustedInstaller : droit hérité de Program Files sur tout sous-dossier (le service ne l'a pas choisi)
$Toleres = @{ $script:Programme = @($script:SidTrustedInstaller) }
$Racines = @($script:Donnees, $script:Programme)

function Reglesparefeu { @(Get-NetFirewallRule -Group 'deR4Tizer' -ErrorAction SilentlyContinue).Count }

# Le fichier n'est pas à la racine, ou il y est mais appartient à SYSTEM ou aux administrateurs (réécrit par le
# service) et ne contient pas le motif du piège ; et il a bien été mis de côté (« ecartes », ou ancien dossier écarté)
function Piege-Ecarte([string]$Nom, [string]$Motif) {
    if (-not (Ecarte $Nom).Count) { return "$Nom absent des éléments mis de côté" }
    $f = Join-Path $script:Donnees $Nom
    if (Test-Path $f) {
        $d = Droits $f
        if ($d.Proprietaire -notin $script:SidsConfiance) { return "$Nom toujours à la racine (propriétaire $($d.Proprietaire))" }
        if ((Get-Content $f -Raw -Encoding UTF8) -match [regex]::Escape($Motif)) { return "$Nom à la racine contient le piège" }
    }
    $true
}

# ---------------------------------------------------------------- préparation : comptes
$compte = $null; $lecteur = $null
Verifier 'Compte local standard créé (auteur des pièges)' {
    $script:compte = Nouveau-CompteStandard
    if (@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $script:compte.Sid }).Count) { return 'le compte est administrateur' }
    $true
}
Verifier 'Second compte local standard créé (témoin des comptes autorisés)' {
    $script:lecteur = Nouveau-CompteStandard 'd4t_lecteur'
    $true
}

# ---------------------------------------------------------------- C-1 : jonction à la racine du dossier de données
# Audit du 2026-11-23, C-1 (essai en VM de la v4.3) : un compte standard pose C:\ProgramData\deR4Tizer comme jonction
# vers un dossier à lui et la tient ouverte sans partage de suppression ; le service écrivait alors journal, état,
# alertes, SIEM et secrets dans ce dossier. Attendu : le MSI refuse de s'installer ; le service, s'il trouve la
# jonction (posée après l'installation), n'écrit rien dessous, le dit au journal d'événements et dans
# %SystemRoot%\Temp, réessaie chaque minute et reprend la racine une fois la jonction relâchée. Témoin positif : sans
# la jonction, le service s'installe et répond ; témoin du compte : son contenu ne change jamais.
$temoinJ = Join-Path $script:Commun 'temoin-jonction'
$marqueurJ = Join-Path $script:Commun 'jonction-tenue.txt'
# Pose la jonction sous l'identité du compte standard, vers son témoin, et la tient ouverte (FILE_LIST_DIRECTORY,
# partage lecture et écriture sans suppression, sur la jonction elle-même) ; renvoie le processus qui la tient
function Tenir-Jonction($Compte) {
    Remove-Item -LiteralPath $marqueurJ -Force -ErrorAction SilentlyContinue
    $p = En-TantQue $Compte @"
if (-not (Test-Path '$temoinJ')) { New-Item -ItemType Directory -Path '$temoinJ' -ErrorAction Stop | Out-Null; Set-Content -LiteralPath '$temoinJ\temoin.txt' -Value 'temoin du compte' -Encoding Ascii }
cmd.exe /c mklink /J "$script:Donnees" "$temoinJ" | Out-Null
Add-Type -Namespace D4tC1 -Name K -MemberDefinition '[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string n, uint a, uint p, System.IntPtr s, uint d, uint f, System.IntPtr m);'
`$h = [D4tC1.K]::CreateFileW('$script:Donnees', [uint32]0x00100081, 3, [IntPtr]::Zero, 3, 0x02200000, [IntPtr]::Zero)
if (-not `$h.IsInvalid) { [IO.File]::WriteAllText('$marqueurJ', 'tenue'); Start-Sleep 900 }
"@ -SansAttendre
    $fin = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $fin -and -not (Test-Path $marqueurJ)) { Start-Sleep 1 }
    $p
}
function Est-Jonction { $i = Get-Item -LiteralPath $script:Donnees -Force -ErrorAction SilentlyContinue; [bool]($i -and ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) }
function Relacher-Jonction($p) {
    if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; [void]$p.WaitForExit(15000) }
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -match 'script-\d+\.ps1' } |
        Where-Object { (Get-Content -LiteralPath (Join-Path $script:Commun ([regex]::Match($_.CommandLine, 'script-\d+\.ps1').Value)) -Raw -ErrorAction SilentlyContinue) -match 'D4tC1' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
if ($compte) {
    $tenuJ = $null
    try {
        Verifier 'C-1 : jonction posée à la racine par le compte standard vers son dossier, tenue ouverte sans partage de suppression' {
            if (Test-Path $script:Donnees) { return 'le dossier existe déjà avant le test' }
            $script:tenuJ = Tenir-Jonction $compte
            if (-not (Est-Jonction)) { return 'jonction non posée' }
            if (-not (Test-Path $marqueurJ)) { return 'jonction non tenue (marqueur absent)' }
            $true
        }
        $empreinteJ = Empreinte-Dossier $temoinJ
        Verifier 'C-1 : installation refusée par le MSI (dossier de données lien), rien écrit dans le témoin' {
            $journalMsi = Join-Path $Journaux 'installation-jonction.log'
            $c = Installer $Msi $journalMsi
            if ($c -eq 0) { return 'msiexec a rendu 0 : installation acceptée sur une jonction' }
            if (Get-Service deR4Tizer -ErrorAction SilentlyContinue) { return "service installé (msiexec $c)" }
            $l = Get-Content -LiteralPath $journalMsi -Raw -ErrorAction SilentlyContinue
            if ($l -notmatch 'est un lien') { return "message de refus absent du journal du MSI (msiexec $c)" }
            if ((Empreinte-Dossier $temoinJ) -ne $empreinteJ) { return 'témoin du compte modifié' }
            $true
        }
        Relacher-Jonction $tenuJ
        cmd.exe /c rmdir "$script:Donnees" 2>&1 | Out-Null
        # Témoin positif : sans la jonction, le paquet s'installe ; puis la jonction est posée service arrêté
        Verifier 'C-1 : sans jonction, installation acceptée et service en marche (témoin positif)' {
            if (Est-Jonction) { return 'jonction encore là' }
            $c = Installer $Msi (Join-Path $Journaux 'installation-avant-jonction.log')
            if ($c -ne 0) { return "msiexec a rendu $c" }
            if (-not (Attendre-Canal)) { return 'le service ne répond pas' }
            $true
        }
        $debutJ = Get-Date
        Verifier 'C-1 : service arrêté, racine retirée, jonction posée et tenue par le compte standard, service redémarré : il tourne sans répondre' {
            Stop-Service deR4Tizer -Force
            # secrets\ est réservé à SYSTEM : la racine est retirée en SYSTEM
            [void](En-TantQueSysteme "Remove-Item -LiteralPath '$script:Donnees' -Recurse -Force")
            if (Test-Path -LiteralPath $script:Donnees) { return 'racine non retirée' }
            $script:tenuJ = Tenir-Jonction $compte
            if (-not (Est-Jonction) -or -not (Test-Path $marqueurJ)) { return 'jonction non posée ou non tenue' }
            $script:empreinteJ = Empreinte-Dossier $temoinJ
            Start-Service deR4Tizer
            Start-Sleep 90
            if ((Get-Service deR4Tizer).Status -ne 'Running') { return "service $((Get-Service deR4Tizer).Status)" }
            if (Attendre-Canal 5) { return 'le canal répond : la surveillance a démarré sur une racine non vérifiée' }
            $true
        }
        Verifier 'C-1 : rien écrit dans le dossier du compte (témoin identique, jonction intacte)' {
            if (-not (Est-Jonction)) { return 'jonction disparue alors qu''elle était tenue' }
            $e = Empreinte-Dossier $temoinJ
            if ($e -ne $empreinteJ) { return "témoin modifié : $(@(Get-ChildItem -LiteralPath $temoinJ -Recurse -Force | ForEach-Object Name) -join ', ')" }
            $true
        }
        Verifier 'C-1 : échec dit au journal d''événements (Application, source deR4Tizer) et dans %SystemRoot%\Temp' {
            # Source non enregistrée (aucune écriture dans le registre) : Get-WinEvent -FilterHashtable ProviderName lève
            # « The parameter is incorrect » pour un fournisseur sans manifeste (constaté en CI, run 45222958564, et sur le
            # poste) ; l'API classique lit l'entrée, filtrée ici sur sa source et le texte de ses chaînes
            $ev = @(Get-EventLog -LogName Application -After $debutJ -ErrorAction SilentlyContinue |
                Where-Object { $_.Source -eq 'deR4Tizer' -and ($_.ReplacementStrings -join ' ') -match 'ÉCHEC' })
            if (-not $ev.Count) { return 'aucun événement de la source deR4Tizer contenant « ÉCHEC » depuis le redémarrage' }
            $cr = @(Get-ChildItem (Join-Path $env:SystemRoot 'Temp') -Filter 'deR4Tizer-protection-*.txt' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $debutJ })
            if (-not $cr.Count) { return 'aucun compte rendu deR4Tizer-protection-*.txt' }
            $true
        }
        Relacher-Jonction $tenuJ
        $debutR = Get-Date
        Verifier 'C-1 : jonction relâchée : racine reprise en moins de 3 min (jonction supprimée, dossier véritable protégé), service répond, témoin intact' {
            if (-not (Attendre-Canal 180)) { return "le service ne répond toujours pas ; jonction : $(Est-Jonction)" }
            if (Est-Jonction) { return 'racine encore une jonction' }
            $d = Droits $script:Donnees
            if ($d.Proprietaire -ne 'S-1-5-32-544' -or -not $d.Protege) { return "racine : propriétaire $($d.Proprietaire), protégée $($d.Protege)" }
            if ((Empreinte-Dossier $temoinJ) -ne $empreinteJ) { return 'témoin modifié' }
            $true
        }
        Verifier 'Désinstallation sans GARDER_DONNEES : racine gardée, vide, à SYSTEM et aux administrateurs (lot A, point 4)' {
            $c = Desinstaller (Join-Path $Journaux 'desinstallation-jonction.log')
            if ($c -ne 0) { return "msiexec a rendu $c" }
            Racine-GardeeVide
        }
        Verifier 'Racine gardée : le compte standard ne peut ni la supprimer, ni y créer quoi que ce soit, ni la remplacer par une jonction' {
            $s = En-TantQue $compte @"
try { Remove-Item -LiteralPath '$script:Donnees' -Force -ErrorAction Stop; 'SUPPRESSION=OK' } catch { 'SUPPRESSION=refusee' }
try { New-Item -ItemType File -Path '$script:Donnees\x.txt' -ErrorAction Stop | Out-Null; 'CREATION=OK' } catch { 'CREATION=refusee' }
"@
            if ($s -match '=OK') { return "le compte standard a pu : $s" }
            if (Est-Jonction) { return 'racine devenue jonction' }
            Racine-GardeeVide
        }
    } finally {
        Relacher-Jonction $tenuJ
        if (Est-Jonction) { cmd.exe /c rmdir "$script:Donnees" 2>&1 | Out-Null }
        if (@(Produits).Count) { Desinstaller (Join-Path $Journaux 'desinstallation-jonction-nettoyage.log') | Out-Null }
        # La suite part d'un dossier de données absent (dossier précréé par le compte standard)
        if (Test-Path -LiteralPath $script:Donnees) { [void](En-TantQueSysteme "Remove-Item -LiteralPath '$script:Donnees' -Recurse -Force") }
        Remove-Item -LiteralPath $temoinJ -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    NonExecute 'C-1 : jonction à la racine du dossier de données' 'compte standard indisponible'
}

# ---------------------------------------------------------------- dossier précréé par le compte standard
$tenu = $null
$fLecteurs = Join-Path $script:Donnees 'lecteurs.json'
if ($compte) {
    Verifier 'Dossier de données précréé par le compte standard (pièges posés), configuration légitime de l''administrateur' {
        if (Test-Path $script:Donnees) { return "le dossier existe déjà avant le test" }
        $lecteurs = '[{"Sid":"' + $compte.Sid + '","Nom":"pirate"}]'
        $s = En-TantQue $compte @"
New-Item -ItemType Directory -Path '$script:Donnees' -ErrorAction Stop | Out-Null
Set-Content -LiteralPath '$fLecteurs' -Value '$lecteurs' -Encoding Ascii
Set-Content -LiteralPath '$script:Donnees\apprentissage.json' -Value '{"Actif":false}' -Encoding Ascii
# DACL vide (propriétaire = ce compte) : propriétaire et contenu illisibles pour les autres
icacls '$script:Donnees\apprentissage.json' /inheritance:r | Out-Null
'POSE'
"@
        if ((Droits $script:Donnees).Proprietaire -ne $compte.Sid) { return "dossier non créé par le compte standard ($s)" }
        if ((Droits $fLecteurs).Proprietaire -ne $compte.Sid) { return 'lecteurs.json piégé absent' }
        # Témoin positif : configuration légitime, propriétaire Administrateurs, dans le même dossier
        Poser-EnAdministrateur 'config.json' $ConfigLegitime
        $script:idPrecree = Identite-Dossier $script:Donnees
        if (-not $idPrecree) { return 'FILE_ID du dossier précréé illisible' }
        $true
    }
    # Fichier tenu ouvert (partage en lecture seule) par un processus du compte standard pendant l'installation
    # et les premiers essais du service ; le processus écrit un marqueur une fois le fichier ouvert
    $marqueur = Join-Path $script:Commun 'tenu.txt'
    $tenu = En-TantQue $compte "`$h = [IO.File]::Open('$fLecteurs', 'Open', 'Read', 'Read'); if (`$h) { [IO.File]::WriteAllText('$marqueur', 'ouvert'); Start-Sleep 600 }" -SansAttendre
    Verifier 'Fichier piège tenu ouvert par le compte standard (marqueur écrit après l''ouverture)' {
        $fin = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $fin -and -not (Test-Path $marqueur)) { Start-Sleep 1 }
        if (-not (Test-Path $marqueur)) { return "marqueur absent (processus arrêté : $($tenu.HasExited))" }
        if ($tenu.HasExited) { return 'le processus qui tient le fichier s''est arrêté' }
        $true
    }
} else {
    NonExecute 'Dossier de données précréé par le compte standard' 'compte standard indisponible'
}

# ---------------------------------------------------------------- installation et service
$debut = Get-Date
Verifier 'Installation du MSI' {
    $c = Installer $Msi (Join-Path $Journaux 'installation.log')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    $true
}
Verifier 'Service : compte SYSTEM, démarrage automatique, en marche' {
    $s = Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'"
    if (-not $s) { return 'service absent' }
    if ($s.StartName -ne 'LocalSystem') { return "compte $($s.StartName)" }
    if ($s.StartMode -ne 'Auto') { return "démarrage $($s.StartMode)" }
    if ($s.State -ne 'Running') { return "état $($s.State)" }
    $true
}
Verifier 'Service : redémarrage en cas d''échec' {
    $q = sc.exe qfailure deR4Tizer | Out-String
    if (@([regex]::Matches($q, 'RESTART')).Count -lt 1) { return "actions : $q" }
    $true
}
if ($compte) {
    # Dossier précréé jamais adopté : tant qu'un fichier tenu ouvert dedans empêche de l'écarter, le service tourne sans
    # rien écrire dessous ni démarrer la surveillance (échec fermé), le dit, puis prend la racine une fois le fichier relâché
    Verifier 'Dossier précréé, fichier tenu ouvert : le service ne répond pas, dossier intact (échec fermé)' {
        if ($tenu.HasExited) { return 'le processus qui tient le fichier s''est arrêté avant le test' }
        if (Attendre-Canal 20) { return 'le canal répond : la surveillance a démarré sur un dossier non créé par le service' }
        if ((Identite-Dossier $script:Donnees) -ne $idPrecree) { return 'le dossier n''est plus le même' }
        $noms = @(Get-ChildItem -LiteralPath $script:Donnees -Force | ForEach-Object Name | Sort-Object) -join ', '
        if ($noms -ne 'apprentissage.json, config.json, lecteurs.json') { return "contenu : $noms" }
        $d = Droits $script:Donnees
        if ($d.Proprietaire -ne $compte.Sid) { return "propriétaire posé sur le dossier précréé : $($d.Proprietaire)" }
        $true
    }
    Verifier 'Dossier précréé, fichier tenu ouvert : échec dit au journal d''événements (Application, source deR4Tizer)' {
        $ev = @(Get-EventLog -LogName Application -After $debut -ErrorAction SilentlyContinue |
            Where-Object { $_.Source -eq 'deR4Tizer' -and ($_.ReplacementStrings -join ' ') -match 'ÉCHEC.*écarté' })
        if (-not $ev.Count) { return 'aucun événement' }
        $true
    }
    Verifier 'Processus du piège arrêté (fichier relâché)' {
        if (-not $tenu.HasExited) { Stop-Process -Id $tenu.Id -Force }
        if (-not $tenu.WaitForExit(15000)) { return 'le processus ne s''arrête pas' }
        $true
    }
}
Verifier 'Canal : le service répond en administrateur, avec sa version' {
    $j = Attendre-Canal 180
    if (-not $j) { return 'aucune réponse' }
    if ($j.Message -ne "deR4Tizer $Version") { return "réponse : $($j.Message)" }
    $true
}
# Durcissement du canal : identité lue sur le jeton de la connexion. Un administrateur connecté au niveau Anonymous
# n'a pas de jeton à montrer : « autre », seulement « verification ». Valeur invalide : rien n'est exécuté, même au
# niveau Identification (refus par la validation, après l'autorisation)
Verifier 'Canal : identité lue sur le jeton de la connexion (administrateur au niveau Anonymous refusé pour une commande d''administration)' {
    $anonyme = Commande '{"Action":"filtrageAmont","Valeur":"invalide"}' -Niveau Anonymous | ConvertFrom-Json
    if ($anonyme.Ok -or $anonyme.Message -notmatch 'non autorisée pour ce client') { return "anonyme : $($anonyme.Message)" }
    $v = Commande '{"Action":"verification"}' -Niveau Anonymous | ConvertFrom-Json
    if (-not $v.Ok) { return "anonyme, verification : $($v.Message)" }
    $id = Commande '{"Action":"filtrageAmont","Valeur":"invalide"}' | ConvertFrom-Json
    if ($id.Ok -or $id.Message -notmatch 'résolveur attendu') { return "identification : $($id.Message)" }
    $true
}
# IPC-04 : un client qui écrit sa commande puis ne lit jamais la réponse ne bloque plus le canal (réponse écrite en
# 5 s au plus, puis connexion fermée, noté au journal)
Verifier 'Canal : un client qui ne lit jamais la réponse ne bloque pas le canal (IPC-04)' {
    $muet = New-Object IO.Pipes.NamedPipeClientStream('.', 'deR4Tizer', [IO.Pipes.PipeAccessRights]'ReadData, WriteData', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None)
    try {
        $muet.Connect(5000)
        $w = New-Object IO.StreamWriter($muet); $w.AutoFlush = $true
        $w.WriteLine('{"Action":"verification"}')
        Start-Sleep -Milliseconds 300
        $chrono = [Diagnostics.Stopwatch]::StartNew()
        $j = Commande '{"Action":"verification"}' 30000 | ConvertFrom-Json
        $d = $chrono.Elapsed.TotalSeconds
        Write-Host "  canal derrière un client muet : $([math]::Round($d, 1)) s"
        if (-not $j.Ok) { return "réponse : $($j.Message)" }
        if ($d -gt 15) { return "réponse en $d s" }
    } finally { $muet.Dispose() }
    if (-not (Journal 'réponse non lue par le client dans le délai')) { return 'journal : rien noté' }
    $true
}
# Concurrence : huit clients simultanés (fils séparés) reçoivent chacun leur réponse
Verifier 'Canal : huit clients simultanés reçoivent chacun leur réponse' {
    $code = {
        $c = New-Object IO.Pipes.NamedPipeClientStream('.', 'deR4Tizer', [IO.Pipes.PipeAccessRights]'ReadData, WriteData', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None)
        try {
            $c.Connect(30000)
            $w = New-Object IO.StreamWriter($c); $w.AutoFlush = $true; $r = New-Object IO.StreamReader($c)
            $w.WriteLine('{"Action":"verification"}')
            $t = $r.ReadLineAsync()
            if ($t.Wait(60000)) { $t.Result } else { 'muet' }
        } catch { 'erreur ' + $_.Exception.Message } finally { $c.Dispose() }
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, 8); $pool.Open()
    try {
        $taches = @(1..8 | ForEach-Object { $p = [powershell]::Create(); $p.RunspacePool = $pool; [void]$p.AddScript($code); [pscustomobject]@{ P = $p; H = $p.BeginInvoke() } })
        $reponses = @($taches | ForEach-Object { $_.P.EndInvoke($_.H); $_.P.Dispose() })
    } finally { $pool.Close() }
    $ok = @($reponses | Where-Object { $_ -match '"Ok":\s*true' }).Count
    if ($ok -ne 8) { return "$ok réponse(s) sur 8 : $($reponses -join ' | ')" }
    $true
}
# Audit du 2026-11-23, A-1-4 : un administrateur ne peut plus créer d'instance du tube (FILE_CREATE_PIPE_INSTANCE réservé à
# SYSTEM) ; un client qui demande GENERIC_WRITE (sens InOut) est refusé ; le canal répond toujours ensuite
Verifier 'Canal : tube à SYSTEM, WRITE_DAC et instance refusés à un administrateur, client GENERIC_WRITE refusé (A-1-4, S295-01)' {
    if (-not ('D4T.TubeA14' -as [type])) {
        Add-Type -Namespace D4T -Name TubeA14 -MemberDefinition '[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr CreateNamedPipeW(string n, uint o, uint m, uint i, uint s, uint r, uint t, IntPtr a); [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr CreateFileW(string n, uint d, uint s, IntPtr a, uint c, uint f, IntPtr t); [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);'
    }
    # S295-01 : le tube appartient à SYSTEM, et l'entrée OWNER RIGHTS retire au propriétaire son WRITE_DAC implicite ;
    # un administrateur ne peut pas ouvrir le tube avec WRITE_DAC (0x40000) pour réécrire sa DACL (OPEN_EXISTING : 3)
    $h = [D4T.TubeA14]::CreateFileW('\\.\pipe\deR4Tizer', 0x40000, 0, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
    $erreur = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($h -ne [IntPtr](-1)) { [void][D4T.TubeA14]::CloseHandle($h); return 'tube ouvert avec WRITE_DAC par un administrateur' }
    if ($erreur -ne 5) { return "ouverture avec WRITE_DAC : code $erreur au lieu de 5 (accès refusé)" }
    $lecteur = New-Object IO.Pipes.NamedPipeClientStream('.', 'deR4Tizer', [IO.Pipes.PipeAccessRights]'ReadData, WriteData, ReadPermissions', [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification, [IO.HandleInheritability]::None)
    # Chaque attente est bornée : connexion 5 s, réponse 30 s (sans réponse, le tube est fermé et le scénario échoue)
    $repondu = $false
    try {
        $lecteur.Connect(5000)
        $proprietaire = $lecteur.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value
        $w = New-Object IO.StreamWriter($lecteur); $w.AutoFlush = $true; $r = New-Object IO.StreamReader($lecteur)
        $w.WriteLine('{"Action":"verification"}')
        $repondu = $r.ReadLineAsync().Wait(30000)
    } finally { $lecteur.Dispose() }
    if ($proprietaire -ne 'S-1-5-18') { return "propriétaire du tube : $proprietaire au lieu de SYSTEM" }
    if (-not $repondu) { return 'canal : pas de réponse en 30 s au client qui lit le propriétaire' }
    # PIPE_ACCESS_DUPLEX (3), octets, instances illimitées (255) : un refus ne peut venir que des droits
    $h = [D4T.TubeA14]::CreateNamedPipeW('\\.\pipe\deR4Tizer', 3, 0, 255, 512, 512, 0, [IntPtr]::Zero)
    $erreur = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($h -ne [IntPtr](-1)) { [void][D4T.TubeA14]::CloseHandle($h); return 'instance du tube créée par un administrateur' }
    if ($erreur -ne 5) { return "création d'instance : code $erreur au lieu de 5 (accès refusé)" }
    $large = New-Object IO.Pipes.NamedPipeClientStream('.', 'deR4Tizer', [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Identification)
    try { $large.Connect(5000); return 'client GENERIC_WRITE accepté' }
    catch { if ($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]) { return "client GENERIC_WRITE : $($_.Exception.GetBaseException().GetType().Name)" } }
    finally { $large.Dispose() }
    $j = Commande '{"Action":"verification"}' | ConvertFrom-Json
    if (-not $j.Ok) { return "canal ensuite : $($j.Message)" }
    $true
}
$etat1 = Attendre-Etat $debut
Verifier 'Dossier de données : propriétaire Administrateurs, héritage coupé' {
    $d = Droits $script:Donnees
    if ($d.Proprietaire -ne 'S-1-5-32-544') { return "propriétaire $($d.Proprietaire)" }
    if (-not $d.Protege) { return 'droits hérités de ProgramData' }
    $true
}

if ($compte) {
    # ------------------------------------------------------------ premier démarrage : dossier précréé écarté
    Verifier 'Premier démarrage : protection vérifiée' {
        if (-not $etat1) { return 'état non publié' }
        if (-not [string]::IsNullOrEmpty($etat1.ProtectionDonnees)) { return "protection en échec : $($etat1.ProtectionDonnees)" }
        $true
    }
    Verifier 'Premier démarrage : racine créée par le service (autre dossier que le précréé), preuve dans la clé, précréé écarté' {
        $id = Identite-Dossier $script:Donnees
        if (-not $id -or $id -eq $idPrecree) { return "racine : $id, dossier précréé : $idPrecree" }
        $p = Preuve-Racine
        if ($p -ne $true) { return $p }
        $e = @(Racines-Ecartees | Where-Object { (Identite-Dossier $_.FullName) -eq $idPrecree })
        if ($e.Count -ne 1) { return "dossier précréé introuvable parmi les écartés ($($e.Count))" }
        if ((Droits $e[0].FullName).Proprietaire -ne $compte.Sid) { return 'propriétaire du dossier écarté changé' }
        $true
    }
    Verifier 'Premier démarrage : configuration posée avant la prise en charge non chargée (port témoin fermé)' {
        if (Port-Ouvert $PortTemoin) { return "port $PortTemoin en écoute" }
        $true
    }
    Verifier 'Premier démarrage : comptes autorisés piégés jamais chargés' {
        if (@((Droits $script:Donnees).Entrees | Where-Object { $_.Sid -eq $compte.Sid }).Count) { return 'le SID du piège a reçu des droits' }
        $true
    }
    Verifier 'Premier démarrage : apprentissage.json à DACL vide écarté (contrôlé par l''emplacement seulement)' {
        if (-not (Ecarte 'apprentissage.json').Count) { return "absent des éléments mis de côté ; journal : $(Journal 'protection des donn')" }
        $true
    }
    Verifier 'Premier démarrage : droits de chaque élément (données, Program Files)' {
        Controle-Droits $Racines @() $Toleres
    }
    Verifier 'Premier démarrage : le compte standard n''a aucun droit sur le dossier' {
        $d = Droits $script:Donnees
        if ($d.Proprietaire -eq $compte.Sid) { return 'propriétaire' }
        $e = @($d.Entrees | Where-Object { $_.Sid -eq $compte.Sid })
        if ($e.Count) { return ($e | ForEach-Object { "$($_.Droits)" }) -join ', ' }
        $true
    }
    Verifier 'Premier démarrage : compte standard refusé (canal, création et écriture partout)' {
        Essais-Standard $compte
    }

    # ------------------------------------------------------------ second démarrage
    # Dans Verifier : un redémarrage raté est un ÉCHOUÉ du tableau, pas un arrêt du script sans bilan
    $debut2 = Get-Date
    Verifier 'Second démarrage : le service redémarre et répond' { $script:debut2 = Redemarrer-Service; $true }
    $etat2 = Attendre-Etat $debut2
    Verifier 'Second démarrage : protection vérifiée, même racine gardée (preuve inchangée)' {
        if (-not $etat2) { return 'état non publié' }
        if (-not [string]::IsNullOrEmpty($etat2.ProtectionDonnees)) { return "protection en échec : $($etat2.ProtectionDonnees)" }
        Preuve-Racine
    }
    # Comptes autorisés piégés écartés et aucun autre : le service accorde la lecture au compte de la console
    $console = (Get-CimInstance Win32_ComputerSystem).UserName
    $consoleSid = $null
    if ($console) { try { $consoleSid = (New-Object Security.Principal.NTAccount($console)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
    if ($consoleSid -like 'S-1-5-21-*') {
        # Runner hébergé : runneradmin, un administrateur ; le cas d'un utilisateur standard demande une VM
        $genre = if (@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $consoleSid }).Count) { "session d'administrateur" } else { "session d'utilisateur standard" }
        Verifier "Second démarrage : lecture accordée au compte connecté à la console ($genre, $console), sans écriture" {
            $fin = (Get-Date).AddSeconds(60)
            do {
                $a = @((Droits $script:Donnees).Entrees | Where-Object { $_.Sid -eq $consoleSid -and $_.Autorise })
                if ($a.Count) { break }
                Start-Sleep 2
            } while ((Get-Date) -lt $fin)
            if (-not $a.Count) { return "aucune entrée pour $console ; journal : $(Journal 'protection des donn')" }
            if (@($a | Where-Object { Ecriture $_.Droits }).Count) { return "droit d'écriture : $($a.Droits -join ', ')" }
            $true
        }
    } else {
        NonExecute 'Dossier de données : lecture accordée au compte connecté à la console' "aucun compte utilisateur à la console ($console)"
    }
    # La configuration de l'administrateur posée dans le dossier précréé par le compte standard est écartée avec lui (rien de
    # ce qui était là n'est cru, quel qu'en soit le propriétaire) ; posée de nouveau dans la racine du service, elle est chargée
    Verifier 'Second démarrage : configuration posée avant la première prise en charge mise de côté, jamais chargée (port témoin fermé)' {
        if (-not (Ecarte 'config.json').Count) { return "config.json absent des éléments mis de côté ; journal : $(Journal 'protection des donn')" }
        if (Port-Ouvert $PortTemoin) { return "port $PortTemoin en écoute" }
        $true
    }
    Verifier 'Second démarrage : configuration légitime posée après la prise en charge, chargée au redémarrage (port témoin ouvert)' {
        Poser-EnAdministrateur 'config.json' $ConfigLegitime
        [void](Redemarrer-Service)
        if (-not (Attendre-Port $PortTemoin)) { return "port $PortTemoin fermé ; journal : $(Journal 'API|protection des donn')" }
        $true
    }
    Verifier 'Second démarrage : comptes autorisés piégés écartés et jamais chargés' {
        $r = Piege-Ecarte 'lecteurs.json' $compte.Sid
        if ($r -ne $true) { return "$r ; journal : $(Journal 'protection des donn')" }
        if (@((Droits $script:Donnees).Entrees | Where-Object { $_.Sid -eq $compte.Sid }).Count) { return 'le SID du piège a reçu des droits' }
        $true
    }
    # Dossier « maj » du dossier de données : créé par une recherche de mise à jour (manifeste public du dépôt,
    # installation automatique désactivée par défaut), pour que les essais du compte standard le couvrent
    Verifier 'Dossier maj créé par une recherche de mise à jour' {
        $j = Commande '{"Action":"majVerifier"}' | ConvertFrom-Json
        if (-not $j.Ok) { return "réponse : $($j.Message)" }
        $fin = (Get-Date).AddSeconds(60)
        while ((Get-Date) -lt $fin -and -not (Test-Path (Join-Path $script:Donnees 'maj'))) { Start-Sleep 2 }
        if (-not (Test-Path (Join-Path $script:Donnees 'maj'))) { return 'dossier maj absent' }
        $true
    }
    Verifier 'Second démarrage : droits de chaque élément (données, Program Files)' {
        Controle-Droits $Racines @() $Toleres
    }
    Verifier 'Second démarrage : compte standard refusé (canal, création et écriture partout, maj compris)' {
        Essais-Standard $compte
    }

    # ------------------------------------------------------------ comptes autorisés légitimes
    if ($lecteur) {
        Verifier 'Comptes autorisés légitimes : le second compte reçoit la lecture, sans écriture' {
            Poser-EnAdministrateur 'lecteurs.json' ('[{"Sid":"' + $lecteur.Sid + '","Nom":"d4t_lecteur"}]')
            $d3 = Redemarrer-Service
            $e = Attendre-Etat $d3
            if (-not $e -or -not [string]::IsNullOrEmpty($e.ProtectionDonnees)) { return "protection : $($e.ProtectionDonnees)" }
            $a = @((Droits $script:Donnees).Entrees | Where-Object { $_.Sid -eq $lecteur.Sid -and $_.Autorise })
            if (-not $a.Count) { return "aucune entrée pour le second compte ; journal : $(Journal 'protection des donn')" }
            if (@($a | Where-Object { Ecriture $_.Droits }).Count) { return "droit d'écriture accordé : $($a.Droits -join ', ')" }
            if (@((Droits $script:Donnees).Entrees | Where-Object { $_.Sid -eq $compte.Sid }).Count) { return 'le SID du piège a reçu des droits' }
            $s = En-TantQue $lecteur "try { [void][IO.File]::ReadAllText('$script:Donnees\etat.json'); 'LECTURE=OK' } catch { 'LECTURE=' + `$_.Exception.GetType().Name }"
            if ($s -notmatch 'LECTURE=OK') { return "lecture refusée au second compte : $s" }
            $true
        }
        Verifier 'Comptes autorisés légitimes : second compte refusé (canal, création et écriture partout)' {
            Essais-Standard $lecteur
        }
    } else {
        NonExecute 'Comptes autorisés légitimes' 'second compte indisponible'
    }

    # ------------------------------------------------------------ réparation par un compte standard
    # Une réparation arrêterait puis relancerait le service ; refusée à un compte standard, par Windows et non par la condition
    # AdminUser du paquet, qui ne refuse rien (N-1). Preuve : code de retour d'échec et même processus du service.
    # Témoin d'abord : la même réparation par l'administrateur réussit et relance le service (autre PID) ; sans
    # lui, « même PID » ne prouverait rien.
    Verifier 'Réparation (msiexec /fa) par l''administrateur (témoin) : acceptée (code 0), service relancé (autre PID)' {
        $code = (Produits | Select-Object -First 1).PSChildName
        if (-not $code) { return 'code produit introuvable' }
        $avant = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/fa', $code, '/qn', '/norestart', '/l*v', "`"$(Join-Path $Journaux 'reparation-administrateur.log')`""
        if ($p.ExitCode -ne 0) { return "msiexec a rendu $($p.ExitCode)" }
        if (-not (Attendre-Canal)) { return 'le service ne répond plus après la réparation' }
        $apres = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        if ($apres -eq $avant) { return "service non relancé (PID $avant inchangé) : le témoin ne distingue rien" }
        $true
    }
    Verifier 'Réparation (msiexec /fa) par le compte standard : refusée, service jamais relancé (même PID)' {
        $code = (Produits | Select-Object -First 1).PSChildName
        if (-not $code) { return 'code produit introuvable' }
        $avant = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        $journal = Join-Path $script:Commun 'reparation-standard.log'
        $s = En-TantQue $compte @"
`$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/fa', '$code', '/qn', '/norestart', '/l*v', '"$journal"'
'CODE=' + `$p.ExitCode
"@ -Secondes 300
        if (Test-Path $journal) { Copy-Item $journal (Join-Path $Journaux 'reparation-standard.log') }
        $apres = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        if ($s -notmatch 'CODE=(\d+)') { return "msiexec sans code de retour : $($s -replace "`r?`n", ' ')" }
        if ([int]$Matches[1] -eq 0) { return 'réparation acceptée (code 0)' }
        if ($apres -ne $avant) { return "service relancé (PID $avant → $apres)" }
        if (-not (Attendre-Canal 30)) { return 'le service ne répond plus' }
        $true
    }
} else {
    NonExecute 'Compte standard et pièges' 'compte standard indisponible'
}

# ---------------------------------------------------------------- état des collectes (phase 3.3)
# Témoin retenu : toutes les collectes sont notées (aucune « Inconnue ») ; celles que la VM fournit sont lues
# (Sysmon absent : désactivée, WMI partielle ; listes de domaines désactivées par le réglage par défaut) et leurs règles
# ne sont pas « sans collecte ». Témoin écarté : une liste LOLDrivers vide (posée par l'administrateur, propriétaire
# contrôlé) rend LOLDrivers « Indisponible » et PIL-001 sans collecte. Le journal DNS coupé après le
# démarrage (D4) et un témoin écarté « Indisponible » (journal du pare-feu coupé) viennent avec la PR 3.3c, plus bas ;
# aucun témoin n'exerce les branches « Indisponible » des leurres, de la capture ou de la persistance : les provoquer en
# VM toucherait au fonctionnement du poste de test.
Verifier 'État des collectes : toutes notées, collectes de la VM actives' {
    # Defender, extensions, LOLDrivers (téléchargement : 300 s au plus) puis baseline sont lus par le fil « contrôles »
    # au démarrage : attendus en 7 min au plus
    $fin = (Get-Date).AddSeconds(420)
    do {
        $e = Etat
        $c = @{}
        if ($e -and $e.Collectes) { foreach ($x in $e.Collectes) { $c[$x.Id] = $x } }
        if ($c.Count -and -not @($c.Values | Where-Object { $_.Etat -eq 'Inconnue' }).Count) { break }
        Start-Sleep 3
    } while ((Get-Date) -lt $fin)
    if (-not $c.Count) { return 'etat.json sans Collectes' }
    $vu = ($c.Values | ForEach-Object { "$($_.Id)=$($_.Etat)" }) -join ' '
    $inconnues = @($c.Values | Where-Object { $_.Etat -eq 'Inconnue' } | ForEach-Object { $_.Id })
    if ($inconnues.Count) { return "collecte(s) jamais notée(s) : $($inconnues -join ', ') ; $vu" }
    foreach ($id in 'Connexions', 'Processus', 'JournalDefender', 'EtatDefender', 'JournalSecurite', 'JournalSysteme', 'JournalParefeu', 'JournalDns', 'Sessions',
                    'Persistance', 'Leurres', 'Extensions', 'Peripheriques', 'CaptureTrafic', 'ConfigDns') {
        if (-not $c[$id]) { return "collecte $id absente ; $vu" }
        if ($c[$id].Etat -ne 'Active') { return "collecte $id : $($c[$id].Etat) ($($c[$id].Raison)) ; $vu" }
    }
    $sysmon = [bool](Get-Service Sysmon, Sysmon64 -ErrorAction SilentlyContinue)
    if ($sysmon) {
        if ($c['Sysmon'].Etat -ne 'Active') { return "Sysmon présent mais collecte $($c['Sysmon'].Etat) ; $vu" }
        # Sysmon peut être lisible sans livrer de création : l'audit 4688 et WMI restent à l'écoute
        if ($c['WmiProcessus'].Etat -ne 'Partielle') { return "Sysmon présent, WMI des processus : $($c['WmiProcessus'].Etat) ; $vu" }
        if ("$($c['AuditProcessus'].Raison)" -match 'inutile') { return "audit 4688 coupé par Sysmon : $($c['AuditProcessus'].Raison)" }
    } else {
        if ($c['Sysmon'].Etat -ne 'Desactivee') { return "Sysmon absent mais collecte $($c['Sysmon'].Etat) ; $vu" }
        if ($c['WmiProcessus'].Etat -ne 'Partielle') { return "WMI des processus : $($c['WmiProcessus'].Etat) ; $vu" }
        # Audit des créations de processus (4688) : toujours noté sans Sysmon ; désactivé ou indisponible, la raison dit le repli sur WMI
        $a = $c['AuditProcessus']
        if (-not $a -or $a.Etat -notin 'Active', 'Partielle', 'Desactivee', 'Indisponible') { return "audit des créations de processus : $($a.Etat) ; $vu" }
        if ($a.Etat -in 'Desactivee', 'Indisponible' -and $a.Raison -notmatch 'WMI') { return "audit des créations de processus sans repli dit : $($a.Raison)" }
        if ($a.Etat -in 'Active', 'Partielle' -and $e.SourceProcessus -ne 'Audit 4688') { return "audit $($a.Etat) mais source des processus : $($e.SourceProcessus)" }
    }
    if ($c['Baseline'].Etat -notin 'Active', 'Partielle') { return "baseline : $($c['Baseline'].Etat) ($($c['Baseline'].Raison)) ; $vu" }
    if ($c['ListesDomaines'].Etat -ne 'Desactivee') { return "listes de domaines : $($c['ListesDomaines'].Etat) (attendues désactivées par défaut) ; $vu" }
    $sans = @($e.ReglesSansCollecte)
    foreach ($r in 'DEF-001', 'DEF-010', 'RES-002', 'RES-003', 'SYS-002', 'COR-R1', 'PER-001', 'CHA-001', 'LEU-001', 'EXT-001', 'VIE-001', 'EXP-IDS-001') {
        if ($sans -contains $r) { return "règle $r publiée sans collecte ; sans collecte : $($sans -join ', ')" }
    }
    # Cause publiée (PR 3.3d) : DNS-001, sans collecte par défaut, manque des listes de domaines (coupées par défaut)
    $cause = @($e.CausesSansCollecte | Where-Object { $_.Regle -eq 'DNS-001' }) | Select-Object -First 1
    if ($sans -contains 'DNS-001' -and (-not $cause -or @($cause.Collectes) -notcontains 'ListesDomaines')) { return "cause de DNS-001 absente ou fausse : $(if ($cause) { @($cause.Collectes) -join ', ' } else { 'aucune' })" }
    $deg = @($e.ReglesDegradees)
    # Sans Sysmon : audit des créations de processus (4688) actif, PRC-002 couverte en entier ; sinon WMI seul, dégradée
    # (couverture ATT&CK, lot 1)
    if (-not $sysmon) {
        $auditActif = $c['AuditProcessus'] -and $c['AuditProcessus'].Etat -eq 'Active'
        if ($auditActif -and $deg -contains 'PRC-002') { return "PRC-002 dégradée alors que l'audit des 4688 est actif : $($deg -join ', ')" }
        if (-not $auditActif -and $deg -notcontains 'PRC-002') { return "PRC-002 (WMI seul, audit $($c['AuditProcessus'].Etat)) non dégradée : $($deg -join ', ')" }
    }
    Write-Host "  collectes : $vu"
    Write-Host "  sans collecte : $($sans -join ', ')"
    $true
}

# DNS-002 (phase 7, PR 7.1) : témoin retenu, serveur DNS statique réglé sur la carte de la VM (adresse de documentation,
# RFC 5737), réseau inchangé : alerte en deux relevés au plus ; témoin écarté, retour au DHCP : aucune alerte de plus.
# La carte est remise dans son état d'origine (la VM est de toute façon remise à son instantané après le scénario).
# Toujours compter par @(Alertes-Dns2).Count : la sortie d'une fonction est déroulée, et sous Windows PowerShell 5.1
# une alerte seule (PSCustomObject) n'a pas de .Count ($null, et $null -le 0 est vrai) : la première alerte n'était
# jamais vue (premier passage de #159)
function Alertes-Dns2 {
    @(Get-Content (Join-Path $script:Donnees 'alertes.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object { $_ } |
        Where-Object { $_.Regle -eq 'DNS-002' })
}
Verifier 'DNS-002 : DNS statique réglé sur la carte de la VM, réseau inchangé : alerte ; retour au DHCP : aucune alerte' {
    $carte = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | Select-Object -First 1
    if (-not $carte) { return 'aucune carte physique active' }
    # Sur un runner CI, la carte peut n'avoir aucune configuration DNS IPv4 interrogeable (Get-DnsClientServerAddress
    # jette) : ce scénario (changement de serveur DNS sur la carte) n'a alors pas son prérequis — non exécuté, pas échoué
    try { $null = Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4 -ErrorAction Stop } catch { return "NONEXEC::pas de configuration DNS IPv4 interrogeable sur la carte ($($carte.Name)) : prérequis absent (runner/CI)" }
    $cle = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($carte.InterfaceGuid)"
    $origine = [string](Get-ItemProperty $cle -Name NameServer -ErrorAction SilentlyContinue).NameServer
    $avant = @(Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses
    $n0 = @(Alertes-Dns2).Count
    # Laisse au fil « dns » le temps d'un relevé de référence après les changements précédents
    Start-Sleep 70
    try {
        Set-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -ServerAddresses '192.0.2.53'
        $fin = (Get-Date).AddSeconds(150)
        do { Start-Sleep 5; $n1 = @(Alertes-Dns2).Count } while ($n1 -le $n0 -and (Get-Date) -lt $fin)
        if ($n1 -le $n0) { return "aucune alerte DNS-002 en 150 s (carte $($carte.Name), DNS avant : $($avant -join ', '))" }
        $a = @(Alertes-Dns2) | Select-Object -Last 1
        Write-Host "  alerte : $($a.Raisons)"
        if ($a.Raisons -notmatch '192\.0\.2\.53') { return "alerte sans le nouveau serveur : $($a.Raisons)" }
    } finally {
        if ($origine.Trim()) { Set-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -ServerAddresses ($origine -split '[, ]+' | Where-Object { $_ }) }
        else { Set-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -ResetServerAddresses }
    }
    if ($origine.Trim()) { Write-Host "  témoin écarté non applicable : DNS statique d'origine ($origine), sa remise est un changement statique" ; return $true }
    Start-Sleep 140
    $n2 = @(Alertes-Dns2).Count
    if ($n2 -ne $n1) { return "retour au DHCP : $($n2 - $n1) alerte(s) DNS-002 de plus" }
    $true
}

# Filtrage (phase 7, PR 7.2) : moteur sans effet réseau. Liste synthétique (domaines .test, RFC 2606) posée comme copie
# récente d'EasyPrivacy (rien n'est retéléchargé avant 12 h), catégorie « publicite » activée : liste chargée et
# comptée (formats, exception, règles écartées, domaine protégé ignoré) ; autorisations par le canal ; aucune carte
# modifiée, aucune écoute sur le port 53. Configuration d'origine remise ensuite
Verifier 'Filtrage (7.2) : liste synthétique chargée et comptée, autorisations par le canal, aucun effet réseau' {
    $fConfig = Join-Path $script:Donnees 'config.json'
    $configAvant = if (Test-Path $fConfig) { Get-Content $fConfig -Raw -Encoding UTF8 } else { $null }
    $cartes = { (Get-DnsClientServerAddress | Sort-Object InterfaceIndex, AddressFamily | ForEach-Object { "$($_.InterfaceIndex)/$($_.AddressFamily)=$($_.ServerAddresses -join ',')" }) -join ' ; ' }
    $dnsAvant = & $cartes
    try {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Donnees 'filtrage')
        Poser-EnAdministrateur 'filtrage\EasyPrivacy.txt' "! liste de test`n||pisteur.test^`n0.0.0.0 pub.test`n@@||ok.pisteur.test^`n||regle.test^`$third-party`n##.encart`n||windowsupdate.com^`n"
        $o = if ($configAvant) { $configAvant | ConvertFrom-Json } else { [pscustomobject]@{} }
        $o | Add-Member -Force -NotePropertyName Filtrage -NotePropertyValue ([pscustomobject]@{ Categories = @('publicite'); Autorises = @() })
        [IO.File]::WriteAllText($fConfig, ($o | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
        icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        $null = Redemarrer-Service
        $attendu = 'EasyPrivacy : 2 domaine(s), 1 exception(s), 2 règle(s) écartée(s), 1 domaine(s) protégé(s) ignoré(s)'
        $fin = (Get-Date).AddSeconds(240)
        do { Start-Sleep 5; $l = Journal 'filtrage : catégories actives' 1 } while ($l -notlike "*$attendu*" -and (Get-Date) -lt $fin)
        if ($l -notlike "*$attendu*") { return "bilan attendu absent en 240 s : « $l » ; $(Journal 'filtrage' 3)" }
        Write-Host "  $l"
        $r = Commande '{"Action":"filtrageAutoriser","NomDns":"Ok.Pisteur.Test."}' | ConvertFrom-Json
        if (-not $r.Ok) { return "autorisation refusée : $($r.Message)" }
        $c = Get-Content $fConfig -Raw -Encoding UTF8 | ConvertFrom-Json
        if (@($c.Filtrage.Autorises) -notcontains 'ok.pisteur.test') { return "autorisation absente de config.json : $($c.Filtrage | ConvertTo-Json -Compress)" }
        $r = Commande '{"Action":"filtrageAutoriser","NomDns":"test"}' | ConvertFrom-Json
        if ($r.Ok) { return 'domaine de premier niveau seul accepté' }
        $r = Commande '{"Action":"filtrageRetirer","NomDns":"ok.pisteur.test"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "retrait refusé : $($r.Message)" }
        $r = Commande '{"Action":"filtrageRetirer","NomDns":"ok.pisteur.test"}' | ConvertFrom-Json
        if ($r.Ok) { return 'retrait d''un domaine absent accepté' }
        $c = Get-Content $fConfig -Raw -Encoding UTF8 | ConvertFrom-Json
        if (@($c.Filtrage.Autorises).Count -ne 0 -or @($c.Filtrage.Categories) -notcontains 'publicite') { return "config.json après retrait : $($c.Filtrage | ConvertTo-Json -Compress)" }
        $dnsApres = & $cartes
        if ($dnsApres -ne $dnsAvant) { return "serveurs DNS des cartes modifiés : $dnsAvant → $dnsApres" }
        $svc = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        $ecoute = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $svc) +
            @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $svc)
        if ($ecoute.Count) { return 'le service écoute sur le port 53' }
        $true
    } finally {
        if ($null -ne $configAvant) {
            [IO.File]::WriteAllText($fConfig, $configAvant, (New-Object Text.UTF8Encoding $false))
            icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        } else { Remove-Item $fConfig -Force -ErrorAction SilentlyContinue }
        Remove-Item (Join-Path $script:Donnees 'filtrage') -Recurse -Force -ErrorAction SilentlyContinue
        $null = Redemarrer-Service
    }
}

# Résolveur local (phase 7, PR 7.3) : essai lancé par un administrateur (filtrageEssai), sur la boucle locale seulement,
# non branché sur les cartes. Même liste synthétique que le cas 7.2. Bloqué (A, AAAA, TCP, autre type vide), nom spécial
# de Firefox (NXDOMAIN), relayé (réponse de l'amont, jamais 0.0.0.0) ; écoutes du service sur le port 53 : 127.0.0.1 et
# ::1 seulement, aucune après l'arrêt ; cartes inchangées
Verifier 'Résolveur local (7.3) : essai sur la boucle locale ; bloqué, relayé, nom spécial de Firefox ; aucune écoute hors de la boucle locale ; cartes inchangées' {
    $fConfig = Join-Path $script:Donnees 'config.json'
    $configAvant = if (Test-Path $fConfig) { Get-Content $fConfig -Raw -Encoding UTF8 } else { $null }
    $cartes = { (Get-DnsClientServerAddress | Sort-Object InterfaceIndex, AddressFamily | ForEach-Object { "$($_.InterfaceIndex)/$($_.AddressFamily)=$($_.ServerAddresses -join ',')" }) -join ' ; ' }
    $ecoutes = {
        $svc = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        @(@(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $svc) +
            @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $svc) | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
    }
    $nomInexistant = { param($e) [string]$e.FullyQualifiedErrorId -like 'DNS_ERROR_RCODE_NAME_ERROR*' }
    $dnsAvant = & $cartes
    try {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Donnees 'filtrage')
        Poser-EnAdministrateur 'filtrage\EasyPrivacy.txt' "! liste de test`n||pisteur.test^`n0.0.0.0 pub.test`n@@||ok.pisteur.test^`n"
        $o = if ($configAvant) { $configAvant | ConvertFrom-Json } else { [pscustomobject]@{} }
        $o | Add-Member -Force -NotePropertyName Filtrage -NotePropertyValue ([pscustomobject]@{ Categories = @('publicite'); Autorises = @() })
        [IO.File]::WriteAllText($fConfig, ($o | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
        icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        $null = Redemarrer-Service
        $fin = (Get-Date).AddSeconds(240)
        do { Start-Sleep 5; $l = Journal 'filtrage : catégories actives' 1 } while ($l -notlike '*EasyPrivacy : 2 domaine(s)*' -and (Get-Date) -lt $fin)
        if ($l -notlike '*EasyPrivacy : 2 domaine(s)*') { return "liste synthétique non chargée en 240 s : « $l »" }
        if (@(& $ecoutes).Count) { return "écoute sur le port 53 avant l'essai : $((& $ecoutes) -join ', ')" }
        $r = Commande '{"Action":"filtrageEssai","Valeur":"on"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "essai refusé : $($r.Message)" }
        Write-Host "  $($r.Message)"
        Start-Sleep 2
        $adresses = @(& $ecoutes)
        if ($adresses.Count -ne 2 -or @($adresses | Where-Object { $_ -notin '127.0.0.1', '::1' }).Count) { return "écoutes du service sur le port 53 pendant l'essai : $($adresses -join ', ')" }
        # Liaison exclusive (audit de #161, S161-02) : aucun second socket sur le port 53 de la boucle locale
        foreach ($ip in [Net.IPAddress]::Loopback, [Net.IPAddress]::IPv6Loopback) {
            $u = $null
            try { $u = New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint $ip, 53); return "second socket lié à ${ip}:53 pendant l'essai" }
            catch { } finally { if ($u) { $u.Close() } }
        }
        $a = @(Resolve-DnsName pisteur.test -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
        if ($a.Count -ne 1 -or $a[0].IPAddress -ne '0.0.0.0') { return "A de pisteur.test : $($a | ForEach-Object IPAddress)" }
        $a6 = @(Resolve-DnsName x.pisteur.test -Type AAAA -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'AAAA' })
        if ($a6.Count -ne 1 -or $a6[0].IPAddress -ne '::') { return "AAAA de x.pisteur.test : $($a6 | ForEach-Object IPAddress)" }
        $t = @(Resolve-DnsName pub.test -Type A -Server 127.0.0.1 -DnsOnly -TcpOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
        if ($t.Count -ne 1 -or $t[0].IPAddress -ne '0.0.0.0') { return "A de pub.test en TCP : $($t | ForEach-Object IPAddress)" }
        $txt = @(Resolve-DnsName pisteur.test -Type TXT -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'TXT' })
        if ($txt.Count) { return "autre type (TXT) : réponse non vide" }
        try { $null = Resolve-DnsName use-application-dns.net -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction Stop; return 'nom spécial de Firefox résolu, NXDOMAIN attendu' }
        catch { if (-not (& $nomInexistant $_)) { return "nom spécial de Firefox : $($_.FullyQualifiedErrorId)" } }
        # Relayé : l'amont répond (adresses, ou nom inexistant pour un nom en .test) ; jamais 0.0.0.0, jamais un délai dépassé
        foreach ($nom in 'ok.pisteur.test', 'www.msftconnecttest.com') {
            try {
                $rep = @(Resolve-DnsName $nom -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
                if (@($rep | Where-Object IPAddress -eq '0.0.0.0').Count) { return "$nom bloqué au lieu d'être relayé" }
                Write-Host "  relayé : $nom → $(($rep | ForEach-Object IPAddress) -join ', ')"
            } catch {
                if (-not (& $nomInexistant $_)) { return "$nom non relayé : $($_.FullyQualifiedErrorId)" }
                Write-Host "  relayé : $nom → nom inexistant (réponse de l'amont)"
            }
        }
        $r = Commande '{"Action":"filtrageEssai","Valeur":"off"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "arrêt refusé : $($r.Message)" }
        $fin = (Get-Date).AddSeconds(10)
        while (@(& $ecoutes).Count -and (Get-Date) -lt $fin) { Start-Sleep 1 }
        if (@(& $ecoutes).Count) { return "écoute sur le port 53 après l'arrêt : $((& $ecoutes) -join ', ')" }
        $dnsApres = & $cartes
        if ($dnsApres -ne $dnsAvant) { return "serveurs DNS des cartes modifiés : $dnsAvant → $dnsApres" }
        $fin = (Get-Date).AddSeconds(10)
        do { $l = Journal 'résolveur local : essai terminé' 1; if ($l -notmatch 'essai terminé') { Start-Sleep 1 } } while ($l -notmatch 'essai terminé' -and (Get-Date) -lt $fin)
        if ($l -notmatch '(\d+) requête\(s\) bloquée\(s\)' -or [int]$Matches[1] -lt 4) { return "bilan de l'essai : « $l »" }
        Write-Host "  $l"
        $true
    } finally {
        try { $null = Commande '{"Action":"filtrageEssai","Valeur":"off"}' } catch { }
        if ($null -ne $configAvant) {
            [IO.File]::WriteAllText($fConfig, $configAvant, (New-Object Text.UTF8Encoding $false))
            icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        } else { Remove-Item $fConfig -Force -ErrorAction SilentlyContinue }
        Remove-Item (Join-Path $script:Donnees 'filtrage') -Recurse -Force -ErrorAction SilentlyContinue
        $null = Redemarrer-Service
    }
}

# Activation du filtrage (phase 7, PR 7.4) : commande « filtrage on » ; cartes physiques réglées sur 127.0.0.1 puis
# leurs serveurs d'origine (secours) ; résolution du poste filtrée (nom bloqué : 0.0.0.0, nom relayé : réponse de
# l'amont) ; redémarrage du service : cartes rendues à l'arrêt puis réglées de nouveau ; « filtrage off » : cartes
# remises à l'identique (DHCP redevient DHCP), plus d'écoute sur le port 53. Configuration d'origine remise ensuite
Verifier 'Filtrage activé (7.4) : cartes sur le résolveur local avec secours, résolution filtrée, reprise après redémarrage, désactivation à l''identique' {
    $fConfig = Join-Path $script:Donnees 'config.json'
    $configAvant = if (Test-Path $fConfig) { Get-Content $fConfig -Raw -Encoding UTF8 } else { $null }
    $carte = Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | Select-Object -First 1
    if (-not $carte) { return 'aucune carte physique active' }
    # Même prérequis que DNS-002 : sans configuration DNS interrogeable sur la carte (runner/CI), non exécuté
    try { $null = Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4 -ErrorAction Stop } catch { return "NONEXEC::pas de configuration DNS IPv4 interrogeable sur la carte ($($carte.Name)) : prérequis absent (runner/CI)" }
    $etat = {
        $c4 = (Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses -join ','
        $c6 = (Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv6).ServerAddresses -join ','
        $n4 = [string](Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($carte.InterfaceGuid)" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        "v4=$c4 | v6=$c6 | NameServer=$n4"
    }
    $ecoutes = {
        $svc = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
        @(@(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $svc) | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
    }
    $avant = & $etat
    $origine4 = @((Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses)
    try {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $script:Donnees 'filtrage')
        Poser-EnAdministrateur 'filtrage\EasyPrivacy.txt' "! liste de test`n||pisteur.test^`n0.0.0.0 pub.test`n"
        $o = if ($configAvant) { $configAvant | ConvertFrom-Json } else { [pscustomobject]@{} }
        $o | Add-Member -Force -NotePropertyName Filtrage -NotePropertyValue ([pscustomobject]@{ Categories = @('publicite'); Autorises = @() })
        [IO.File]::WriteAllText($fConfig, ($o | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
        icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        $null = Redemarrer-Service
        $fin = (Get-Date).AddSeconds(240)
        do { Start-Sleep 5; $l = Journal 'filtrage : catégories actives' 1 } while ($l -notlike '*EasyPrivacy : 2 domaine(s)*' -and (Get-Date) -lt $fin)
        if ($l -notlike '*EasyPrivacy : 2 domaine(s)*') { return "liste synthétique non chargée en 240 s : « $l »" }
        $r = Commande '{"Action":"filtrage","Valeur":"on"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "activation refusée : $($r.Message)" }
        Write-Host "  $($r.Message)"
        $actif4 = @((Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses)
        $actif6 = @((Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv6).ServerAddresses)
        if ($actif4[0] -ne '127.0.0.1' -or @($origine4 | Where-Object { $_ -notin $actif4 }).Count) { return "IPv4 après activation : $($actif4 -join ',') (origine : $($origine4 -join ','))" }
        if ($actif6[0] -ne '::1') { return "IPv6 après activation : $($actif6 -join ',')" }
        Clear-DnsClientCache
        $a = @(Resolve-DnsName pisteur.test -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
        if ($a.Count -ne 1 -or $a[0].IPAddress -ne '0.0.0.0') { return "résolution du poste, pisteur.test : $($a | ForEach-Object IPAddress)" }
        try {
            $rep = @(Resolve-DnsName www.msftconnecttest.com -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
            if (@($rep | Where-Object IPAddress -eq '0.0.0.0').Count) { return 'nom protégé bloqué' }
        } catch { if ([string]$_.FullyQualifiedErrorId -notlike 'DNS_ERROR_RCODE_NAME_ERROR*') { return "nom protégé non relayé : $($_.FullyQualifiedErrorId)" } }
        # État publié (PR 7.5a) : « actif », nom bloqué dans les derniers blocages, jamais dans etat.json
        $fEtat = Join-Path $script:Donnees 'filtrage-etat.json'
        $fin = (Get-Date).AddSeconds(40)
        do { Start-Sleep 3; $ef = Get-Content $fEtat -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json } while (-not (@($ef.Derniers) | Where-Object Nom -eq 'pisteur.test') -and (Get-Date) -lt $fin)
        if ($ef.Etat -ne 'actif') { return "filtrage-etat.json : état « $($ef.Etat) »" }
        if (-not (@($ef.Derniers) | Where-Object Nom -eq 'pisteur.test')) { return "pisteur.test absent des derniers blocages : $(@($ef.Derniers).Nom -join ', ')" }
        if ((Get-Content (Join-Path $script:Donnees 'etat.json') -Raw -Encoding UTF8) -match 'pisteur\.test') { return 'nom bloqué présent dans etat.json' }
        # Catégories coupées : plus rien n'est bloqué, sans relancer le résolveur ; remises ensuite
        $r = Commande '{"Action":"filtrageCategories","Valeur":""}' | ConvertFrom-Json
        if (-not $r.Ok) { return "catégories refusées : $($r.Message)" }
        Clear-DnsClientCache
        $sans = @(Resolve-DnsName pub.test -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq '0.0.0.0' })
        if ($sans.Count) { return 'pub.test encore bloqué sans catégorie active' }
        $r = Commande '{"Action":"filtrageCategories","Valeur":"publicite"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "catégories refusées : $($r.Message)" }
        Clear-DnsClientCache
        $fin = (Get-Date).AddSeconds(30)
        do { Start-Sleep 2; $avec = @(Resolve-DnsName pub.test -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq '0.0.0.0' }); Clear-DnsClientCache } while (-not $avec.Count -and (Get-Date) -lt $fin)
        if (-not $avec.Count) { return 'pub.test non bloqué après remise de la catégorie' }
        # Résolveur tiers (PR 7.6) : contrôle de configuration (sans dépendre d'Internet, déclaré) : Quad9 choisi puis
        # retiré ; état publié et amonts du résolveur suivent, sans relance
        $r = Commande '{"Action":"filtrageAmont","Valeur":"quad9"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "Quad9 refusé : $($r.Message)" }
        $fin = (Get-Date).AddSeconds(30)
        do { Start-Sleep 3; $ef = Get-Content $fEtat -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json } while ($ef.AmontChoisi -ne 'quad9' -and (Get-Date) -lt $fin)
        if ($ef.AmontChoisi -ne 'quad9' -or (-not (@($ef.Amonts) -contains '9.9.9.9') -and -not $ef.RepliTiers)) { return "Quad9 non appliqué : amont « $($ef.AmontChoisi) », amonts $(@($ef.Amonts) -join ', ')" }
        Write-Host "  Quad9 choisi : amonts $(@($ef.Amonts) -join ', ') ; repli : $($ef.RepliTiers)"
        $r = Commande '{"Action":"filtrageAmont","Valeur":"reseau"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "retour au réseau refusé : $($r.Message)" }
        $fin = (Get-Date).AddSeconds(30)
        do { Start-Sleep 3; $ef = Get-Content $fEtat -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json } while (($ef.AmontChoisi -or @($ef.Amonts) -contains '9.9.9.9') -and (Get-Date) -lt $fin)
        if ($ef.AmontChoisi -or @($ef.Amonts) -contains '9.9.9.9') { return "retour au réseau non appliqué : amont « $($ef.AmontChoisi) », amonts $(@($ef.Amonts) -join ', ')" }
        # Redémarrage : cartes rendues à l'arrêt, réglées de nouveau au démarrage
        Stop-Service deR4Tizer -Force
        $arrete4 = @((Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses)
        if ($arrete4 -contains '127.0.0.1') { return "service arrêté, carte encore sur 127.0.0.1 : $($arrete4 -join ',')" }
        Start-Service deR4Tizer
        if (-not (Attendre-Canal)) { return 'le service ne répond plus après le redémarrage' }
        $fin = (Get-Date).AddSeconds(30)
        do { Start-Sleep 2; $repris4 = @((Get-DnsClientServerAddress -InterfaceIndex $carte.ifIndex -AddressFamily IPv4).ServerAddresses) } while ($repris4[0] -ne '127.0.0.1' -and (Get-Date) -lt $fin)
        if ($repris4[0] -ne '127.0.0.1') { return "filtrage non repris au démarrage : $($repris4 -join ',') ; $(Journal 'filtrage' 3)" }
        $r = Commande '{"Action":"filtrage","Valeur":"off"}' | ConvertFrom-Json
        if (-not $r.Ok) { return "désactivation refusée : $($r.Message)" }
        $apres = & $etat
        if ($apres -ne $avant) { return "cartes après désactivation : $apres (avant : $avant)" }
        $fin = (Get-Date).AddSeconds(10)
        while (@(& $ecoutes).Count -and (Get-Date) -lt $fin) { Start-Sleep 1 }
        if (@(& $ecoutes).Count) { return "écoute sur le port 53 après la désactivation : $((& $ecoutes) -join ', ')" }
        if (Test-Path (Join-Path $script:Donnees 'filtrage-origine.json')) { return 'filtrage-origine.json resté après la désactivation' }
        $true
    } finally {
        try { $null = Commande '{"Action":"filtrage","Valeur":"off"}' } catch { }
        if ($null -ne $configAvant) {
            [IO.File]::WriteAllText($fConfig, $configAvant, (New-Object Text.UTF8Encoding $false))
            icacls $fConfig /setowner '*S-1-5-32-544' /Q | Out-Null
        } else { Remove-Item $fConfig -Force -ErrorAction SilentlyContinue }
        Remove-Item (Join-Path $script:Donnees 'filtrage') -Recurse -Force -ErrorAction SilentlyContinue
        $null = Redemarrer-Service
    }
}

Verifier 'État des collectes : liste LOLDrivers vide publiée indisponible, PIL-001 sans collecte' {
    # Récente : le service ne la retélécharge pas ; lue au premier tour du fil « contrôles »
    New-Item -ItemType Directory -Force (Join-Path $script:Donnees 'menaces') | Out-Null
    Poser-EnAdministrateur 'menaces\loldrivers.json' '[]'
    $d = Redemarrer-Service
    $fin = (Get-Date).AddSeconds(180)
    do {
        $e = Attendre-Etat $d 60
        $l = if ($e) { @($e.Collectes | Where-Object { $_.Id -eq 'Loldrivers' }) | Select-Object -First 1 }
        if ($l -and $l.Etat -ne 'Inconnue') { break }
        Start-Sleep 3
    } while ((Get-Date) -lt $fin)
    if (-not $l) { return 'collecte Loldrivers absente' }
    if ($l.Etat -ne 'Indisponible') { return "LOLDrivers : $($l.Etat) ($($l.Raison))" }
    if (@($e.ReglesSansCollecte) -notcontains 'PIL-001') { return "PIL-001 absente des règles sans collecte : $(@($e.ReglesSansCollecte) -join ', ')" }
    Write-Host "  LOLDrivers : $($l.Etat) ($($l.Raison))"
    # Liste vide retirée : les contrôles suivants retrouvent une liste téléchargée au prochain démarrage
    Remove-Item (Join-Path $script:Donnees 'menaces\loldrivers.json') -Force -ErrorAction SilentlyContinue
    $true
}

# Phase 3.3c, décision D4 : le journal DNS-Client coupé après le démarrage est réactivé par le service (il le lit à
# chaque tour de 2 s), avec une ligne dans journal.txt
Verifier 'Journal DNS coupé après le démarrage : réactivé par le service, ligne de journal (D4)' {
    $dns = 'Microsoft-Windows-DNS-Client/Operational'
    # Au premier tour après un démarrage, le service applique le profil « journalisation » s'il le voit non conforme, ce qui
    # réactiverait aussi ce journal, sans la ligne attendue ici (échecs du 2026-10-31 : cause probable, d'après le code, non
    # mesurée). Attente de la fin de ce tour : baseline.json écrit depuis le démarrage du service
    $demarrage = (Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId).StartTime
    $baseline = Join-Path $script:Donnees 'baseline.json'
    $fin = (Get-Date).AddSeconds(180)
    while (((-not (Test-Path $baseline)) -or (Get-Item $baseline).LastWriteTime -lt $demarrage) -and (Get-Date) -lt $fin) { Start-Sleep 2 }
    wevtutil sl $dns /e:false
    # La coupure doit être constatée : sinon « réactivé » ne prouverait rien. La relecture peut tomber après la réactivation
    # (tour de 2 s) : la ligne de journal le dira plus bas
    $coupe = [bool]((wevtutil gl $dns) -match 'enabled:\s*false')
    $fin = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep 2
        $actif = [bool]((wevtutil gl $dns) -match 'enabled:\s*true')
    } while (-not $actif -and (Get-Date) -lt $fin)
    if (-not $actif) {
        wevtutil sl $dns /e:true
        Copy-Item (Join-Path $script:Donnees 'journal.txt') (Join-Path $Journaux 'journal-apres-d4.txt') -Force -ErrorAction SilentlyContinue
        return "journal DNS non réactivé en 60 s ; journal : $(Journal 'DNS-Client')"
    }
    # Le service écrit la ligne juste après wevtutil : 15 s pour l'écrire (échec du 2026-10-31 : lue une seule fois, vide)
    $fin = (Get-Date).AddSeconds(15)
    do {
        $l = Journal 'DNS-Client/Operational désactivé'
        if ($l -match 'réactivé') { break }
        Start-Sleep 1
    } while ((Get-Date) -lt $fin)
    if ($l -notmatch 'réactivé') { Copy-Item (Join-Path $script:Donnees 'journal.txt') (Join-Path $Journaux 'journal-apres-d4.txt') -Force -ErrorAction SilentlyContinue; return "réactivé sans ligne de journal en 15 s : « $l » ; coupure constatée : $coupe ; baseline : $(Journal 'baseline' 3) ; journal : $(Journal 'DNS' 4)" }
    # Trace du contrôle, réussi ou non (cause des échecs du 2026-10-31 : probable, non mesurée)
    Write-Host "  coupure constatée : $coupe ; baseline : $(Journal 'baseline' 3)"
    Copy-Item (Join-Path $script:Donnees 'journal.txt') (Join-Path $Journaux 'journal-apres-d4.txt') -Force -ErrorAction SilentlyContinue
    $true
}

# Phase 3.3c, témoin écarté d'une branche « Indisponible » (relecture de la PR 3.3b, D7) : le journal du pare-feu coupé
# n'est pas réactivé (D4 ne vise que le DNS) ; la collecte passe « Indisponible » et SYS-002 sans collecte, puis
# redevient « Active » une fois le journal rallumé par le script
Verifier 'Journal du pare-feu coupé : collecte indisponible, SYS-002 sans collecte, puis de nouveau active' {
    $pf = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
    $etat = {
        param($Attendu)
        $fin = (Get-Date).AddSeconds(90)
        do {
            Start-Sleep 3
            $e = Etat
            $j = if ($e) { @($e.Collectes | Where-Object { $_.Id -eq 'JournalParefeu' }) | Select-Object -First 1 }
        } while ((-not $j -or $j.Etat -ne $Attendu) -and (Get-Date) -lt $fin)
        @{ E = $e; J = $j }
    }
    wevtutil sl $pf /e:false
    try {
        $r = & $etat 'Indisponible'; $e = $r.E; $j = $r.J
        if (-not $j -or $j.Etat -ne 'Indisponible') { return "journal du pare-feu coupé, collecte : $($j.Etat) ($($j.Raison))" }
        if (@($e.ReglesSansCollecte) -notcontains 'SYS-002') { return "SYS-002 absente des règles sans collecte : $(@($e.ReglesSansCollecte) -join ', ')" }
        Write-Host "  pare-feu coupé : $($j.Etat) ($($j.Raison))"
    } finally {
        wevtutil sl $pf /e:true
    }
    $r = & $etat 'Active'; $j = $r.J
    if (-not $j -or $j.Etat -ne 'Active') { return "journal du pare-feu rallumé, collecte : $($j.Etat) ($($j.Raison))" }
    $true
}

# ---------------------------------------------------------------- phase 4, PR 4.4a : santé des collectes
# Le fil « sante » (toutes les 30 s) écrit chaque changement d'état d'une collecte dans le SIEM (Source « sante ») : le
# journal du pare-feu est coupé jusqu'à l'événement « Indisponible », puis rallumé jusqu'à l'événement « Active ». Aucun
# constat SAN-* avant 30 min (la coupure dure moins), et Defender pleinement actif ne lève pas SAN-003
Verifier 'Santé : coupure du journal du pare-feu historisée dans le SIEM, aucun constat SAN' {
    $pf = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
    $siem = Join-Path $script:Donnees 'siem'
    # Seulement les événements de ce contrôle : la coupure précédente a pu en écrire
    $debut = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $sante = {
        param($Vers)
        $fin = (Get-Date).AddSeconds(120)
        do {
            Start-Sleep 3
            $l = @(Get-ChildItem $siem -Filter 'evenements-*.ndjson' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Encoding UTF8 } |
                Where-Object { $_ -match '"Source":"sante"' -and $_ -match '"Destination":"JournalParefeu"' -and $_ -match '"HeureUtc":"([^"]*)"' -and $Matches[1] -ge $debut } |
                ForEach-Object { $_ | ConvertFrom-Json } |
                Where-Object { $_.Message -match "→ $Vers" })
        } while (-not $l.Count -and (Get-Date) -lt $fin)
        $l | Select-Object -Last 1
    }
    wevtutil sl $pf /e:false
    try {
        $coupe = & $sante 'Indisponible'
        if (-not $coupe) { return 'aucun événement « sante » JournalParefeu → Indisponible en 120 s' }
        if ($coupe.Type -ne 'collecte' -or $coupe.Niveau -ne 'Alerte') { return "événement inattendu : $($coupe.Type) / $($coupe.Niveau) / $($coupe.Message)" }
        Write-Host "  SIEM : $($coupe.Message)"
    } finally {
        wevtutil sl $pf /e:true
    }
    $retour = & $sante 'Active'
    if (-not $retour) { return 'aucun événement « sante » JournalParefeu → Active en 120 s après le rallumage' }
    Write-Host "  SIEM : $($retour.Message)"
    $alertes = Join-Path $script:Donnees 'alertes.json'
    $san = @(if (Test-Path $alertes) { (Get-Content $alertes -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { "$($_.Regle)" -like 'SAN-*' } })
    if ($san.Count) { return "constat(s) SAN inattendu(s) : $(($san | ForEach-Object { "$($_.Regle) $($_.Destination)" }) -join ', ')" }
    $true
}

# ---------------------------------------------------------------- phase 4, PR 4.4b : santé de la remontée
# Remontée non configurée en VM : notifications.json publie les champs de la 4.4b sans échec ni attente, et aucun
# constat SAN-004 n'est levé. Le chemin d'échec (file de reprise, SAN-004 après une heure) est couvert par les tests
# unitaires seulement
Verifier 'Remontée non configurée : notifications.json sans échec ni attente, aucun SAN-004' {
    $f = Join-Path $script:Donnees 'notifications.json'
    if (-not (Test-Path $f)) { return 'notifications.json absent' }
    $brut = Get-Content $f -Raw -Encoding UTF8
    foreach ($champ in 'EchecDepuis', 'EnAttente', 'Abandonnees', 'DernierBattement') {
        if ($brut -notmatch "`"$champ`"") { return "champ $champ absent de notifications.json" }
    }
    $n = $brut | ConvertFrom-Json
    if ("$($n.EchecDepuis)" -ne '' -or $n.EnAttente -ne 0) { return "échec ou attente sans remontée : EchecDepuis « $($n.EchecDepuis) », EnAttente $($n.EnAttente)" }
    $alertes = Join-Path $script:Donnees 'alertes.json'
    $san = @(if (Test-Path $alertes) { (Get-Content $alertes -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { "$($_.Regle)" -eq 'SAN-004' } })
    if ($san.Count) { return "SAN-004 levé sans remontée configurée" }
    $true
}

# ---------------------------------------------------------------- phase 4, PR 4.5b : relance de l'interface
# Tâche posée par le MSI (D4-1, option C) : lancée par Windows sous l'identité de l'utilisateur, jamais par le service
$tacheRelance = 'deR4Tizer Relance interface'
Verifier 'Relance : tâche posée, groupe Utilisateurs, sans élévation, chemin installé' {
    $x = schtasks /Query /TN $tacheRelance /XML 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { return "tâche absente : $x" }
    $t = [xml]$x
    $p = $t.Task.Principals.Principal
    if ($p.GroupId -ne 'S-1-5-32-545') { return "principal : groupe « $($p.GroupId) », compte « $($p.UserId) »" }
    # Windows omet LeastPrivilege, valeur par défaut, à la relecture
    if ($p.RunLevel -eq 'HighestAvailable') { return "niveau : $($p.RunLevel)" }
    $attendu = Join-Path $script:Programme 'deR4Tizer.exe'
    if ($t.Task.Actions.Exec.Command -ne $attendu) { return "commande : $($t.Task.Actions.Exec.Command), attendu $attendu" }
    if ($t.Task.Actions.Exec.Arguments -ne '--cache --relance') { return "arguments : $($t.Task.Actions.Exec.Arguments)" }
    $true
}
Verifier 'Relance : tâche non modifiable par un compte standard' {
    $f = Join-Path $env:SystemRoot "System32\Tasks\$tacheRelance"
    $ecriture = 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership'
    $mauvais = @((Get-Acl -LiteralPath $f).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.FileSystemRights)" -match $ecriture -and
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544' })
    if ($mauvais.Count) { return "droits d'écriture : $(($mauvais | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" }) -join ', ')" }
    foreach ($essai in "/Change /TN '$tacheRelance' /DISABLE", "/Delete /F /TN '$tacheRelance'", "/Run /TN '$tacheRelance'") {
        $s = En-TantQue $script:compte "schtasks $essai 2>&1 | Out-Null; `$LASTEXITCODE"
        if ("$s".Trim() -eq '0') { return "le compte standard a pu faire : schtasks $essai" }
    }
    $etat = [xml](schtasks /Query /TN $tacheRelance /XML | Out-String)
    if ($etat.Task.Settings.Enabled -eq 'false') { return 'tâche désactivée par le compte standard' }
    $true
}
function Interfaces-EnSession {
    $chemin = Join-Path $script:Programme 'deR4Tizer.exe'
    @(Get-CimInstance Win32_Process -Filter "Name='deR4Tizer.exe'" | Where-Object { $_.ExecutablePath -eq $chemin -and $_.SessionId -gt 0 })
}
# Élévation du jeton d'un processus (TokenElevation) : 1 élevé, 0 non élevé, -1 illisible (U8 : l'interface ne doit
# jamais tourner élevée dans une session, elle vient de la tâche de relance)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class D4tJeton
{
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acces, bool heriter, int pid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr processus, uint acces, out IntPtr jeton);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr jeton, int classe, out int valeur, int longueur, out int requis);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    public static int Eleve(int pid)
    {
        IntPtr p = OpenProcess(0x1000, false, pid);
        if (p == IntPtr.Zero) return -1;
        try
        {
            IntPtr t;
            if (!OpenProcessToken(p, 0x0008, out t)) return -1;
            try { int v, r; return GetTokenInformation(t, 20, out v, 4, out r) ? (v != 0 ? 1 : 0) : -1; }
            finally { CloseHandle(t); }
        }
        finally { CloseHandle(p); }
    }
    // Type d'élévation du jeton (TokenElevationType, classe 18) : 1 Default (pas de jeton filtré), 2 Full, 3 Limited, -1 illisible
    public static int TypeElevation(int pid)
    {
        IntPtr p = OpenProcess(0x1000, false, pid);
        if (p == IntPtr.Zero) return -1;
        try
        {
            IntPtr t;
            if (!OpenProcessToken(p, 0x0008, out t)) return -1;
            try { int v, r; return GetTokenInformation(t, 18, out v, 4, out r) ? v : -1; }
            finally { CloseHandle(t); }
        }
        finally { CloseHandle(p); }
    }
}
'@
function Attendre-Interface([int]$Secondes = 360) {
    $fin = (Get-Date).AddSeconds($Secondes)
    do {
        $i = @(Interfaces-EnSession)
        if ($i.Count) { return $i }
        Start-Sleep 5
    } while ((Get-Date) -lt $fin)
    @()
}
if ((Get-CimInstance Win32_ComputerSystem).UserName) {
    Verifier 'Relance : interface lancée dans la session ouverte (5 min au plus), sans invite' {
        $i = @(Attendre-Interface)
        if (-not $i.Count) { return "aucune interface en session après 6 min ; tâche : $(schtasks /Query /TN $tacheRelance /FO LIST /V 2>&1 | Select-String 'Last Result|Dernier résultat' | Out-String)" }
        $proprietaire = (Invoke-CimMethod -InputObject $i[0] -MethodName GetOwner).User
        Write-Host "  interface : pid $($i[0].ProcessId), session $($i[0].SessionId), compte $proprietaire"
        if ($proprietaire -eq 'SYSTEM') { return 'interface lancée en SYSTEM' }
        $true
    }
    Verifier 'Relance : interface venue de la tâche ou de la clé Run (--cache), jeton non élevé ; aucune interface élevée en session (U8)' {
        # La propriété « interface non élevée en session » n'est testable que si la session a un jeton filtré (UAC à
        # division de jeton). Sur un runner CI, le jeton n'est pas divisé (type d'élévation « Default ») : tout
        # processus y est élevé — non exécuté. Elle reste vérifiée sur un poste à jeton filtré (Full/Limited).
        $typeJeton = [D4tJeton]::TypeElevation($PID)
        Write-Host "  type d'élévation du jeton de test : $typeJeton (1=Default sans jeton filtré, 2=Full, 3=Limited)"
        if ($typeJeton -eq 1) { return "NONEXEC::session sans jeton filtré (type d'élévation Default) : aucune interface non élevée possible (prérequis absent, runner/CI)" }
        $i = @(Interfaces-EnSession)
        if (-not $i.Count) { return 'aucune interface en session' }
        $etats = @($i | ForEach-Object { "pid $($_.ProcessId) : $($_.CommandLine) ; élevée $([D4tJeton]::Eleve([int]$_.ProcessId))" })
        Write-Host "  $($etats -join ' | ')"
        # Tâche de relance : --cache --relance ; clé Run à l'ouverture de session : --cache seul (relecture de #155, R18)
        if (@($i | Where-Object { $_.CommandLine -notmatch '--cache' }).Count) { return "interface hors de la tâche de relance et de la clé Run : $($etats -join ' | ')" }
        if (@($i | Where-Object { [D4tJeton]::Eleve([int]$_.ProcessId) -ne 0 }).Count) { return "interface élevée ou jeton illisible : $($etats -join ' | ')" }
        $true
    }
    Verifier 'Relance : interface arrêtée, relancée dans les 5 min, aucune seconde instance' {
        $avant = @(Interfaces-EnSession)
        foreach ($p in $avant) { Stop-Process -Id $p.ProcessId -Force }
        Start-Sleep 2
        $i = @(Attendre-Interface)
        if (-not $i.Count) { return 'interface non relancée après 6 min' }
        if ($i.ProcessId -contains $avant[0].ProcessId) { return 'même processus : arrêt sans effet' }
        # S101-09 : une instance tourne, un compte standard ne l'arrête pas par la tâche
        $fin = En-TantQue $script:compte "schtasks /End /TN '$tacheRelance' 2>&1 | Out-Null; `$LASTEXITCODE"
        Start-Sleep 3
        if (-not @(Interfaces-EnSession).Count) { return "interface arrêtée par schtasks /End d'un compte standard (code $fin)" }
        # Le tour suivant de la tâche sort aussitôt (mutex) : toujours une seule interface par session
        Start-Sleep 310
        $doublons = @(Interfaces-EnSession | Group-Object SessionId | Where-Object Count -gt 1)
        if ($doublons.Count) { return "plusieurs interfaces dans une session : $(($doublons | ForEach-Object { "$($_.Name) : $($_.Count)" }) -join ', ')" }
        $true
    }
} else {
    NonExecute 'Relance : interface lancée dans la session ouverte (5 min au plus), sans invite' 'aucun compte connecté à la console'
    NonExecute 'Relance : interface venue de la tâche ou de la clé Run (--cache), jeton non élevé ; aucune interface élevée en session (U8)' 'aucun compte connecté à la console'
    NonExecute 'Relance : interface arrêtée, relancée dans les 5 min, aucune seconde instance' 'aucun compte connecté à la console'
}
Verifier 'Relance : la tâche ne lève aucune alerte de persistance' {
    $a = Join-Path $script:Donnees 'alertes.json'
    $l = @(if (Test-Path $a) { (Get-Content $a -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { "$($_.Regle)" -like 'PER-*' -and "$($_.Destination) $($_.Raisons)" -match 'Relance interface' } })
    if ($l.Count) { return "$($l.Count) alerte(s) : $($l[0].Regle) $($l[0].Raisons)" }
    $true
}

# Relecture de #103, D5 : sur un Windows sain, aucune borne atteinte, sinon le faux positif serait partout et permanent
Verifier 'Relevé des tâches : aucune anomalie sur un Windows sain' {
    $f = Join-Path $script:Donnees 'demarrage.json'
    $fin = (Get-Date).AddSeconds(120)
    while (-not (Test-Path $f) -and (Get-Date) -lt $fin) { Start-Sleep 3 }
    if (-not (Test-Path $f)) { return 'demarrage.json absent après 120 s' }
    $e = @(Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
    $taches = @($e | Where-Object { $_.Categorie -eq 'Tâche planifiée' })
    if (-not $taches.Count) { return 'aucune tâche relevée' }
    $mauvais = @($taches | Where-Object { $_.Commande -like 'Dossier des tâches :*' -or $_.Commande -eq '(action non reconnue)' })
    if ($mauvais.Count) { return "$(($mauvais | ForEach-Object { "$($_.Nom) : $($_.Commande)" }) -join ' ; ')" }
    Write-Host "  tâches relevées : $($taches.Count)"
    $true
}

# Revue de #328, E4 : clé des empreintes des démarrages automatiques. Fichier cle-empreintes.txt créé par le service :
# propriétaire SYSTEM, droits protégés (sans héritage), entrées de SYSTEM et des administrateurs seulement (aucun compte
# lecteur) ; chaque entrée de demarrage.json porte une empreinte « v2- » ; au redémarrage, la clé est relue (contenu
# inchangé, aucun « clé neuve » dans la santé de la collecte Persistance) et aucune alerte PER-002 « MODIFIÉ » ne part
Verifier 'Clé des empreintes : SYSTEM propriétaire, droits protégés, gardée au redémarrage, aucun PER-002' {
    $cle = Join-Path $script:Donnees 'cle-empreintes.txt'
    $f = Join-Path $script:Donnees 'demarrage.json'
    if (-not (Test-Path -LiteralPath $f)) { return 'demarrage.json absent' }
    if (-not (Test-Path -LiteralPath $cle)) { return "cle-empreintes.txt absent ; journal : $(Journal 'clé des empreintes' 3)" }
    $d = Droits $cle
    if ($d.Proprietaire -ne 'S-1-5-18') { return "propriétaire $($d.Proprietaire)" }
    if (-not $d.Protege) { return 'droits hérités du dossier de données' }
    $autres = @($d.Entrees | Where-Object { $_.Sid -notin 'S-1-5-18', 'S-1-5-32-544' })
    if ($autres.Count) { return "entrées de droits pour $(($autres | ForEach-Object Sid) -join ', ')" }
    $e = @(Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ })
    $sans = @($e | Where-Object { "$($_.Empreinte)" -notmatch '^v2-[0-9a-f]{64}$' })
    if (-not $e.Count -or $sans.Count) { return "$($sans.Count) entrée(s) sans empreinte sur $($e.Count)" }
    $contenu = Get-Content -LiteralPath $cle -Raw
    $persistance = { $x = Etat; if ($x) { @($x.Collectes | Where-Object { $_.Id -eq 'Persistance' }) | Select-Object -First 1 } }
    $avant = (& $persistance).DernierSucces
    $lireAlertes = { @(Get-Content (Join-Path $script:Donnees 'alertes.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json |
        ForEach-Object { $_ } | Where-Object { $_.Regle -eq 'PER-002' }) }
    $per002 = (& $lireAlertes).Count
    [void](Redemarrer-Service)
    # Un relevé complet du nouveau processus : dernier succès de la collecte Persistance renouvelé
    $fin = (Get-Date).AddSeconds(150)
    do { Start-Sleep 3; $c = & $persistance } while ((-not $c -or -not $c.DernierSucces -or $c.DernierSucces -eq $avant) -and (Get-Date) -lt $fin)
    if (-not $c -or -not $c.DernierSucces -or $c.DernierSucces -eq $avant) { return "aucun relevé de persistance en 150 s après le redémarrage ; journal : $(Journal 'persistance' 3)" }
    if ((Get-Content -LiteralPath $cle -Raw) -ne $contenu) { return 'clé des empreintes changée par le redémarrage' }
    if ("$($c.Detail)" -match 'clé des empreintes') { return "santé de la collecte Persistance : $($c.Detail)" }
    $nouvelles = (& $lireAlertes).Count - $per002
    if ($nouvelles -gt 0) { return "$nouvelles alerte(s) PER-002 après le redémarrage" }
    $true
}

# Audit de #102, S102-01 : un compte standard pose une jonction en boucle dans le dossier des tâches, relu en SYSTEM
$dossierTaches = Join-Path $env:SystemRoot 'System32\Tasks'
$boucle = Join-Path $dossierTaches 'd4t-boucle'
$pidAvant = (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId
$s = En-TantQue $script:compte "try { New-Item -ItemType Junction -Path '$boucle' -Target '$dossierTaches' -ErrorAction Stop | Out-Null; 'cree' } catch { `$_.Exception.Message }"
if ("$s".Trim() -ne 'cree') {
    NonExecute 'Relevé des tâches : jonction en boucle posée par un compte standard : non suivie, signalée, service vivant' "Windows a refusé la jonction ($s)"
} else {
Verifier 'Relevé des tâches : jonction en boucle posée par un compte standard : non suivie, signalée, service vivant' {
    try {
        $a = $null
        $fin = (Get-Date).AddSeconds(180)
        do {
            Start-Sleep 5
            $a = @(Get-Content (Join-Path $script:Donnees 'alertes.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object { $_ } |
                Where-Object { $_.Regle -eq 'PER-001' -and $_.Destination -match 'd4t-boucle' }) | Select-Object -First 1
        } while (-not $a -and (Get-Date) -lt $fin)
        if (-not $a) { return 'aucune alerte PER-001 pour la jonction en 180 s' }
        if ($a.Niveau -ne 'Alerte') { return "niveau : $($a.Niveau)" }
        $service = Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'"
        if ($service.ProcessId -ne $pidAvant) { return "service redémarré : $pidAvant, puis $($service.ProcessId)" }
        $memoire = (Get-Process -Id $service.ProcessId).WorkingSet64 / 1MB
        Write-Host "  mémoire du service : $([math]::Round($memoire)) Mo ; $($a.Raisons)"
        $true
    } finally {
        # rmdir sans /s : la jonction seule, jamais ce qu'elle désigne
        cmd /c rmdir "$boucle" 2>&1 | Out-Null
    }
}
}

# Audit de #103, S103-02, S103-03 : les tâches viennent du Planificateur. Un faux fichier n'est pas une tâche ; une vraie tâche d'un compte standard en est une
$fauxFichier = Join-Path $dossierTaches 'd4t-faux-fichier'
$s = En-TantQue $script:compte "try { Set-Content -LiteralPath '$fauxFichier' -Value '<Task><Actions><Exec><Command>c:\d4t\faux.exe</Command></Exec></Actions></Task>' -ErrorAction Stop; 'cree' } catch { `$_.Exception.Message }"
$vraieTache = 'd4t-vraie-tache-standard'
$cachee = 'd4t-tache-cachee-standard'
$deuxActions = 'd4t-tache-deux-actions'
$v = En-TantQue $script:compte "schtasks /Create /TN $vraieTache /TR 'cmd.exe /c exit 7' /SC ONCE /ST 23:59 /F 2>&1 | Out-Null; `$LASTEXITCODE"
# Relecture de #106, D5 : une tâche cachée ; audit S106-01 : deux actions, la seconde ne doit pas passer sous la première
$x = En-TantQue $script:compte "try { Register-ScheduledTask -TaskName $cachee -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 8') -Settings (New-ScheduledTaskSettingsSet -Hidden) -ErrorAction Stop | Out-Null; 'cachee' } catch { `$_.Exception.Message }; try { Register-ScheduledTask -TaskName $deuxActions -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 9'), (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 10') -ErrorAction Stop | Out-Null; 'deux' } catch { `$_.Exception.Message }"
Verifier 'Relevé des tâches : faux fichier signalé sans être une tâche ; vraie tâche d''un compte standard relevée' {
    try {
        if ("$s".Trim() -ne 'cree') { return "précréation refusée : $s" }
        if ("$v".Trim() -ne '0') { return "tâche du compte standard refusée : $v" }
        $f = Join-Path $script:Donnees 'demarrage.json'
        $fin = (Get-Date).AddSeconds(180); $e = @(); $faux = $null; $vraie = $null
        do {
            Start-Sleep 5
            $e = @(Get-Content $f -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Categorie -eq 'Tâche planifiée' })
            $faux = $e | Where-Object { $_.Nom -match 'd4t-faux-fichier' } | Select-Object -First 1
            $vraie = $e | Where-Object { $_.Nom -match $vraieTache } | Select-Object -First 1
        } while (-not ($faux -and $vraie) -and (Get-Date) -lt $fin)
        if (-not $faux) { return 'faux fichier non signalé en 180 s' }
        if ($faux.Commande -match 'faux\.exe' -or $faux.Commande -notmatch 'sans tâche enregistrée') { return "faux fichier traité comme une tâche : $($faux.Commande)" }
        if (-not $vraie) { return 'tâche du compte standard non relevée en 180 s' }
        if ($vraie.Commande -notmatch 'exit 7') { return "commande inattendue : $($vraie.Commande)" }
        if ("$x" -notmatch 'cachee' -or "$x" -notmatch 'deux') { return "création par le compte standard refusée : $x" }
        # Plafond de nouvelles tâches par relevé : les trois sont bien sous le plafond
        $fin = (Get-Date).AddSeconds(120); $h = $null; $d2 = $null
        do {
            Start-Sleep 5
            $e = @(Get-Content $f -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Categorie -eq 'Tâche planifiée' })
            $h = $e | Where-Object { $_.Nom -match $cachee } | Select-Object -First 1
            $d2 = $e | Where-Object { $_.Nom -match "$deuxActions : action 2" } | Select-Object -First 1
        } while (-not ($h -and $d2) -and (Get-Date) -lt $fin)
        if (-not $h) { return 'tâche cachée non relevée en 120 s' }
        if ($h.Commande -notmatch 'exit 8') { return "tâche cachée, commande inattendue : $($h.Commande)" }
        if (-not $d2 -or $d2.Commande -notmatch 'exit 10') { return 'seconde action non relevée' }
        $true
    } finally {
        Remove-Item -LiteralPath $fauxFichier -Force -ErrorAction SilentlyContinue
        foreach ($n in $vraieTache, $cachee, $deuxActions) { Schtasks-Code /Delete /F /TN $n | Out-Null }
    }
}

# Audits de #103 et #104, S103-07, S104-02 : verrou opportuniste, sous lequel une ouverture attend sans délai maximal connu
$verrouExe = Join-Path $script:Commun 'd4t-verrou.exe'
$verrouScript = Join-Path $script:Commun 'd4t-verrou.ps1'
Copy-Item (Join-Path $PSHOME 'powershell.exe') $verrouExe -Force
@'
param([string]$Cible, [string]$Marque, [switch]$Connexion)
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class D4tVerrou {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool DeviceIoControl(IntPtr h, uint c, IntPtr i, uint il, IntPtr o, uint ol, out uint r, IntPtr ov);
  public static string Poser(string chemin) {
    IntPtr h = CreateFileW(chemin, 0x80000000, 7, IntPtr.Zero, 3, 0x40000000, IntPtr.Zero);
    if (h == new IntPtr(-1)) return "ouverture " + Marshal.GetLastWin32Error();
    IntPtr ov = Marshal.AllocHGlobal(64);
    for (int i = 0; i < 64; i++) Marshal.WriteByte(ov, i, 0);
    uint r; bool ok = DeviceIoControl(h, 0x00090008, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, ov);
    int e = Marshal.GetLastWin32Error();
    return (!ok && e == 997) ? "accorde" : ("refus " + e);
  }
}
"@
$r = [D4tVerrou]::Poser($Cible)
Set-Content -LiteralPath $Marque -Value $r
$fin = (Get-Date).AddSeconds(300)
while ((Get-Date) -lt $fin) {
  if ($Connexion) {
    $c = New-Object Net.Sockets.TcpClient
    $null = $c.BeginConnect('192.0.2.1', 443, $null, $null)
    Start-Sleep 15
    $c.Close()
  } else { Start-Sleep 15 }
}
'@ | Set-Content -LiteralPath $verrouScript -Encoding UTF8
icacls $verrouExe /grant "$($script:compte.Nom):RX" | Out-Null

# Pose le verrou : $Compte nul, en administrateur. Rend « accorde » ou la raison de l'échec
function Poser-Verrou([string]$Cible, $Compte, [switch]$Connexion) {
    $marque = Join-Path $script:Commun "d4t-verrou-$([guid]::NewGuid().ToString('N')).txt"
    $args1 = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$verrouScript`" -Cible `"$Cible`" -Marque `"$marque`"" + $(if ($Connexion) { ' -Connexion' } else { '' })
    if ($Compte) { $null = En-TantQue $Compte "& '$verrouExe' -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$verrouScript' -Cible '$Cible' -Marque '$marque'$(if ($Connexion) { ' -Connexion' })" -SansAttendre }
    else { $null = Start-Process $verrouExe -ArgumentList $args1 -WindowStyle Hidden -PassThru }
    # Add-Type peut être lent sur une VM chargée
    $fin = (Get-Date).AddSeconds(90)
    while (-not (Test-Path $marque) -and (Get-Date) -lt $fin) { Start-Sleep 1 }
    if (Test-Path $marque) { (Get-Content $marque -Raw).Trim() } else { 'marque absente en 90 s' }
}
function Retirer-Verrou {
    Get-Process d4t-verrou -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
# Une ouverture du fichier reste-t-elle bloquée 4 s ? Sans cela, le contrôle ne prouverait rien. Mesuré depuis la marque écrite juste avant
# la lecture : le démarrage de powershell peut à lui seul prendre ce temps. Le témoin est rendu pour être arrêté ensuite
function Temoin-Blocage([string]$Cible) {
    $marque = Join-Path $script:Commun "d4t-temoin-$([guid]::NewGuid().ToString('N')).txt"
    $p = Start-Process powershell.exe -ArgumentList '-NoProfile', '-Command', "Set-Content -LiteralPath '$marque' -Value x; [IO.File]::ReadAllBytes('$Cible') | Out-Null" -WindowStyle Hidden -PassThru
    $fin = (Get-Date).AddSeconds(60)
    while (-not (Test-Path $marque) -and (Get-Date) -lt $fin) { Start-Sleep 1 }
    if (-not (Test-Path $marque)) { return @{ Bloque = $false; Processus = $p } }
    Start-Sleep 4
    @{ Bloque = -not $p.HasExited; Processus = $p }
}
function Service-Pid { (Get-CimInstance Win32_Service -Filter "Name='deR4Tizer'").ProcessId }
# Remet le service en marche, borné : ni Stop-Service ni Start-Service, qui attendent sans limite
function Service-Relance {
    $fin = (Get-Date).AddSeconds(60)
    while ((Get-Service deR4Tizer).Status -notin 'Running', 'Stopped' -and (Get-Date) -lt $fin) { Start-Sleep 2 }
    if ((Get-Service deR4Tizer).Status -eq 'Stopped') { sc.exe start deR4Tizer | Out-Null }
    Attendre-Canal 60 | Out-Null
}

# Relecture de #106, V1, R4, audit S106-07, S106-18 : le service n'ouvre plus le fichier, mais le Planificateur le peut-il pour lui ? Verrou d'un compte standard sur le
# fichier de sa propre tâche : le relevé doit aller au bout. Un témoin de chaque côté du nom verrouillé, l'ordre de lecture n'étant pas connu ; et aucune entrée
# d'un relevé incomplet ou hors délai, sur plusieurs relevés
$tacheVerrou = 'd4t-m-tache-verrouillee'
$temoinsVerrou = 'd4t-a-apres-verrou', 'd4t-z-apres-verrou'
$v = En-TantQue $script:compte "schtasks /Create /TN $tacheVerrou /TR 'cmd.exe /c exit 11' /SC ONCE /ST 23:59 /F 2>&1 | Out-Null; `$LASTEXITCODE"
$titreVerrou = 'Verrou d''un compte standard sur le fichier de sa tâche : le relevé va au bout'
$fichierTache = Join-Path $dossierTaches $tacheVerrou
$verrou = if ("$v".Trim() -eq '0') { Poser-Verrou $fichierTache $script:compte } else { "tâche non créée ($v)" }
if ($verrou -ne 'accorde') {
    NonExecute $titreVerrou "verrou non obtenu : $verrou"
} else {
    # Le constat d'abord, puis le témoin. Un échec constaté prime toujours ; un succès n'en est un que si le verrou tenait encore (relecture de #106, S5, T3)
    $constat = try {
        foreach ($n in $temoinsVerrou) { $null = En-TantQue $script:compte "schtasks /Create /TN $n /TR 'cmd.exe /c exit 12' /SC ONCE /ST 23:59 /F 2>&1 | Out-Null" }
        $f = Join-Path $script:Donnees 'demarrage.json'
        $lire = { @(Get-Content $f -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Categorie -eq 'Tâche planifiée' }) }
        $fin = (Get-Date).AddSeconds(150); $vus = @()
        do {
            Start-Sleep 5
            $e = & $lire
            $vus = @($temoinsVerrou | Where-Object { $n = $_; @($e | Where-Object { $_.Nom -match $n }).Count -gt 0 })
        } while ($vus.Count -lt 2 -and (Get-Date) -lt $fin)
        if ($vus.Count -lt 2) { "témoins relevés : $($vus -join ', ') ; journal : $(Journal 'relevé des tâches' 3)" }
        else {
            # Deux relevés de plus, le verrou tenu : aucun relevé incomplet ni hors délai
            Start-Sleep 130
            $mauvais = @(& $lire | Where-Object { $_.Nom -match 'relevé incomplet' })
            if ($mauvais.Count) { "relevé incomplet, verrou tenu : $(($mauvais | ForEach-Object Nom) -join ', ') ; journal : $(Journal 'relevé des tâches' 3)" } else { $true }
        }
    } catch { "exception : $($_.Exception.Message)" }
    $tenait = try {
        $w = Temoin-Blocage $fichierTache
        Stop-Process -Id $w.Processus.Id -Force -ErrorAction SilentlyContinue
        [bool]$w.Bloque
    } catch { $false }
    Retirer-Verrou
    foreach ($n in @($tacheVerrou) + $temoinsVerrou) { Schtasks-Code /Delete /F /TN $n | Out-Null }
    $constat = @($constat)[0]
    if ($constat -ne $true) { Verifier $titreVerrou { $constat } }
    elseif (-not $tenait) { NonExecute $titreVerrou 'le verrou ne tenait plus à la fin, ou témoin en échec : contrôle sans valeur' }
    else { Verifier $titreVerrou { $true } }
}
Retirer-Verrou
Schtasks-Code /Delete /F /TN $tacheVerrou | Out-Null

$titreVerrou = 'Verrou sur un exécutable lancé, par un compte standard : canal joignable, lecture hors délai au journal, arrêt possible'
$e = Poser-Verrou $verrouExe $script:compte -Connexion
if ($e -ne 'accorde') {
    NonExecute $titreVerrou "verrou non obtenu : $e"
} else {
Verifier $titreVerrou {
    try {
        # Sans cette ligne, la lecture n'aurait pas été bloquée
        $fin = (Get-Date).AddSeconds(120)
        while ((Journal 'lecture hors délai' 2) -notmatch 'd4t-verrou' -and (Get-Date) -lt $fin) { Start-Sleep 3 }
        $l = Journal 'lecture hors délai' 2
        if ($l -notmatch 'd4t-verrou') { return "aucune lecture hors délai au journal en 120 s" }
        Write-Host "  journal : $l"
        $t = Get-Date
        if (-not (Attendre-Canal 30)) { return 'canal muet, verrou posé' }
        $d = ((Get-Date) - $t).TotalSeconds
        Write-Host "  canal : $([math]::Round($d, 1)) s"
        if ($d -gt 30) { return "canal en $d s" }
        $t = Get-Date
        sc.exe stop deR4Tizer | Out-Null
        $fin = (Get-Date).AddSeconds(45)
        while ((Get-Service deR4Tizer).Status -ne 'Stopped' -and (Get-Date) -lt $fin) { Start-Sleep 1 }
        if ((Get-Service deR4Tizer).Status -ne 'Stopped') { return 'service non arrêté en 45 s, verrou posé' }
        Write-Host "  arrêt, verrou posé : $([math]::Round(((Get-Date) - $t).TotalSeconds, 1)) s"
        $true
    } finally {
        Retirer-Verrou
        Service-Relance
    }
}
}
Retirer-Verrou

$hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$titreVerrou = 'Verrou sur hosts, par un compte standard, qui n''a que la lecture : surveillance et canal continuent'
$e = Poser-Verrou $hosts $script:compte
if ($e -ne 'accorde') {
    NonExecute $titreVerrou "verrou non obtenu : $e"
} else {
Verifier $titreVerrou {
    $w = $null
    try {
        $w = Temoin-Blocage $hosts
        if (-not $w.Bloque) { return 'ouverture de hosts non bloquée : contrôle sans valeur' }
        # Deux écritures d'état de suite, le verrou posé : le passage n'est pas figé
        $e1 = Attendre-Etat (Get-Date) 60
        if (-not $e1) { return 'etat.json non écrit en 60 s' }
        $e2 = Attendre-Etat (Get-Date) 60
        if (-not $e2) { return 'etat.json écrit une seule fois en 120 s' }
        if (-not (Attendre-Canal 30)) { return 'canal muet, verrou posé' }
        $true
    } finally {
        if ($w) { Stop-Process -Id $w.Processus.Id -Force -ErrorAction SilentlyContinue }
        Retirer-Verrou
    }
}
}
Retirer-Verrou

# Fichiers du service sous verrou, posé en administrateur ; le compte lecteur peut en faire autant. Constate qu'un service répond sous verrou accordé sur cette VM,
# pas une absence de gel en général : hors du service, une ouverture en ajout sous le même verrou est restée bloquée plus de 150 s (relecture de #104). Mesuré
# le 2026-11-01 : commande en 9 s au plus, cause non établie ; etat.json n'est plus écrit tant que le verrou tient. Ces fichiers ne sont lus ici qu'une fois le verrou retiré
foreach ($nomVerrou in 'journal.txt', 'etat.json') {
    $titreVerrou = "Verrou sur $nomVerrou, posé en administrateur : commande et canal répondent, pas de relance"
    $e = Poser-Verrou (Join-Path $script:Donnees $nomVerrou) $null
    if ($e -ne 'accorde') {
        NonExecute $titreVerrou "verrou non obtenu : $e"
        Retirer-Verrou
        continue
    }
    Verifier $titreVerrou {
        $pidAvant = Service-Pid
        try {
            $t = Get-Date
            $r = try { Commande '{"Action":"verification"}' 2000 } catch { $null }
            if (-not $r) { return 'pas de réponse à la commande en 60 s' }
            Write-Host "  commande : $([math]::Round(((Get-Date) - $t).TotalSeconds, 1)) s"
            Start-Sleep 30
            if (-not (Attendre-Canal 30)) { return 'canal muet, verrou posé' }
            if ((Service-Pid) -ne $pidAvant) { return "service relancé : $pidAvant, puis $(Service-Pid)" }
            $true
        } finally {
            Retirer-Verrou
            Service-Relance
        }
    }
    Retirer-Verrou
}

Verifier 'Dossier Microsoft des tâches : pas d''écriture pour un compte standard (lu en premier par le relevé)' {
    $m = Join-Path $env:SystemRoot 'System32\Tasks\Microsoft\d4t-essai'
    $r = En-TantQue $script:compte "try { Set-Content -LiteralPath '$m' -Value 'x' -ErrorAction Stop; 'ecrit' } catch { 'refuse' }"
    if ("$r".Trim() -ne 'refuse') { Remove-Item -LiteralPath $m -Force -ErrorAction SilentlyContinue; return "écriture acceptée ($r)" }
    $true
}

# ---------------------------------------------------------------- arrêt du service (relecture de #61)
# Hors du bloc du compte standard, qu'elles n'utilisent pas (relecture de #63)
# Le fil « persistance » relève les démarrages automatiques dès le démarrage (pilotes compris, 9,4 s mesurées en
# VM) ; l'arrêt attend la fin d'un relevé en cours 8 s au plus. Arrêt demandé dès que le canal répond : attendu
# arrêté en 10 s au plus (délai annoncé à Windows). Que le relevé soit encore en cours n'est pas observable ici.
function Arreter-Chrono {
    $t = [Diagnostics.Stopwatch]::StartNew()
    sc.exe stop deR4Tizer | Out-Null
    while ((Get-Service deR4Tizer).Status -ne 'Stopped' -and $t.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 200 }
    if ((Get-Service deR4Tizer).Status -ne 'Stopped') { return $null }
    $t.Elapsed.TotalSeconds
}
Verifier 'Arrêt juste après un démarrage (relevé des démarrages automatiques) : service arrêté en 10 s au plus' {
    Restart-Service deR4Tizer -Force
    if (-not (Attendre-Canal)) { return 'le service ne répond plus après le redémarrage' }
    $s = Arreter-Chrono
    # Service encore en cours d'arrêt : Start-Service lèverait et masquerait la vraie raison (relecture de #63)
    if ($null -eq $s) { return 'service toujours en marche 60 s après la demande d''arrêt' }
    Start-Service deR4Tizer
    if (-not (Attendre-Canal)) { return 'le service ne répond plus après la relance' }
    if ($s -gt 10) { return ('arrêté en {0:N1} s' -f $s) }
    $true
}
# Alerte de persistance produite puis arrêt aussitôt : elle doit figurer dans alertes.json. Valeur Run témoin
# (notepad, jamais lancée : la session n'est pas rouverte), retirée dans tous les cas. Bout en bout seulement :
# l'alerte peut avoir été reprise par le cycle (toutes les 3 s) avant l'arrêt ; la course elle-même est couverte
# par le test unitaire phase1_persistance_videe_a_l_arret
$cleRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; $nomTemoin = 'd4t-temoin-persistance'
Verifier 'Alerte de persistance produite juste avant un arrêt : enregistrée dans alertes.json' {
    try {
        # Hors apprentissage d'abord : un service sans demarrage.json (sans compte standard, il vient d'être installé)
        # apprend en silence à son premier relevé. demarrage.json écrit, puis redémarrage : le nouveau processus
        # trouve la référence et le marqueur, et alerte dès son premier relevé (persistance.rs, Persistance::nouvelle)
        $demarrage = Join-Path $script:Donnees 'demarrage.json'
        $fin = (Get-Date).AddSeconds(120)
        while ((Get-Date) -lt $fin -and -not (Test-Path $demarrage)) { Start-Sleep 1 }
        if (-not (Test-Path $demarrage)) { return 'demarrage.json jamais écrit en 120 s' }
        [void](Redemarrer-Service)
        New-ItemProperty -Path $cleRun -Name $nomTemoin -Value '"C:\Windows\System32\notepad.exe" /d4t-temoin' -PropertyType String -Force | Out-Null
        $demarrage = Join-Path $script:Donnees 'demarrage.json'
        $fin = (Get-Date).AddSeconds(150)
        while ((Get-Date) -lt $fin -and -not ((Test-Path $demarrage) -and (Get-Content $demarrage -Raw -Encoding UTF8) -match $nomTemoin)) { Start-Sleep -Milliseconds 500 }
        if ((Get-Date) -ge $fin) { return "valeur témoin jamais relevée en 150 s ; journal : $(Journal 'persistance|démarrage')" }
        if ($null -eq (Arreter-Chrono)) { return 'service toujours en marche 60 s après la demande d''arrêt' }
        $a = Join-Path $script:Donnees 'alertes.json'
        if (-not ((Test-Path $a) -and (Get-Content $a -Raw -Encoding UTF8) -match $nomTemoin)) { return "aucune alerte pour $nomTemoin dans alertes.json" }
        # Modèle d'événement (phase 3.1) : la nouvelle alerte porte le modèle 1
        $temoin = @((Get-Content $a -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { "$($_.Destination) $($_.Raisons)" -match $nomTemoin })
        if (-not $temoin.Count -or $temoin[-1].Modele -ne 1) { return "alerte témoin sans le modèle 1 (Modele = $(if ($temoin.Count) { $temoin[-1].Modele } else { 'absente' }))" }
        $true
    } finally {
        Remove-ItemProperty -Path $cleRun -Name $nomTemoin -ErrorAction SilentlyContinue
        if ((Get-Service deR4Tizer).Status -eq 'Stopped') { Start-Service deR4Tizer; [void](Attendre-Canal) }
    }
}

# ---------------------------------------------------------------- phase 4, PR 4.2 : suivi des incidents
# Témoin retenu : apprentissage terminé (sinon les alertes non critiques sont baissées en Info), puis une clé Run vers un
# programme absent de C:\Users\Public (remarque « dossier suspect ») : PER-001 au niveau Alerte ouvre un incident. Transitions par la
# commande « incident » en administrateur, avec l'auteur lu sur le jeton ; une transition interdite est refusée.
Verifier 'Incidents : alerte témoin suivie, transitions historisées avec leur auteur, transition interdite refusée' {
    $cleRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
    $nom = 'd4t-incident-temoin'
    $cible = 'C:\Users\Public\d4t-incident-temoin.exe'
    try {
        $r = Commande '{"Action":"apprentissage","Valeur":"terminer"}' 30000 | ConvertFrom-Json
        if (-not $r.Ok) { return "fin de l'apprentissage refusée : $($r.Message)" }
        New-ItemProperty -Path $cleRun -Name $nom -Value "`"$cible`" /d4t" -PropertyType String -Force | Out-Null
        $suivi = Join-Path $script:Donnees 'suivi-incidents.json'
        $fin = (Get-Date).AddSeconds(180)
        $incident = $null
        while ((Get-Date) -lt $fin -and -not $incident) {
            if (Test-Path $suivi) {
                $incident = @((Get-Content $suivi -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { $_.Entite -like '*d4t-incident-temoin.exe' }) | Select-Object -Last 1
            }
            if (-not $incident) { Start-Sleep 2 }
        }
        if (-not $incident) { return "aucun incident pour $cible en 180 s ; journal : $(Journal 'persistance|incident')" }
        if ($incident.Etat -ne 'Ouvert' -or $incident.Regles -notcontains 'PER-001') { return "incident inattendu : $($incident.Etat) / $($incident.Regles -join ',')" }
        $id = $incident.Id
        $a = Commande (@{ Action = 'incident'; Cible = $id; Valeur = 'PrisEnCharge'; Raison = 'témoin 4.2' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
        if (-not $a.Ok) { return "prise en charge refusée : $($a.Message)" }
        $b = Commande (@{ Action = 'incident'; Cible = $id; Valeur = 'Clos'; Type = 'Resolu' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
        if (-not $b.Ok) { return "clôture refusée : $($b.Message)" }
        $c = Commande (@{ Action = 'incident'; Cible = $id; Valeur = 'PrisEnCharge' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
        if ($c.Ok) { return 'transition Clos vers PrisEnCharge acceptée' }
        $i = @((Get-Content $suivi -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { $_.Id -eq $id }) | Select-Object -First 1
        if ($i.Etat -ne 'Clos' -or $i.MotifCloture -ne 'Resolu') { return "état final inattendu : $($i.Etat) / $($i.MotifCloture)" }
        if (@($i.Transitions).Count -ne 2) { return "$(@($i.Transitions).Count) transition(s) au lieu de 2" }
        if (@($i.Transitions | Where-Object { $_.Auteur -notmatch '^S-1-5-' }).Count) { return "auteur absent ou mal formé : $(@($i.Transitions).Auteur -join ', ')" }
        if ($i.Transitions[0].Note -ne 'témoin 4.2') { return "note perdue : « $($i.Transitions[0].Note) »" }
        $true
    } finally {
        Remove-ItemProperty -Path $cleRun -Name $nom -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------- phase 4, PR 4.3 : chronologie
# La chronologie de l'incident témoin (contrôle précédent) est calculée hors du verrou, au plus une fois par minute, et
# écrite dans chronologies\<id>.json : l'alerte jointe puis les deux transitions, dans l'ordre
Verifier 'Chronologie de l''incident témoin : alerte et transitions, dans l''ordre' {
    $suivi = Join-Path $script:Donnees 'suivi-incidents.json'
    if (-not (Test-Path $suivi)) { return 'suivi-incidents.json absent' }
    $incident = @((Get-Content $suivi -Raw -Encoding UTF8 | ConvertFrom-Json) | Where-Object { $_.Entite -like '*d4t-incident-temoin.exe' }) | Select-Object -Last 1
    if (-not $incident) { return 'incident témoin absent (contrôle précédent)' }
    $f = Join-Path $script:Donnees "chronologies\$($incident.Id).json"
    $fin = (Get-Date).AddSeconds(150)
    $c = $null
    while ((Get-Date) -lt $fin) {
        if (Test-Path $f) {
            $c = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json
            if (@($c.Elements | Where-Object { $_.Source -eq 'transition' }).Count -ge 2) { break }
        }
        Start-Sleep 5
    }
    if (-not $c) { return "chronologie jamais écrite en 150 s ($f)" }
    $sources = @($c.Elements | ForEach-Object { $_.Source })
    $premiere = [array]::IndexOf($sources, 'alerte')
    $transitions = @(0..($sources.Count - 1) | Where-Object { $sources[$_] -eq 'transition' })
    if ($premiere -lt 0) { return "aucune alerte dans la chronologie : $($sources -join ', ')" }
    if ($transitions.Count -lt 2) { return "$($transitions.Count) transition(s) dans la chronologie : $($sources -join ', ')" }
    if ($transitions[0] -lt $premiere) { return "ordre : une transition avant l'alerte ($($sources -join ', '))" }
    $true
}

# PR 4.6 : les pages Incidents et Santé lisent ces fichiers avec les droits du compte connecté : aucun droit nouveau, mais sans lecture elles seraient vides
if ($script:lecteur) {
    Verifier 'Pages Incidents et Santé : suivi, chronologie et remontée lisibles par un compte autorisé, sans écriture' {
        Poser-EnAdministrateur 'lecteurs.json' ('[{"Sid":"' + $script:lecteur.Sid + '","Nom":"d4t_lecteur"}]')
        $d = Redemarrer-Service
        if (-not (Attendre-Etat $d)) { return 'etat.json non écrit après le redémarrage' }
        $suivi = Join-Path $script:Donnees 'suivi-incidents.json'
        $id = @(Get-Content $suivi -Raw -Encoding UTF8 | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Entite -like '*d4t-incident-temoin.exe' })[0].Id
        if (-not $id) { return 'incident témoin absent' }
        foreach ($f in 'suivi-incidents.json', "chronologies\$id.json", 'notifications.json', 'etat.json') {
            $chemin = Join-Path $script:Donnees $f
            if (-not (Test-Path $chemin)) { return "$f absent" }
            $s = En-TantQue $script:lecteur "try { [void][IO.File]::ReadAllText('$chemin'); 'LECTURE=OK' } catch { 'LECTURE=' + `$_.Exception.GetType().Name }"
            if ($s -notmatch 'LECTURE=OK') { return "$f : lecture refusée au compte autorisé : $s" }
            $e = En-TantQue $script:lecteur "try { [IO.File]::AppendAllText('$chemin', ' '); 'ECRITURE=OK' } catch { `$x = `$_.Exception; while (`$x.InnerException) { `$x = `$x.InnerException }; 'ECRITURE=' + `$x.GetType().Name }"
            # Seul un refus d'accès prouve : un essai qui échoue autrement ne dit rien (audit de #105, S105-10)
            if ($e -notmatch 'ECRITURE=UnauthorizedAccessException') { return "$f : écriture non refusée au compte autorisé : $e" }
        }
        $true
    }
} else {
    NonExecute 'Pages Incidents et Santé : suivi, chronologie et remontée lisibles par un compte autorisé, sans écriture' 'second compte indisponible'
}

# ---------------------------------------------------------------- phase 4, PR 4.1 : actions de réponse dans le SIEM
# Blocage manuel d'une adresse de documentation (RFC 5737 : aucune connexion n'est ouverte vers elle), puis sa levée :
# deux événements « reponse » dans le SIEM, avec l'heure UTC et le numéro d'ordre (ordre total, D4-4)
Verifier 'SIEM : blocage manuel et levée journalisés (Source « reponse », HeureUtc, Seq)' {
    $ip = '203.0.113.77'
    $registre = { @(@((Get-Content (Join-Path $script:Donnees 'reponses.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json).Actions) |
        Where-Object { $_.Sorte -eq 'BlocageManuel' -and $_.Cible -eq $ip }) | Select-Object -Last 1 }
    $b = Commande (@{ Action = 'bloquerIp'; Ip = $ip; Raison = 'témoin 4.1' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
    if (-not $b.Ok) { return "blocage refusé : $($b.Message)" }
    # Phase 6, PR 6.4b : relevé ici, jugé par la vérification suivante
    $script:registreBlocage = @(& $registre)
    $d = Commande (@{ Action = 'debloquer'; Type = 'parefeu'; Cible = $ip } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
    if (-not $d.Ok) { return "levée refusée : $($d.Message)" }
    $script:registreBlocage += @(& $registre)
    $siem = Join-Path $script:Donnees 'siem'
    $fin = (Get-Date).AddSeconds(90)
    $vus = @()
    while ((Get-Date) -lt $fin) {
        $vus = @(Get-ChildItem $siem -Filter 'evenements-*.ndjson' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Encoding UTF8 } |
            Where-Object { $_ -match '"Source":"reponse"' -and $_ -match [regex]::Escape($ip) } | ForEach-Object {
                # HeureUtc lue sur la ligne brute : PowerShell 7 convertirait la chaîne en date
                $o = $_ | ConvertFrom-Json
                $o | Add-Member -NotePropertyName HeureBrute -NotePropertyValue $(if ($_ -match '"HeureUtc":"([^"]*)"') { $Matches[1] } else { '' }) -PassThru
            })
        if (@($vus | Where-Object { $_.Type -eq 'debloquer' }).Count) { break }
        Start-Sleep 2
    }
    $bloc = @($vus | Where-Object { $_.Type -eq 'bloquerIp' }) | Select-Object -Last 1
    $levee = @($vus | Where-Object { $_.Type -eq 'debloquer' }) | Select-Object -Last 1
    if (-not $bloc) { return "aucun événement « reponse » bloquerIp pour $ip en 90 s ($($vus.Count) vus)" }
    if (-not $levee) { return "aucun événement « reponse » debloquer pour $ip en 90 s" }
    if ($bloc.Niveau -ne 'Info' -or $bloc.Message -notmatch 'commande d''administrateur') { return "événement de blocage inattendu : $($bloc.Niveau) / $($bloc.Message)" }
    if ($bloc.HeureBrute -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$' -or -not ($bloc.Seq -gt 0)) { return "horodatage absent : HeureUtc « $($bloc.HeureBrute) », Seq « $($bloc.Seq) »" }
    if (-not ($levee.Seq -gt $bloc.Seq)) { return "ordre : Seq de la levée ($($levee.Seq)) pas après celui du blocage ($($bloc.Seq))" }
    $true
}
Verifier 'Registre : blocage manuel inscrit avec son échéance de 90 jours, levé par le déblocage' {
    $r = @($script:registreBlocage)
    if ($r.Count -ne 2 -or -not $r[0] -or -not $r[1]) { return "relevés : $($r.Count) ; blocage refusé ou registre illisible" }
    if ($r[0].Etat -ne 'Active' -or $r[0].Echeance - $r[0].Debut -ne 7776000) { return "après le blocage : $($r[0].Etat), échéance $($r[0].Echeance - $r[0].Debut)" }
    if ($r[1].Etat -ne 'Levee' -or $r[1].Id -ne $r[0].Id) { return "après le déblocage : $($r[1].Etat)" }
    $true
}

# ---------------------------------------------------------------- baseline à la demande (relecture du 2026-11-20, lot 1)
# Une règle sans effet de bord sur le runner (reseau.llmnr : EnableMulticast = 0), appliquée puis annulée par le canal :
# la sauvegarde du retour arrière contient la règle, la valeur est posée, puis l'annulation rend la valeur d'origine et
# retire la règle de la sauvegarde. Un message « Échec » (dont « gestion du poste illisible ») fait échouer le cas.
$attendreBaseline = { param($depuis)
    $f = Join-Path $script:Donnees 'baseline.json'
    $fin = (Get-Date).AddSeconds(180)
    while ((Get-Date) -lt $fin) {
        if ((Test-Path $f) -and (Get-Item $f).LastWriteTime -gt $depuis) { Start-Sleep 1; return (Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json) }
        Start-Sleep 2
    }
    $null
}
$commandeBaseline = { param($op) Commande (@{ Action = 'baseline'; Valeur = $op; Cible = 'reseau.llmnr' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json }
Verifier 'Baseline à la demande : règle appliquée avec sa sauvegarde, puis annulée, valeur d''origine rendue' {
    $cle = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $lireValeur = { (Get-ItemProperty $cle -Name EnableMulticast -ErrorAction SilentlyContinue).EnableMulticast }
    $avant = & $lireValeur
    $sauvegarde = Join-Path $script:Donnees 'baseline-sauvegarde.json'
    $d = Get-Date
    $r = & $commandeBaseline 'appliquer'
    if (-not $r.Ok) { return "appliquer refusé : $($r.Message)" }
    $b = & $attendreBaseline $d
    if (-not $b) { return 'baseline.json non réécrit après appliquer' }
    if ($b.Message -like 'Échec*') { return "appliquer : $($b.Message)" }
    $s = Get-Content $sauvegarde -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $s.regles.'reseau.llmnr') { return 'règle absente de la sauvegarde du retour arrière' }
    if ((& $lireValeur) -ne 0) { return "EnableMulticast après appliquer : $(& $lireValeur)" }
    if (-not ($b.Regles | Where-Object { $_.Id -eq 'reseau.llmnr' }).Appliquee) { return 'règle non marquée appliquée' }
    $d = Get-Date
    $r = & $commandeBaseline 'annuler'
    if (-not $r.Ok) { return "annuler refusé : $($r.Message)" }
    $b = & $attendreBaseline $d
    if (-not $b) { return 'baseline.json non réécrit après annuler' }
    if ($b.Message -like 'Échec*') { return "annuler : $($b.Message)" }
    $apres = & $lireValeur
    if ($apres -ne $avant) { return "EnableMulticast après annuler : $apres (avant : $avant)" }
    $s = Get-Content $sauvegarde -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($s.regles.'reseau.llmnr') { return 'règle encore dans la sauvegarde après annuler' }
    $true
}

Verifier 'Baseline : une règle ASR est dite conforme seulement si Defender l''applique (état effectif, B4)' {
    $guid = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'
    $d = Get-Date
    $r = Commande (@{ Action = 'baseline'; Valeur = 'appliquer'; Cible = 'asr.courriel' } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
    if (-not $r.Ok) { return "appliquer refusé : $($r.Message)" }
    $b = & $attendreBaseline $d
    if (-not $b) { return 'baseline.json non réécrit après appliquer' }
    if ($b.Message -like 'Échec*') { return "appliquer : $($b.Message)" }
    # Defender prend la stratégie un peu après gpupdate : réévaluation demandée après un délai, puis lecture de
    # Defender aussitôt, pour comparer deux lectures proches (prérelecture de #217)
    Start-Sleep 15
    $dEval = Get-Date
    $null = Commande (@{ Action = 'baseline'; Valeur = 'evaluer' } | ConvertTo-Json -Compress) 30000
    $bEval = & $attendreBaseline $dEval
    if ($bEval) { $b = $bEval }
    # Ce que Defender applique vraiment, lu ici indépendamment du service
    $mode = (Get-MpComputerStatus -ErrorAction SilentlyContinue).AMRunningMode
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    $action = $null
    if ($pref -and $pref.AttackSurfaceReductionRules_Ids) {
        $ids = @($pref.AttackSurfaceReductionRules_Ids); $acts = @($pref.AttackSurfaceReductionRules_Actions)
        for ($k = 0; $k -lt $ids.Count; $k++) { if ($ids[$k] -ieq $guid) { $action = [string]$acts[$k] } }
    }
    # Préférences illisibles : le service rend « inconnu », jamais « sans effet » (prérelecture de #217)
    $attendu = if (-not $mode -or ($mode -eq 'Normal' -and -not $pref)) { 'inconnu' } elseif ($mode -eq 'Normal' -and $action -eq '1') { 'conforme' } else { 'sans effet' }
    $etat = ($b.Regles | Where-Object { $_.Id -eq 'asr.courriel' }).Etat
    $constat = "mode « $mode », action effective « $action », état publié « $etat »"
    Write-Host "  B4 : $constat"
    $dAnn = Get-Date
    $null = Commande (@{ Action = 'baseline'; Valeur = 'annuler'; Cible = 'asr.courriel' } | ConvertTo-Json -Compress) 30000
    $bAnn = & $attendreBaseline $dAnn
    if ($etat -ne $attendu) { return "état attendu « $attendu » ; $constat" }
    # Annulation contrôlée : la règle ASR ne reste pas posée (prérelecture de #217)
    if (-not $bAnn) { return 'baseline.json non réécrit après annuler' }
    if ($bAnn.Message -like 'Échec*') { return "annuler : $($bAnn.Message)" }
    if (($bAnn.Regles | Where-Object { $_.Id -eq 'asr.courriel' }).Appliquee) { return 'règle encore appliquée après annuler' }
    $true
}

# ---------------------------------------------------------------- phase 6, PR 6.5 : mode panique transactionnel, état effectif
# Activer, vérifier les deux règles et l'état publié, redémarrer le service, désactiver ; puis un état incertain provoqué
# (une règle retirée à la main). Toujours désactivé à la fin : un passage interrompu ne laisse pas la VM sans Internet.
# La connexion vers une adresse publique n'est contrôlée que si la VM y accède avant ; sinon règles et état seulement
$reglesPanique = { @(Get-NetFirewallRule -Group 'deR4Tizer' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'deR4Tizer PANIQUE*' -and "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Block' }).Count }
$etatPanique = { param($depuis) $e = Attendre-Etat $depuis 90; if ($e) { "$($e.PaniqueEtat)/$($e.Panique)" } else { 'etat.json non écrit en 90 s' } }
$commandePanique = { param($v) Commande (@{ Action = 'panique'; Valeur = $v } | ConvertTo-Json -Compress) 60000 | ConvertFrom-Json }
# Adresse publique qui n'est pas un serveur DNS de la VM : un serveur DNS reste joignable en mode panique (relecture de #117, P3)
$dnsVm = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
$ciblePublique = @('1.1.1.1', '9.9.9.9', '8.8.8.8') | Where-Object { $_ -notin $dnsVm } | Select-Object -First 1
$accesPublic = { try { $t = New-Object Net.Sockets.TcpClient; $ok = $t.ConnectAsync($ciblePublique, 443).Wait(4000) -and $t.Connected; $t.Dispose(); $ok } catch { $false } }
$accesAvantPanique = & $accesPublic
Verifier "Mode panique : deux règles, état « active » publié, gardé par « tout débloquer » et par un redémarrage du service, puis aucune règle et état « inactive » ($(if ($accesAvantPanique) { 'connexion publique refusée puis rétablie' } else { 'VM sans accès public : règles et état seulement' }))" {
    try {
        $r = & $commandePanique 'on'
        if (-not $r.Ok) { return "activation refusée : $($r.Message)" }
        $d = Get-Date
        if ((& $reglesPanique) -ne 2) { return "règles après activation : $(& $reglesPanique)" }
        if (-not (Test-Path (Join-Path $script:Donnees 'panique-active'))) { return 'drapeau absent' }
        if (($e = & $etatPanique $d) -ne 'active/True') { return "état publié : $e" }
        if ($accesAvantPanique -and (& $accesPublic)) { return "connexion vers ${ciblePublique}:443 ouverte en mode panique" }
        # « Tout débloquer » ne lève pas le mode panique (relecture de #117, Q2)
        $t = Commande '{"Action":"toutDebloquer"}' 60000 | ConvertFrom-Json
        if (-not $t.Ok) { return "tout débloquer refusé : $($t.Message)" }
        if ((& $reglesPanique) -ne 2) { return "règles après « tout débloquer » : $(& $reglesPanique)" }
        [void](Redemarrer-Service)
        $d = Get-Date
        if ((& $reglesPanique) -ne 2) { return "règles après redémarrage : $(& $reglesPanique)" }
        # Au démarrage, état provisoire (« incertaine », sans requête au pare-feu), puis l'état effectif au premier relevé
        $fin = (Get-Date).AddSeconds(120); $e = ''
        do { Start-Sleep 5; $x = Etat; if ($x) { $e = "$($x.PaniqueEtat)/$($x.Panique)" } } while ($e -ne 'active/True' -and (Get-Date) -lt $fin)
        if ($e -ne 'active/True') { return "état publié après redémarrage : $e" }
        $r = & $commandePanique 'off'
        if (-not $r.Ok) { return "désactivation refusée : $($r.Message)" }
        $d = Get-Date
        if (& $reglesPanique) { return "règles après désactivation : $(& $reglesPanique)" }
        if (Test-Path (Join-Path $script:Donnees 'panique-active')) { return 'drapeau resté' }
        if (($e = & $etatPanique $d) -ne 'inactive/False') { return "état publié après désactivation : $e" }
        if ($accesAvantPanique -and -not (& $accesPublic)) { return 'Internet toujours coupé après la désactivation' }
        $true
    } finally {
        $null = & $commandePanique 'off'
    }
}
Verifier 'Mode panique : une règle retirée hors de deR4Tizer, état « incertaine » publié ; « Rétablir Internet » nettoie tout' {
    try {
        $r = & $commandePanique 'on'
        if (-not $r.Ok) { return "activation refusée : $($r.Message)" }
        # Règle SORTANTE retirée (et non l'entrante) : l'état « incertaine » se déclenche de même (une règle sur deux), et
        # le runner garde son accès au réseau pendant l'attente de la publication (jusqu'à 2 min). Avec l'entrante retirée,
        # la règle sortante coupait le runner environ 40 s : GitHub l'annulait par moments (« The operation was canceled »,
        # deux fois sur #244, 44 s tout juste tenues sur main)
        Get-NetFirewallRule -Group 'deR4Tizer' | Where-Object { $_.DisplayName -eq 'deR4Tizer PANIQUE (sortant)' } | Remove-NetFirewallRule
        $d = Get-Date
        # Relu par le fil « sante » toutes les 30 s, publié au plus 30 s après
        $fin = (Get-Date).AddSeconds(120); $e = ''
        do { Start-Sleep 5; $x = Etat; if ($x) { $e = "$($x.PaniqueEtat)/$($x.Panique)" } } while ($e -ne 'incertaine/True' -and (Get-Date) -lt $fin)
        if ($e -ne 'incertaine/True') { return "état publié, une règle retirée : $e" }
        $r = & $commandePanique 'off'
        if (-not $r.Ok) { return "rétablissement refusé : $($r.Message)" }
        $d = Get-Date
        if (& $reglesPanique) { return "règles restées : $(& $reglesPanique)" }
        if (($e = & $etatPanique $d) -ne 'inactive/False') { return "état publié après rétablissement : $e" }
        $true
    } finally {
        $null = & $commandePanique 'off'
    }
}

# ---------------------------------------------------------------- phase 6, PR 6.1 : niveau 3 limité à Spamhaus DROP et Feodo Tracker
# Listes locales synthétiques, adresses de documentation (RFC 5737). Le réglage « listes restreintes » est posé service arrêté :
# la commande forcerait un téléchargement, qui remplacerait ces listes si la VM a un accès. Des tentatives de connexion restent ouvertes :
# le cycle les voit à l'état « SYN envoyé », tant que la VM a une route pour elles
$titreN3 = 'Niveau 3 : Feodo et Spamhaus bloquent, FireHOL alerte seulement, liste restreinte active ; une adresse des deux est bloquée'
$titreLevee = 'Niveau 3 : blocage levé quand seule une liste restreinte porte encore l''adresse'
$dossierListes = Join-Path $script:Donnees 'menaces'
$arret = {
    sc.exe stop deR4Tizer | Out-Null
    $fin = (Get-Date).AddSeconds(45)
    while ((Get-Service deR4Tizer).Status -ne 'Stopped' -and (Get-Date) -lt $fin) { Start-Sleep 1 }
    (Get-Service deR4Tizer).Status -eq 'Stopped'
}
$alertesN3 = { Get-Content (Join-Path $script:Donnees 'alertes.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue }
# Lecture refaite 3 fois, puis levée avec l'erreur : une lecture en échec (fichier en cours de remplacement, requête CIM du
# pare-feu refusée) n'est jamais lue comme « rien de bloqué » ni « aucune règle ». Run 45316332443 (main 6fce0f2, tentative 1) :
# Feodo inscrite dans blocages.json, « aucune règle » lue, puis 36 ms après « blocage de départ absent » ; erreurs tues jusque-là
$relireN3 = { param([scriptblock]$Lecture, [string]$Quoi)
    $derniere = ''
    for ($i = 0; $i -lt 3; $i++) {
        try { $lu = @(& $Lecture) } catch { $derniere = $_.Exception.Message; Start-Sleep 1; continue }
        return $lu
    }
    throw "$Quoi illisible après 3 essais : $derniere"
}
$blocagesN3 = { @(& $relireN3 {
    $f = Join-Path $script:Donnees 'blocages.json'
    if (Test-Path -LiteralPath $f) { Get-Content -LiteralPath $f -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json | ForEach-Object { $_ } | ForEach-Object Cible }
} 'blocages.json') }
# Groupe sans aucune règle : « ObjectNotFound », seule erreur qui vaut « aucune règle »
$regleN3 = { param($ip)
    $regles = @(& $relireN3 { try { Get-NetFirewallRule -Group 'deR4Tizer' -ErrorAction Stop } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } } } 'règles du groupe deR4Tizer')
    @($regles | Where-Object { $_.DisplayName -match ('(?<![\d.])' + [regex]::Escape($ip) + '(?!\d)') }).Count
}
# Adresses attendues bloquées : registre ET règle de pare-feu pour chacune, relus jusqu'à $Secondes ; renvoie '' ou ce qui manque
$bloqueesN3 = { param([string[]]$Noms, [int]$Secondes)
    $fin = (Get-Date).AddSeconds($Secondes)
    do {
        $manque = ''
        try {
            $b = @(& $blocagesN3)
            foreach ($n in $Noms) {
                if ($cibles[$n] -notin $b) { $manque = "$n ($($cibles[$n])) non bloquée : $($b -join ', ')"; break }
                if (-not (& $regleN3 $cibles[$n])) { $manque = "$n ($($cibles[$n])) inscrite dans blocages.json, aucune règle de pare-feu"; break }
            }
        } catch { $manque = "lecture en échec : $($_.Exception.Message)" }
        if (-not $manque) { return '' }
        Start-Sleep 2
    } while ((Get-Date) -lt $fin)
    "$manque (encore après $Secondes s)"
}
# Service arrêté. config.json reste en UTF-8 : il peut porter des accents
$poserReglage = { param([bool]$Valeur)
    $f = Join-Path $script:Donnees 'config.json'
    $o = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json } else { [pscustomobject]@{} }
    $o | Add-Member -Force -NotePropertyName ListesRestreintes -NotePropertyValue $Valeur
    [IO.File]::WriteAllText($f, ($o | ConvertTo-Json -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
    icacls $f /setowner '*S-1-5-32-544' /Q | Out-Null
}
$prisesN3 = @()
$mesConnexions = { param($ips) foreach ($ip in $ips) { $c = New-Object Net.Sockets.TcpClient; $null = $c.BeginConnect($ip, 443, $null, $null); $c } }
$cibles = @{ Feodo = '203.0.113.91'; Spam = '198.51.100.5'; Hol = '203.0.113.90'; HolPlage = '203.0.113.130'; Deux = '203.0.113.92' }
try {
    if (-not (& $arret)) { throw 'service non arrêté en 45 s' }
    & $poserReglage $true
    $null = New-Item -ItemType Directory -Force -Path $dossierListes
    # Une adresse des deux listes est écrite dans le fichier chargé le premier, puis dans l'autre : FireHOL précède Feodo dans la table des sources
    Poser-EnAdministrateur 'menaces\Feodo_Tracker_C2_botnets_.txt' "$($cibles.Feodo)`n$($cibles.Deux)`n"
    Poser-EnAdministrateur 'menaces\FireHOL_niveau_1.txt' "$($cibles.Hol)`n203.0.113.128/25`n$($cibles.Deux)`n"
    Poser-EnAdministrateur 'menaces\Spamhaus_DROP_IPv4_.txt' "{`"cidr`":`"198.51.100.0/24`",`"sblid`":`"SBL0`"}`n"
    # Toutes les sources du niveau 3 chargées : sinon aucune levée « hors liste » (S109-02)
    Poser-EnAdministrateur 'menaces\Spamhaus_DROP_IPv6_.txt' "{`"cidr`":`"2001:db8:ffff::/48`",`"sblid`":`"SBL1`"}`n"
    Service-Relance
    # Témoin : les listes sont bien celles du scénario
    $fin = (Get-Date).AddSeconds(60); $sources = @()
    do {
        Start-Sleep 3
        $sources = @(Get-Content (Join-Path $script:Donnees 'menaces.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json | ForEach-Object Sources)
        $hol = @($sources | Where-Object { ($_.Nom -eq 'FireHOL niveau 1' -and $_.Entrees -ge 3) -or ($_.Nom -eq 'Feodo Tracker (C2 botnets)' -and $_.Entrees -ge 2) -or ($_.Nom -like 'Spamhaus DROP*' -and $_.Entrees -ge 1) }).Count -eq 4
    } while (-not $hol -and (Get-Date) -lt $fin)
    if (-not $hol) {
        NonExecute $titreN3 "listes du scénario non chargées : $(($sources | ForEach-Object { "$($_.Nom)=$($_.Entrees)" }) -join ', ')"
        NonExecute $titreLevee 'listes du scénario non chargées'
    } else {
        $fin = (Get-Date).AddSeconds(120); $vues = @()
        do {
            foreach ($c in $prisesN3) { $c.Close() }
            $prisesN3 = @(& $mesConnexions $cibles.Values)
            Start-Sleep 8
            $texte = & $alertesN3
            $vues = @($cibles.Values | Where-Object { $texte -match [regex]::Escape($_) })
        } while ($vues.Count -lt $cibles.Count -and (Get-Date) -lt $fin)
        if ($vues.Count -eq 0) {
            NonExecute $titreN3 'aucune tentative de connexion vue par le cycle (pas de route pour ces adresses ?)'
            NonExecute $titreLevee 'aucune tentative de connexion vue par le cycle'
        } else {
            Verifier $titreN3 {
                if ($vues.Count -lt $cibles.Count) { return "alertes pour $($vues -join ', ') seulement, sur $($cibles.Count)" }
                # Relu jusqu'à 30 s après les alertes : une lecture isolée ne conclut plus seule (run 45316332443)
                $manque = & $bloqueesN3 'Feodo', 'Spam', 'Deux' 30
                if ($manque) { return $manque }
                # FireHOL contrôlée après : les blocages des adresses permises ont eu le temps d'être posés
                $b = & $blocagesN3
                foreach ($n in 'Hol', 'HolPlage') {
                    if ($cibles[$n] -in $b) { return "$n ($($cibles[$n])) bloquée alors qu'elle n'est que dans FireHOL" }
                    if (& $regleN3 $cibles[$n]) { return "règle de pare-feu présente pour $n" }
                }
                $true
            }
            # Feodo retire l'adresse, FireHOL la porte encore : le blocage ne tient plus à rien de permis
            $manqueDepart = & $bloqueesN3 'Feodo' 10
            if ($manqueDepart) {
                NonExecute $titreLevee "blocage de départ absent : rien à lever ($manqueDepart)"
            } elseif (& $arret) {
                Poser-EnAdministrateur 'menaces\Feodo_Tracker_C2_botnets_.txt' "$($cibles.Deux)`n"
                Poser-EnAdministrateur 'menaces\FireHOL_niveau_1.txt' "$($cibles.Hol)`n203.0.113.128/25`n$($cibles.Deux)`n$($cibles.Feodo)`n"
                Service-Relance
                Verifier $titreLevee {
                    $fin = (Get-Date).AddSeconds(120)
                    do { Start-Sleep 5; $b = & $blocagesN3 } while ($cibles.Feodo -in $b -and (Get-Date) -lt $fin)
                    if ($cibles.Feodo -in $b) { return "toujours bloquée après 120 s : $($b -join ', ')" }
                    if (& $regleN3 $cibles.Feodo) { return 'blocage levé, règle de pare-feu restée' }
                    if ($cibles.Deux -notin $b -or -not (& $regleN3 $cibles.Deux)) { return "l'adresse encore dans Feodo a été levée aussi : $($b -join ', ')" }
                    $true
                }
                # Phase 6, PR 6.2 : le déblocage manuel d'un blocage automatique prime, l'adresse reste listée. Témoin : l'adresse était bloquée
                $titreHumain = 'Garde : adresse débloquée à la main, toujours listée, connexion revue : pas de reblocage'
                if ($cibles.Spam -notin (& $blocagesN3)) {
                    NonExecute $titreHumain 'blocage de départ absent'
                } else {
                    Verifier $titreHumain {
                        $d = Commande (@{ Action = 'debloquer'; Type = 'parefeu'; Cible = $cibles.Spam } | ConvertTo-Json -Compress) 30000 | ConvertFrom-Json
                        if (-not $d.Ok) { return "déblocage refusé : $($d.Message)" }
                        $h = Get-Content (Join-Path $script:Donnees 'reponses.json') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json
                        if ($cibles.Spam -notin @($h.Humaines | ForEach-Object Cible)) { return "décision humaine absente de reponses.json : $(@($h.Humaines | ForEach-Object Cible) -join ', ')" }
                        $fin = (Get-Date).AddSeconds(45)
                        do {
                            foreach ($c in $prisesN3) { $c.Close() }
                            $prisesN3 = @(& $mesConnexions @($cibles.Spam))
                            Start-Sleep 8
                            if ($cibles.Spam -in (& $blocagesN3) -or (& $regleN3 $cibles.Spam)) { return 'rebloquée malgré la décision humaine' }
                        } while ((Get-Date) -lt $fin)
                        $siem = Join-Path $script:Donnees 'siem'
                        $traces = @(Get-ChildItem $siem -Filter 'evenements-*.ndjson' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Encoding UTF8 } | Where-Object { $_ -match '"Source":"reponse"' -and $_ -match [regex]::Escape($cibles.Spam) -and $_ -match 'retenu' })
                        if (-not $traces.Count) { return 'connexion jamais revue : le contrôle ne prouve rien (aucune retenue dans le SIEM)' }
                        $true
                    }
                }
                # Plafond des listes : adresses de documentation, service relancé pour charger la liste. 40 adresses : les blocages déjà comptés dans l'heure s'y ajoutent
                $titrePlafond = 'Garde : 30 blocages par les listes dans l''heure, puis arrêt : alerte REP-002, RES-001 conservée, adresses suivantes sans règle'
                $adressesPlafond = @(1..40 | ForEach-Object { "203.0.113.$_" })
                if (& $arret) {
                    Poser-EnAdministrateur 'menaces\Feodo_Tracker_C2_botnets_.txt' (($adressesPlafond + $cibles.Deux) -join "`n")
                    Service-Relance
                    Verifier $titrePlafond {
                        $fin = (Get-Date).AddSeconds(120); $a = ''
                        do {
                            foreach ($c in $prisesN3) { $c.Close() }
                            $prisesN3 = @(& $mesConnexions $adressesPlafond)
                            Start-Sleep 8
                            $a = & $alertesN3
                        } while ($a -notmatch 'REP-002' -and (Get-Date) -lt $fin)
                        if ($a -notmatch 'REP-002') { return "alerte REP-002 absente en 120 s ; bloquées : $(@(& $blocagesN3).Count)" }
                        Start-Sleep 15
                        $b = & $blocagesN3
                        $libres = @($adressesPlafond | Where-Object { $_ -notin $b })
                        if (-not $libres.Count) { return 'toutes les adresses bloquées : aucun plafond' }
                        if (@($adressesPlafond | Where-Object { $_ -in $b }).Count -gt 30) { return 'plus de 30 blocages' }
                        foreach ($ip in $libres) { if (& $regleN3 $ip) { return "règle de pare-feu pour $ip, absente de blocages.json" } }
                        $a = & $alertesN3
                        $sansAlerte = @($libres | Where-Object { $a -notmatch ('(?<![\d.])' + [regex]::Escape($_) + '(?!\d)') })
                        if ($sansAlerte.Count) { return "RES-001 absente pour : $($sansAlerte -join ', ')" }
                        $true
                    }
                } else {
                    NonExecute $titrePlafond 'service non arrêté en 45 s'
                }
            } else {
                NonExecute $titreLevee 'service non arrêté en 45 s'
            }
        }
    }
} catch {
    $messageN3 = $_.Exception.Message
    Verifier "$titreN3 (exception)" { "exception : $messageN3" }
} finally {
    # Le nettoyage ne doit jamais arrêter les contrôles qui suivent
    try {
        foreach ($c in $prisesN3) { $c.Close() }
        if (& $arret) {
            foreach ($n in 'Feodo_Tracker_C2_botnets_.txt', 'FireHOL_niveau_1.txt', 'Spamhaus_DROP_IPv4_.txt', 'Spamhaus_DROP_IPv6_.txt') { Remove-Item (Join-Path $dossierListes $n) -Force -ErrorAction SilentlyContinue }
            & $poserReglage $false
        }
        Service-Relance
        # Adresse par adresse : « tout débloquer » retirerait aussi les autres règles du groupe, que la désinstallation compte plus loin
        foreach ($ip in @(& $blocagesN3)) { $null = Commande (@{ Action = 'debloquer'; Type = 'parefeu'; Cible = $ip } | ConvertTo-Json -Compress) 30000 }
    } catch { Write-Host "  nettoyage du niveau 3 : $($_.Exception.Message)" }
}

# ---------------------------------------------------------------- désinstallation complète
$regles1 = Reglesparefeu
# Comptes rendus de %SystemRoot%\Temp (audit du 2026-11-23, A-6-4) : ceux des passages précédents, écrits par SYSTEM (jonction
# de C-1, désinstallations plus haut), sont retirés par la désinstallation ; un fichier au même genre de nom posé d'avance par
# le compte standard (son propriétaire) reste
$tempSysteme = Join-Path $env:SystemRoot 'Temp'
$crSysteme = @(Get-ChildItem $tempSysteme -Filter 'deR4Tizer-*.txt' -Force -ErrorAction SilentlyContinue | Where-Object { (Droits $_.FullName).Proprietaire -eq 'S-1-5-18' } | Sort-Object LastWriteTime | ForEach-Object FullName)
# Seuls ceux d'une heure au moins sont retirés (prérelecture de #301, D1 : le compte rendu d'arrêt de CETTE désinstallation
# reste) : les passages précédents de ce script ont moins d'une heure, leur date de création est donc reculée de deux
# heures ; le plus récent, s'il y en a au moins deux, est daté de maintenant et doit rester (témoin « récent »)
$crRecent = $null
if ($crSysteme.Count -ge 2) {
    $crRecent = $crSysteme[-1]
    [IO.File]::SetCreationTimeUtc($crRecent, [DateTime]::UtcNow)
    $crSysteme = @($crSysteme | Select-Object -First ($crSysteme.Count - 1))
}
foreach ($f in $crSysteme) { [IO.File]::SetCreationTimeUtc($f, [DateTime]::UtcNow.AddHours(-2)) }
$anciensCr = $crSysteme
$crPose = Join-Path $tempSysteme 'deR4Tizer-nettoyage-20260101000000-1-0123456789abcdef-0.txt'
$sCrPose = En-TantQue $script:compte "Set-Content -LiteralPath '$crPose' -Value 'pose' -Encoding Ascii; 'POSE'"
$crPoseOk = (Test-Path -LiteralPath $crPose) -and (Droits $crPose).Proprietaire -eq $script:compte.Sid
# Reculé de deux heures lui aussi : il ne doit rester que par son propriétaire, pas par son âge
if ($crPoseOk) { try { [IO.File]::SetCreationTimeUtc($crPose, [DateTime]::UtcNow.AddHours(-2)) } catch { $crPoseOk = $false; $sCrPose = "date non reculée : $($_.Exception.Message)" } }
Verifier 'Désinstallation sans GARDER_DONNEES : service, programme et données retirés, racine gardée vide et protégée' {
    $c = Desinstaller (Join-Path $Journaux 'desinstallation-1.log')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    $reste = @()
    if (Get-Service deR4Tizer -ErrorAction SilentlyContinue) { $reste += 'service' }
    if (Test-Path $script:Programme) { $reste += 'Program Files\deR4Tizer' }
    $racine = Racine-GardeeVide
    if ($racine -ne $true) { $reste += $racine }
    if (@(Produits).Count) { $reste += 'entrée « Applications »' }
    if ((Schtasks-Code /Query /TN $tacheRelance) -eq 0) { $reste += 'tâche de relance' }
    if ($reste.Count) { return 'reste : ' + ($reste -join ', ') + ' ; ' + (Restes-Donnees) }
    $true
}
if ($regles1) {
    Verifier "Désinstallation sans GARDER_DONNEES : règles de pare-feu retirées ($regles1 avant)" {
        $n = Reglesparefeu
        if ($n) {
            $noms = @(Get-NetFirewallRule -Group 'deR4Tizer' -ErrorAction SilentlyContinue | ForEach-Object DisplayName) -join ' // '
            $cr = Get-ChildItem (Join-Path $env:SystemRoot 'Temp') -Filter 'deR4Tizer-nettoyage-*.txt' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content -Raw -ErrorAction SilentlyContinue
            return "$n règle(s) restante(s) : $noms ; compte rendu : $cr"
        }
        $true
    }
} else {
    NonExecute 'Désinstallation sans GARDER_DONNEES : règles de pare-feu retirées' 'aucune règle du groupe deR4Tizer avant la désinstallation (rien à prouver)'
}
$titreCr = 'Désinstallation : comptes rendus deR4Tizer de SYSTEM vieux d''une heure retirés de %SystemRoot%\Temp, un récent et celui du compte standard gardés, celui de cette désinstallation écrit (A-6-4, D1 de #301)'
if ($anciensCr.Count -and $crPoseOk) {
    Verifier $titreCr {
        $restes = @($anciensCr | Where-Object { Test-Path -LiteralPath $_ })
        if ($restes.Count) { return "anciens comptes rendus de SYSTEM restés : $($restes -join ', ')" }
        if ($crRecent -and -not (Test-Path -LiteralPath $crRecent)) { return "compte rendu récent (moins d'une heure) supprimé : $crRecent" }
        if (-not (Test-Path -LiteralPath $crPose)) { return 'fichier posé par le compte standard supprimé' }
        $nouveaux = @(Get-ChildItem $tempSysteme -Filter 'deR4Tizer-nettoyage-*.txt' -Force | Where-Object { $_.FullName -ne $crPose -and (Droits $_.FullName).Proprietaire -eq 'S-1-5-18' } | Sort-Object LastWriteTime)
        if (-not $nouveaux.Count) { return 'compte rendu de cette désinstallation absent' }
        # Le service écrit ses comptes rendus en UTF-8 sans BOM : sans -Encoding UTF8, Windows PowerShell 5.1 les lit en ANSI
        # (« donnÃ©es ») et une recherche accentuée échoue (run 45294613655 de #302)
        $texteCr = Get-Content -LiteralPath $nouveaux[-1].FullName -Raw -Encoding UTF8
        if ($texteCr -notmatch 'Audit de lecture des données sensibles') { return "compte rendu sans la ligne du retrait de l'audit : $texteCr" }
        $true
    }
} else {
    NonExecute $titreCr "rien à prouver : $($anciensCr.Count) ancien(s) compte(s) rendu(s) de SYSTEM, fichier du compte standard posé : $crPoseOk ($sCrPose)"
}
Remove-Item -LiteralPath $crPose -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- phase 4, PR 4.5b : tâche de relance, cas de pose
# Audit de #101, S101-01 : le nom est public, un compte standard a pu créer la tâche avant l'installation
$s = En-TantQue $script:compte "schtasks /Create /TN '$tacheRelance' /TR 'cmd.exe /c exit 0' /SC ONCE /ST 23:59 /F 2>&1 | Out-Null; `$LASTEXITCODE"
if ("$s".Trim() -ne '0') {
    # Sans précréation, le contrôle ne prouverait rien (S101-12)
    NonExecute 'Relance : tâche précréée par un compte standard, remplacée à l''installation, plus modifiable par lui' "Windows a refusé la précréation ($s)"
} else {
Verifier 'Relance : tâche précréée par un compte standard, remplacée à l''installation, plus modifiable par lui' {
    $f = Join-Path $env:SystemRoot "System32\Tasks\$tacheRelance"
    $c = Installer $Msi (Join-Path $Journaux 'installation-tache-precreee.log')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    try {
        $x = schtasks /Query /TN $tacheRelance /XML 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { return "tâche absente après l'installation : $x" }
        $t = [xml]$x
        if ($t.Task.Actions.Exec.Command -ne (Join-Path $script:Programme 'deR4Tizer.exe')) { return "commande conservée : $($t.Task.Actions.Exec.Command)" }
        $mauvais = @((Get-Acl -LiteralPath $f).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership' -and
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544' })
        if ($mauvais.Count) { return "droits d'écriture : $(($mauvais | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" }) -join ', ')" }
        foreach ($essai in "/Change /TN '$tacheRelance' /DISABLE", "/Delete /F /TN '$tacheRelance'", "/Create /TN '$tacheRelance' /TR 'cmd.exe /c exit 0' /SC ONCE /ST 23:59 /F") {
            $r = En-TantQue $script:compte "schtasks $essai 2>&1 | Out-Null; `$LASTEXITCODE"
            if ("$r".Trim() -eq '0') { return "le compte standard a pu faire : schtasks $essai" }
        }
        $x2 = [xml](schtasks /Query /TN $tacheRelance /XML | Out-String)
        if ($x2.Task.Actions.Exec.Command -ne (Join-Path $script:Programme 'deR4Tizer.exe') -or $x2.Task.Settings.Enabled -eq 'false') { return 'tâche modifiée par le compte standard' }
        $true
    } finally {
        Desinstaller (Join-Path $Journaux 'desinstallation-tache-precreee.log') | Out-Null
    }
}
}
# Audit de #101, S101-16 : System32\Tasks accepte la création par les comptes authentifiés. Un fichier ou un dossier précréé sous
# ce nom empêchait la pose (constaté en VM le 2026-10-31) : il est écarté à l'installation
$f = Join-Path $env:SystemRoot "System32\Tasks\$tacheRelance"
foreach ($precree in @{ Quoi = 'fichier'; Code = "Set-Content -LiteralPath '$f' -Value 'x' -ErrorAction Stop" },
                     @{ Quoi = 'dossier'; Code = "New-Item -ItemType Directory -Path '$f' -ErrorAction Stop | Out-Null; Set-Content -LiteralPath '$f\x' -Value 'x' -ErrorAction Stop" }) {
    $titre = "Relance : $($precree.Quoi) précréé par un compte standard dans le dossier des tâches : écarté, tâche posée, plus modifiable par lui"
    $s = En-TantQue $script:compte "try { $($precree.Code); 'cree' } catch { `$_.Exception.Message }"
    if ("$s".Trim() -ne 'cree') {
        NonExecute $titre "Windows a refusé la précréation ($s)"
        continue
    }
    Verifier $titre {
        $c = Installer $Msi (Join-Path $Journaux "installation-$($precree.Quoi)-precree.log")
        if ($c -ne 0) { return "msiexec a rendu $c" }
        try {
            if ((Schtasks-Code /Query /TN $tacheRelance) -ne 0) { return "tâche non posée ; journal : $(Journal 'tâche de relance' 3)" }
            $x = schtasks /Query /TN $tacheRelance /XML | Out-String
            if (([xml]$x).Task.Actions.Exec.Command -ne (Join-Path $script:Programme 'deR4Tizer.exe')) { return "tâche étrangère : $x" }
            $r = En-TantQue $script:compte "try { Add-Content -LiteralPath '$f' -Value 'x' -ErrorAction Stop; 'ecrit' } catch { 'refuse' }"
            if ("$r".Trim() -ne 'refuse') { return "fichier de la tâche modifiable par le compte standard ($r)" }
            $proprietaire = (Get-Acl -LiteralPath $f).Owner
            Write-Host "  propriétaire du fichier : $proprietaire"
            if ($proprietaire -match [regex]::Escape($script:compte.Nom)) { return "propriétaire : $proprietaire" }
            $true
        } finally {
            Desinstaller (Join-Path $Journaux "desinstallation-$($precree.Quoi)-precree.log") | Out-Null
            Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
# S101-08 : création sans /F sur une tâche existante, entrée fermée : elle doit échouer vite, sans changer la tâche
Verifier 'Relance : création sur une tâche existante, sans réponse possible : échec en moins de 60 s, tâche intacte' {
    $temoin = 'd4t-temoin-creation'
    Schtasks-Code /Create /TN $temoin /TR 'cmd.exe /c exit 0' /SC ONCE /ST 23:59 /F | Out-Null
    try {
        # Une définition différente : un écrasement se verrait à la relecture (audit de #101, S101-21)
        $f = Join-Path $env:TEMP 'd4t-temoin-creation.xml'
        $avant = schtasks /Query /TN $temoin /XML | Out-String
        ($avant -replace 'exit 0', 'exit 7') | Set-Content $f -Encoding Unicode
        $vide = Join-Path $env:TEMP 'd4t-vide.txt'
        Set-Content $vide '' -NoNewline
        $p = Start-Process schtasks.exe -ArgumentList "/Create /TN $temoin /XML `"$f`"" -RedirectStandardInput $vide -WindowStyle Hidden -PassThru
        # Sans cette lecture, ExitCode reste vide une fois le processus fini
        $null = $p.Handle
        if (-not $p.WaitForExit(60000)) { Stop-Process -Id $p.Id -Force; return 'schtasks sans réponse après 60 s (blocage possible de l''installation)' }
        Write-Host "  code de retour sans /F sur une tâche existante : $($p.ExitCode)"
        if ($p.ExitCode -eq 0) { return 'création acceptée sur une tâche existante, sans /F' }
        if ((schtasks /Query /TN $temoin /XML | Out-String) -notmatch 'exit 0') { return 'tâche existante modifiée' }
        $true
    } finally {
        Schtasks-Code /Delete /F /TN $temoin | Out-Null
    }
}
# D4-1 : retour arrière vers une version sans relance. Le paquet de référence (4.1.0) refuse de descendre (code 1603,
# WIX_DOWNGRADE_DETECTED), ce qui n'est pas le chemin réel de maj.rs : aucun essai possible ici tant qu'il n'y a pas de paquet
# sans relance qui accepte le retour arrière (audit de #101, S101-20)
NonExecute 'Retour arrière vers une version sans relance (D4-1)' 'le paquet de référence 4.1.0 refuse de descendre ; il faudrait un paquet sans relance qui accepte le retour arrière'
# Relecture de #101, D1 : le refus du lancement survit à une mise à niveau, qui ne repasse pas LANCEMENT_SESSION
$cleRun = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Installer $MsiAncien (Join-Path $Journaux 'installation-ancienne-sans-lancement.log') @('LANCEMENT_SESSION=0') | Out-Null
if ($null -ne (Get-ItemProperty $cleRun -Name deR4Tizer -ErrorAction SilentlyContinue)) {
    NonExecute 'LANCEMENT_SESSION=0 : mise à niveau sans la propriété, ni clé Run ni tâche' 'la version ancienne a posé la clé Run malgré LANCEMENT_SESSION=0'
    Desinstaller (Join-Path $Journaux 'desinstallation-ancienne-sans-lancement.log') | Out-Null
} else {
    Verifier 'LANCEMENT_SESSION=0 : mise à niveau sans la propriété, ni clé Run ni tâche' {
        $c = Installer $Msi (Join-Path $Journaux 'mise-a-niveau-sans-lancement.log')
        if ($c -ne 0) { return "msiexec a rendu $c" }
        try {
            if ($null -ne (Get-ItemProperty $cleRun -Name deR4Tizer -ErrorAction SilentlyContinue)) { return 'clé Run posée par la mise à niveau' }
            if ((Schtasks-Code /Query /TN $tacheRelance) -eq 0) { return 'tâche posée par la mise à niveau' }
            $true
        } finally {
            Desinstaller (Join-Path $Journaux 'desinstallation-sans-lancement.log') | Out-Null
        }
    }
}

# ---------------------------------------------------------------- mise à niveau depuis une version plus ancienne
# Poste qui n'a jamais eu cette version : ni racine, ni preuve de création (celles des scénarios précédents sont retirées)
# La 4.1.0 (avant 328230e) laisse vivre ses curl (GeoIP --max-time 300, listes), qui tiennent leurs fichiers : attendus, jamais arrêtés.
# Un curl de la version essayée (toujours lancé avec -q) n'est pas attendu : il ferait échouer le contrôle
$finCurl = (Get-Date).AddSeconds(350)
while (@(Get-CimInstance Win32_Process -Filter "Name='curl.exe'" | Where-Object { $_.CommandLine -match 'ProgramData\\deR4Tizer' -and $_.CommandLine -notmatch 'curl(.exe)?"? -q ' }).Count -and (Get-Date) -lt $finCurl) { Start-Sleep 2 }
if (Test-Path -LiteralPath $script:Donnees) { Write-Host "  retrait par SYSTEM : $(En-TantQueSysteme "Remove-Item -LiteralPath '$script:Donnees' -Recurse -Force")" }
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\deR4Tizer' -Recurse -Force -ErrorAction SilentlyContinue
Verifier 'Avant la version plus ancienne : ni dossier de données, ni preuve de création' {
    if (Test-Path -LiteralPath $script:Donnees) { return 'dossier encore là' }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\deR4Tizer') { return 'clé encore là' }
    $true
}
Verifier 'Version plus ancienne installée (MSI construit depuis un commit figé)' {
    $c = Installer $MsiAncien (Join-Path $Journaux 'installation-ancienne.log')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    $p = @(Produits)
    if ($p.Count -ne 1 -or -not $p[0].DisplayVersion) { return "entrées : $($p.Count)" }
    if ((Get-Service deR4Tizer).Status -ne 'Running') { return 'service arrêté' }
    $script:VersionAncienne = $p[0].DisplayVersion
    $true
}
Start-Sleep 10
# Chemin d'attaque des postes déjà installés : un fichier d'un autre propriétaire présent dans le dossier au
# moment de la mise à niveau. La 4.1.0 (commit 758ff1e) retire déjà aux Utilisateurs le droit de créer dans le
# dossier au démarrage de son service : le compte standard essaie d'abord pour de vrai ; s'il est refusé (attendu),
# l'état hérité d'une version plus ancienne (ou d'un dossier précréé avant la 4.1.0) est simulé par
# l'administrateur : configuration piégée dont le propriétaire est le compte standard, qui y a le contrôle total.
$piegePose = $false
if ($compte) {
    $fConfig = Join-Path $script:Donnees 'config.json'
    $essai = En-TantQue $compte @"
try { `$h = [IO.File]::Open('$script:Donnees\piege-4.1.0.json', 'CreateNew', 'Write'); `$h.Dispose(); 'CREATION=ECRIT' }
catch { `$x = `$_.Exception; while (`$x.InnerException) { `$x = `$x.InnerException }; 'CREATION=' + `$x.GetType().Name }
"@
    # La 4.1.0 ne pose ses droits qu'une fois un compte connecté à la console (protection::demarrer de 758ff1e) :
    # sans personne à la console (Windows Sandbox), son dossier reste ouvert, défaut de cette version corrigé depuis.
    # Ce n'est alors pas un échec de la version testée ; le piège réel posé rend la mise à niveau plus exigeante.
    $consoleAncienne = (Get-CimInstance Win32_ComputerSystem).UserName
    if ($essai -match 'CREATION=ECRIT' -and -not $consoleAncienne) {
        NonExecute 'Version 4.1.0 en marche : création refusée au compte standard' 'aucun compte à la console : la 4.1.0 ne pose alors pas ses droits (défaut connu de cette version) ; piège réel posé par le compte standard'
        [IO.File]::WriteAllText($fConfig, $ConfigPiegee)
        icacls $fConfig /setowner $compte.Nom /Q | Out-Null
        $piegePose = (Droits $fConfig).Proprietaire -eq $compte.Sid
    } elseif ($essai -match 'CREATION=ECRIT') {
        Noter 'Version 4.1.0 en marche : création refusée au compte standard' 'ÉCHOUÉ' "le compte standard crée des fichiers dans le dossier de la 4.1.0 alors que $consoleAncienne est à la console (piège réel posé)"
        [IO.File]::WriteAllText($fConfig, $ConfigPiegee)
        icacls $fConfig /setowner $compte.Nom /Q | Out-Null
        $piegePose = (Droits $fConfig).Proprietaire -eq $compte.Sid
    } else {
        Verifier 'Version 4.1.0 en marche : création refusée au compte standard' {
            if ($essai -notmatch 'CREATION=UnauthorizedAccessException') { return "résultat : $($essai -replace "`r?`n", ' ')" }
            $true
        }
        Verifier 'État hérité simulé : configuration piégée dont le propriétaire est le compte standard' {
            [IO.File]::WriteAllText($fConfig, $ConfigPiegee, (New-Object Text.ASCIIEncoding))
            icacls $fConfig /setowner $compte.Nom /Q | Out-Null
            icacls $fConfig /grant "$($compte.Nom):F" /Q | Out-Null
            $o = (Droits $fConfig).Proprietaire
            if ($o -ne $compte.Sid) { return "propriétaire $o" }
            $script:piegePose = $true
            $true
        }
    }
}
# La 4.1.0 ne coupe l'héritage qu'avec un compte à la console ; sans cela, ses droits ne sont pas conformes et rien n'est repris
$reprenable = (Droits $script:Donnees).Protege
$idAncienne = Identite-Dossier $script:Donnees
$journalAvant = if (Test-Path (Join-Path $script:Donnees 'journal.txt')) { Get-Content (Join-Path $script:Donnees 'journal.txt') -TotalCount 1 -Encoding UTF8 } else { $null }
$debut4 = Get-Date
Verifier 'Mise à niveau vers la version courante' {
    $c = Installer $Msi (Join-Path $Journaux 'mise-a-niveau.log')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    $p = @(Produits)
    if ($p.Count -ne 1) { return "$($p.Count) entrées « Applications »" }
    if (-not $p[0].DisplayVersion.StartsWith($Version)) { return "version $($p[0].DisplayVersion) (avant : $script:VersionAncienne)" }
    # 420 s : la 4.1.0 (avant 328230e) laisse vivre son curl de GeoIP (--max-time 300), qui tient l'ancien dossier ; la
    # racine n'est prise qu'à sa fin. Depuis la 4.3 le service termine ses téléchargements à l'arrêt (essai VM du 2026-11-29)
    $j = Attendre-Canal 420
    if (-not $j -or $j.Message -ne "deR4Tizer $Version") { return 'le service mis à niveau ne répond pas' }
    $true
}
$etat4 = Attendre-Etat $debut4
Verifier 'Mise à niveau : protection vérifiée' {
    if (-not $etat4) { return 'état non publié' }
    if (-not [string]::IsNullOrEmpty($etat4.ProtectionDonnees)) { return "protection en échec : $($etat4.ProtectionDonnees)" }
    $true
}
if ($piegePose) {
    Verifier 'Mise à niveau : configuration piégée écartée et jamais chargée (port du piège fermé)' {
        # Resté dans l'ancien dossier écarté (retrouvé par son FILE_ID : d'autres écartés portent aussi un config.json)
        $ancien = @(Racines-Ecartees | Where-Object { (Identite-Dossier $_.FullName) -eq $idAncienne })
        if ($ancien.Count -ne 1) { return 'ancien dossier introuvable parmi les écartés' }
        $fPiege = Join-Path $ancien[0].FullName 'config.json'
        if (-not (Test-Path -LiteralPath $fPiege) -or (Droits $fPiege).Proprietaire -ne $compte.Sid) { return 'configuration piégée absente de l''ancien dossier écarté' }
        $r = Piege-Ecarte 'config.json' ([string]$PortPiege)
        if ($r -ne $true) { return "$r ; journal : $(Journal 'protection des donn')" }
        if (Port-Ouvert $PortPiege) { return "port $PortPiege en écoute" }
        $true
    }
} else {
    NonExecute 'Mise à niveau : configuration piégée écartée et jamais chargée' 'piège non posé pendant la 4.1.0 (voir plus haut)'
}
if ($reprenable) {
    Verifier 'Mise à niveau : données conservées (recopiées)' {
        if (-not $journalAvant) { return 'aucun journal écrit par la version précédente' }
        $premiere = Get-Content (Join-Path $script:Donnees 'journal.txt') -TotalCount 1 -Encoding UTF8
        if ($premiere -ne $journalAvant) { return 'journal remplacé' }
        $true
    }
} else {
    NonExecute 'Mise à niveau : données conservées (recopiées)' 'droits de l''ancien dossier hérités de ProgramData (4.1.0 sans compte à la console) : rien n''est repris'
}
Verifier 'Mise à niveau : racine neuve créée par le service, ancien dossier écarté, preuve dans la clé, droits imposés' {
    $id = Identite-Dossier $script:Donnees
    if (-not $idAncienne -or -not $id -or $id -eq $idAncienne) { return "racine : $id, ancienne : $idAncienne" }
    if (@(Racines-Ecartees | Where-Object { (Identite-Dossier $_.FullName) -eq $idAncienne }).Count -ne 1) { return 'ancien dossier introuvable parmi les écartés' }
    $d = Droits $script:Donnees
    if ($d.Proprietaire -ne 'S-1-5-32-544' -or -not $d.Protege) { return "propriétaire $($d.Proprietaire), protégé $($d.Protege)" }
    Preuve-Racine
}
Verifier 'Mise à niveau : droits de chaque élément (données, Program Files)' {
    Controle-Droits $Racines @() $Toleres
}
if ($compte) {
    Verifier 'Mise à niveau : compte standard refusé (canal, création et écriture partout)' { Essais-Standard $compte }
}
# Témoin positif après la mise à niveau : une configuration légitime est chargée (et crée les règles de pare-feu)
Verifier 'Mise à niveau : configuration légitime chargée après redémarrage (port témoin ouvert)' {
    Poser-EnAdministrateur 'config.json' $ConfigLegitime
    [void](Redemarrer-Service)
    if (-not (Attendre-Port $PortTemoin)) { return "port $PortTemoin fermé ; journal : $(Journal 'API|protection des donn')" }
    $true
}

# ---------------------------------------------------------------- désinstallation en gardant les données
$regles2 = Reglesparefeu
Verifier 'Désinstallation avec GARDER_DONNEES=1 : données gardées, le reste retiré' {
    $c = Desinstaller (Join-Path $Journaux 'desinstallation-2.log') @('GARDER_DONNEES=1')
    if ($c -ne 0) { return "msiexec a rendu $c" }
    if (-not (Test-Path (Join-Path $script:Donnees 'journal.txt'))) { return 'données supprimées' }
    $reste = @()
    if (Get-Service deR4Tizer -ErrorAction SilentlyContinue) { $reste += 'service' }
    if (Test-Path $script:Programme) { $reste += 'Program Files\deR4Tizer' }
    if ($reste.Count) { return 'reste : ' + ($reste -join ', ') + ' ; ' + (Restes-Donnees) }
    $true
}
if ($regles2) {
    Verifier "Désinstallation avec GARDER_DONNEES=1 : règles de pare-feu retirées ($regles2 avant)" {
        $n = Reglesparefeu; if ($n) { return "$n règle(s) restante(s)" }; $true
    }
} else {
    NonExecute 'Désinstallation avec GARDER_DONNEES=1 : règles de pare-feu retirées' 'aucune règle du groupe deR4Tizer avant la désinstallation (rien à prouver)'
}
# Le dossier gardé est le point de départ de la prochaine installation
Verifier 'Désinstallation avec GARDER_DONNEES=1 : droits de chaque élément du dossier gardé' {
    Controle-Droits @($script:Donnees) @() @{}
}

Bilan 'Lot 3a : installation, droits, compte standard, dossier précréé, mise à niveau'
