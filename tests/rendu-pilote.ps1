# Rendu hors écran de la coquille du pilote WPF (U1, docs/roadmap/interface.md) : compile l'interface, construit la
# coquille sans l'afficher ni la montrer à l'écran (aucune capture d'écran, aucun service, aucune donnée), puis la rend
# en PNG par RenderTargetBitmap à 100, 125, 150 et 200 %, en français et en anglais. Les pages WinForms hébergées ne sont pas
# rendues ainsi (fenêtres Win32) : leur zone reste vide, les captures réelles en VM les montrent (tests\vm\captures.ps1).
# Contrôle aussi les décisions pures du pilote : contrastes des jetons, navigation complète.
# Usage (Windows PowerShell 5.1) : powershell -File tests\rendu-pilote.ps1 [-Depot <racine>] [-Sortie <dossier des PNG>]
param([string]$Depot = (Split-Path $PSScriptRoot), [string]$Sortie = '')
$ErrorActionPreference = 'Stop'
$src = Join-Path $Depot 'src'
$travail = Join-Path $env:TEMP ("d4t-pilote-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $travail | Out-Null
if (-not $Sortie) { $Sortie = Join-Path $travail 'rendus' }
New-Item -ItemType Directory -Force -Path $Sortie | Out-Null
$ko = 0
function Cas([string]$Nom, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { "RÉUSSI  $Nom" } else { "ÉCHOUÉ  $Nom $Detail"; $script:ko++ }
}
try {
    $out = Join-Path $travail 'interface.exe'
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
    & $csc /nologo /platform:anycpu /codepage:65001 /target:winexe /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll "/r:$wpf\PresentationFramework.dll" "/r:$wpf\PresentationCore.dll" "/r:$wpf\WindowsBase.dll" /r:System.Xaml.dll "/out:$out" "$src\Commun.cs" "$src\Langue.cs" "$src\Theme.cs" "$src\Gui.cs" "$src\Reglages.cs" "$src\Siem.cs" "$src\Incidents.cs" "$src\Reponses.cs" "$src\Trafic.cs" "$src\Reseau.cs" "$src\Fluent.cs" "/resource:$src\carte-pays.txt,carte-pays.txt" "/resource:$src\deR4Tizer.ico,deR4Tizer.ico"
    if ($LASTEXITCODE) { throw 'compilation' }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
    $asm = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($out))
    $t = { param($n) $asm.GetType("DeR4Tizer.$n") }
    $jetons = & $t 'Jetons'; $nav = & $t 'NavigationFluent'; $langue = & $t 'L'; $coquille = & $t 'Coquille'

    # Contrastes de la direction visuelle (WCAG : 4,5:1 pour le texte)
    $c = { param($a, $b) $jetons.GetMethod('Contraste').Invoke($null, @($jetons.GetField($a).GetValue($null), $jetons.GetField($b).GetValue($null))) }
    foreach ($paire in @('Texte', 'Fond'), @('Texte', 'Carte'), @('Texte', 'Surface'), @('TexteSecondaire', 'Fond'), @('TexteSecondaire', 'Carte'), @('TexteSurAccent', 'Accent'), @('Danger', 'Fond'), @('Attention', 'Fond'), @('Succes', 'Fond')) {
        $k = & $c $paire[0] $paire[1]
        Cas "contraste $($paire[0]) sur $($paire[1]) : $([math]::Round($k, 2)):1" ($k -ge 4.5)
    }

    # Navigation : Vue d'ensemble en tête, les 19 pages d'aujourd'hui une seule fois, Réponses, Santé, Réglages en bas
    $groupes = $nav.GetMethod('Groupes').Invoke($null, @())
    $cles = @($groupes | ForEach-Object { $_.Entrees } | ForEach-Object { $_.Cle })
    $attendues = "Vue d'ensemble", 'Connexions', 'Trafic', 'Alertes', 'Incidents', 'Événements', 'Détection', 'Réseau local', 'Chaînes', 'Vie privée',
        'Pare-feu', 'Démarrage auto', 'Baseline', 'Extensions', 'Blocages', 'Quarantaine', 'Réponses en cours', 'Menaces', 'Santé', 'Réglages', 'Navigation'
    Cas 'navigation : 21 entrées, chacune une fois (Navigation, phase 7)' ($cles.Count -eq 21 -and @($cles | Sort-Object -Unique).Count -eq 21) ($cles -join ', ')
    Cas 'navigation : toutes les pages d''aujourd''hui présentes' (@($attendues | Where-Object { $cles -notcontains $_ }).Count -eq 0)
    Cas 'navigation : Vue d''ensemble en tête' ($cles[0] -eq "Vue d'ensemble")
    Cas 'navigation : Réponses en cours, Santé, Réglages toujours visibles en bas' ((@($groupes[-1].Entrees | ForEach-Object { $_.Cle }) -join '|') -eq 'Réponses en cours|Santé|Réglages')
    Cas 'navigation : groupes titrés et traduits' ((@($groupes | ForEach-Object { $_.Titre } | Where-Object { $_ }) -join '|') -eq 'Surveillance|Protection|Système et confidentialité')
    $langue.GetField('En').SetValue($null, $true)
    $titresEn = @('Surveillance', 'Protection', 'Système et confidentialité', "Vue d'ensemble") | ForEach-Object { $langue.GetMethod('T').Invoke($null, @([string]$_)) }
    $langue.GetField('En').SetValue($null, $false)
    Cas 'navigation : traductions anglaises' (($titresEn -join '|') -eq 'Monitoring|Protection|System and privacy|Overview') ($titresEn -join '|')

    # Vue d'ensemble (U2) : textes de l'en-tête remis en casse de phrase, sigles et noms gardés ; phrase de tête
    $vue = & $t 'VueEnsembleFluent'; $pointT = & $t 'PointEtat'
    $phrase = { param($x) $vue.GetMethod('Phrase').Invoke($null, @([string]$x)) }
    foreach ($c in @(
            @('SERVICE EN LIGNE', 'Service en ligne'), @('DEFENDER OK', 'Defender OK'), @('CAM / MIC OFF', 'CAM / MIC OFF'),
            @('NOMS DES SITES INCONNUS (JOURNAL DNS INACTIF)', 'Noms des sites inconnus (journal DNS inactif)'),
            @('PC EXPOSÉ À INTERNET', 'PC exposé à Internet'), @('◉ PANIQUE : COUPER INTERNET', 'Panique : couper Internet'),
            @('PROCESSUS : WMI', 'Processus : WMI'), @('Listes de menaces : 1 234 IP', 'Listes de menaces : 1 234 IP'),
            @('WEBCAM : chrome.exe', 'WEBCAM : chrome.exe'), @('', ''))) {
        $r = & $phrase $c[0]
        Cas "Vue d'ensemble : « $($c[0]) » devient « $($c[1]) »" ($r -ceq $c[1]) "obtenu « $r »"
    }
    # Textes venus du service neutralisés avant affichage (relecture de #134, D1) : inversion du sens d'écriture, largeur
    # nulle, retour à la ligne, contrôle
    $affichable = { param($x) $vue.GetMethod('Affichable').Invoke($null, @([string]$x)) }
    $piege = "WEBCAM : evil" + [char]0x202E + "gpj.exe" + [char]0x200B + "`r`nDEFENDER OK" + [char]7
    $neutre = & $affichable $piege
    Cas "Vue d'ensemble : texte du service neutralisé (U+202E, largeur nulle, retours à la ligne, contrôle)" (-not ($neutre -match "[‮​\r\n\u0007]") -and $neutre.StartsWith('WEBCAM : evil')) "obtenu « $neutre »"
    $lignes2 = $vue.GetMethod('Lignes').Invoke($null, @([string]("○ a" + [char]0x202E + "b`r`n○ c`nd")))
    Cas "Vue d'ensemble : texte de plusieurs lignes neutralisé ligne par ligne, retours à la ligne gardés" ($lignes2 -eq "○ a?b`n○ c`nd") "obtenu « $lignes2 »"
    $statutSrc = [IO.File]::ReadAllText("$src\Gui.cs")
    Cas "Vue d'ensemble : faits, ligne d'état et bouton passent par Visible côté source" ($statutSrc.Contains('Texte = VueEnsembleFluent.Affichable(p.Texte)') -and $statutSrc.Contains('public string Statut() { return Canal.Visible(statut.Text); }') -and $statutSrc.Contains('return VueEnsembleFluent.Affichable(btnPanique.Text)') -and $statutSrc.Contains('foreach (var p in pastilles) p.Texte = Canal.Visible(p.Texte);'))
    $points = { param([int[]]$g) $l = [Activator]::CreateInstance([Collections.Generic.List``1].MakeGenericType($pointT)); foreach ($x in $g) { $p = [Activator]::CreateInstance($pointT); $pointT.GetField('Gravite').SetValue($p, $x); $pointT.GetField('Texte').SetValue($p, 't'); $l.Add($p) }; , $l }
    $resume = { param($l) $args2 = [object[]]@($l, 0); $s = $vue.GetMethod('Resume').Invoke($null, $args2); "$s|$($args2[1])" }
    Cas "Vue d'ensemble : rien de publié, état inconnu en orange (jamais « en ordre »)" ((& $resume (& $points @())) -eq "État inconnu : rien n'est publié par le service pour l'instant.|1") (& $resume (& $points @()))
    Cas "Vue d'ensemble : un rouge l'emporte" ((& $resume (& $points @(0, 1, 2, 2))) -eq '2 points à traiter|2') (& $resume (& $points @(0, 1, 2, 2)))
    Cas "Vue d'ensemble : orange seul, « rien d'avéré »" ((& $resume (& $points @(0, 1))) -eq "Rien d'avéré, 1 point à surveiller|1") (& $resume (& $points @(0, 1)))
    Cas "Vue d'ensemble : tout en ordre, sans promesse" ((& $resume (& $points @(0, 0))) -eq 'Aucun problème relevé|0') (& $resume (& $points @(0, 0)))
    # Compteurs colorés de la navigation : ajoutés « à surveiller » (jamais « à traiter »), compteurs neutres ignorés
    $badges = [Activator]::CreateInstance([Collections.Generic.Dictionary``2].MakeGenericType([string], $pointT))
    foreach ($b in @(@('Baseline', '12%', 2), @('Démarrage auto', '2', 1), @('Alertes', '1', 0))) {
        $p = [Activator]::CreateInstance($pointT); $pointT.GetField('Texte').SetValue($p, $b[1]); $pointT.GetField('Gravite').SetValue($p, [int]$b[2]); $badges.Add($b[0], $p)
    }
    $avec = $vue.GetMethod('AvecCompteurs').Invoke($null, @((& $points @(0)), $badges, $null))
    $lu = @($avec | ForEach-Object { "$($pointT.GetField('Texte').GetValue($_))=$($pointT.GetField('Gravite').GetValue($_))" }) -join '|'
    Cas "Vue d'ensemble : compteurs colorés de la navigation à surveiller, jamais à traiter" ($lu -eq 't=0|Réglages de sécurité recommandés : 12% appliqués=1|Démarrage auto : 2=1') $lu
    Cas "Vue d'ensemble : avec un compteur rouge, la tête n'est plus « aucun problème »" ((& $resume $avec) -eq "Rien d'avéré, 2 points à surveiller|1") (& $resume $avec)
    $langue.GetField('En').SetValue($null, $true)
    $deux = $vue.GetProperty('DeuxPoints').GetValue($null)
    $langue.GetField('En').SetValue($null, $false)
    Cas "Vue d'ensemble : deux-points sans espace avant en anglais, avec en français" ($deux -eq ': ' -and $vue.GetProperty('DeuxPoints').GetValue($null) -eq ' : ')

    # T-4 : alertes critiques non lues et incidents critiques non clos comptés « à traiter », avec le même nombre que leurs
    # tuiles ; le compteur de la navigation, plafonné à « à surveiller », ne compte plus pour eux (cause 2 de la PR #308)
    $champs = { param($type, [hashtable]$h) $x = [Activator]::CreateInstance($type); foreach ($k in $h.Keys) { $type.GetField($k).SetValue($x, $h[$k]) }; $x }
    $comptesT = & $t 'ComptesVue'
    $badgesDe = { param($l) $d = [Activator]::CreateInstance([Collections.Generic.Dictionary``2].MakeGenericType([string], $pointT))
        foreach ($b in $l) { $p = [Activator]::CreateInstance($pointT); $pointT.GetField('Texte').SetValue($p, $b[1]); $pointT.GetField('Gravite').SetValue($p, [int]$b[2]); $d.Add($b[0], $p) }; , $d }
    $badgesT4 = & $badgesDe @(@('Alertes', '11', 2), @('Incidents', '14', 2), @('Chaînes', '2', 1))
    $c1 = & $champs $comptesT @{ AlertesNonLues = 11; AlertesCritiquesNonLues = 4; IncidentsOuverts = 14; IncidentsCritiques = 11 }
    $avecT4 = $vue.GetMethod('AvecCompteurs').Invoke($null, @((& $points @(0)), $badgesT4, $c1))
    $secT4 = $vue.GetMethod('Sections').Invoke($null, @((& $points @(0)), $badgesT4, $c1))
    $rougesT4 = @($secT4.TuilesATraiter | ForEach-Object { "$($_.Cle)=$($_.Valeur)" }) -join '|'
    $orangesT4 = @($secT4.Tuiles | ForEach-Object { "$($_.Cle)=$($_.Valeur)" }) -join '|'
    Cas "T-4 Vue d'ensemble : alertes critiques non lues et incidents critiques « à traiter », phrase de tête comptée comme les tuiles" ((& $resume $avecT4) -eq '2 points à traiter|2' -and $rougesT4 -eq 'Incidents=11|Alertes=4' -and $orangesT4 -eq 'Chaînes=2') "« $(& $resume $avecT4) » ; rouges $rougesT4 ; orange $orangesT4"
    $libT4 = @($secT4.TuilesATraiter | ForEach-Object { $_.Libelle }) -join '|'
    Cas "T-4 Vue d'ensemble : libellés des tuiles avec le total (14 ouverts, 11 non lues)" ($libT4 -eq 'Incidents critiques ouverts (14 ouverts en tout)|Alertes critiques non lues (11 non lues en tout)') $libT4
    $c2 = & $champs $comptesT @{ AlertesNonLues = 3; AlertesCritiquesNonLues = 0; IncidentsOuverts = 2; IncidentsCritiques = 0 }
    $badgesT4b = & $badgesDe @(@('Alertes', '3', 0), @('Incidents', '2', 1))
    $avec2 = $vue.GetMethod('AvecCompteurs').Invoke($null, @((& $points @(0)), $badgesT4b, $c2))
    $sec2 = $vue.GetMethod('Sections').Invoke($null, @((& $points @(0)), $badgesT4b, $c2))
    $o2 = @($sec2.Tuiles | ForEach-Object { "$($_.Cle)=$($_.Valeur)=$($_.Libelle)" }) -join '|'
    Cas "T-4 Vue d'ensemble : incidents non critiques à surveiller, une seule tuile (pas de doublon avec le compteur de la navigation)" ((& $resume $avec2) -eq "Rien d'avéré, 1 point à surveiller|1" -and $o2 -eq 'Incidents=2=Incidents ouverts (aucun critique)' -and $sec2.TuilesATraiter.Count -eq 0) "« $(& $resume $avec2) » ; $o2"
    $langue.GetField('En').SetValue($null, $true)
    $libEn = @(($vue.GetMethod('TuilesComptes').Invoke($null, @($c1))) | ForEach-Object { $_.Libelle }) -join '|'
    $langue.GetField('En').SetValue($null, $false)
    Cas "T-4 Vue d'ensemble : libellés anglais des tuiles" ($libEn -eq 'Critical incidents open (14 open in all)|Critical alerts not yet read (11 unread in all)') $libEn

    # T-18 : panneau « Protections », décisions pures. États publiés par le service (PR #308) ; champ absent : « non
    # vérifiable », jamais « actif » ; recommandée éteinte : orange ; autre éteinte : grise ; expérimentale jamais recommandée
    $vp = & $t 'VueProtectionsFluent'
    $neuf = { param($n) [Activator]::CreateInstance((& $t $n)) }
    $maintP = [datetime]'2026-11-23 10:42:10'
    $lignesP = { param($e) if ($e.Maintenant -eq [datetime]::MinValue) { $e.Maintenant = $maintP }; $r = [ordered]@{}; foreach ($l in @($vp.GetMethod('Lignes').Invoke($null, @($e)))) { $r[$l.Cle] = $l }; $r }
    $etatP0 = { $x = & $neuf 'Etat'; $x.MisAJour = '2026-11-23 10:42:05'; $x.SourceProcessus = 'Audit 4688'; $x }
    $entreesP = { param($etat, $cfg) $e = & $neuf 'EntreesProtections'; $e.Etat = $etat; $e.Config = $cfg; $e }
    $sortieP = { param($actif, $code) $x = & $neuf 'EtatSortie'; $x.Actif = $actif; $x.Etat = $code; $x }
    $ancienP = & $lignesP (& $entreesP (& $etatP0) (& $neuf 'Config'))
    $visA = @($ancienP.Values | ForEach-Object { "$($_.Cle)=$($_.Visuel)" }) -join '|'
    Cas 'T-18 Protections : service plus ancien (champs absents), non vérifiable, jamais « actif » ; 11 lignes' ($ancienP.Count -eq 11 -and $ancienP['Rancongiciel'].Visuel -eq 4 -and $ancienP['BlocageListes'].Visuel -eq 4 -and $ancienP['Syslog'].Visuel -eq 4 -and $ancienP['Api'].Visuel -eq 4 -and $ancienP['Filtrage'].Visuel -eq 4 -and $ancienP['Baseline'].Visuel -eq 4 -and $ancienP['Apprentissage'].Visuel -eq 4 -and @($ancienP.Values | Where-Object { $_.Visuel -eq 0 -and $_.Cle -ne 'SourceProcessus' }).Count -eq 0) $visA
    $codesR = foreach ($code in 'Actif', 'Desactive', 'Partiel', 'SansEffet', 'NonVerifiable', 'Inconnu', '') {
        $et = & $etatP0; $ra = & $neuf 'EtatReponsesAuto'; $ra.Rancongiciel = $code; $ra.BlocageListes = $code; $et.ReponsesAuto = $ra
        $r = & $lignesP (& $entreesP $et (& $neuf 'Config')); "$code=$($r['Rancongiciel'].Visuel)/$($r['BlocageListes'].Visuel)"
        if ($code -eq 'Desactive') { $etiqDes = $r['Rancongiciel'].Etat } }
    Cas 'T-18 Protections : réponses automatiques, code publié vers la couleur (actif vert ; éteinte recommandée, partielle, sans effet orange ; non vérifiable ou inconnu pointillé)' (($codesR -join '|') -eq 'Actif=0/0|Desactive=2/2|Partiel=2/2|SansEffet=2/2|NonVerifiable=4/4|Inconnu=4/4|=4/4' -and $etiqDes -eq 'Recommandé · désactivé') "$($codesR -join '|') ; « $etiqDes »"
    $casIps = foreach ($c in @(@($false, 0, 'ids'), @($false, 0, 'config'), @($true, 0, 'ids'), @($true, 12, 'ids'), @($true, 0, 'config'))) {
        $cfg = & $neuf 'Config'; $cfg.Ips = $c[0]; $e = & $entreesP (& $etatP0) $cfg
        if ($c[2] -eq 'ids') { $i = & $neuf 'EtatIds'; $i.MisAJour = '2026-11-23 10:42:00'; $i.Ips = $c[0]; $i.Regles = $c[1]; $e.Ids = $i }
        $l = (& $lignesP $e)['Ips']; "$($l.Visuel)/$($l.Recommande)/$($l.Experimental)/$($l.Etat -like '*ecommand*')" }
    Cas 'T-18 Protections : IPS expérimental jamais recommandé, éteint gris (jamais orange), actif avec règles vert, sans règle orange, non lu pointillé' (($casIps -join '|') -eq '1/False/True/False|1/False/True/False|2/False/True/False|0/False/True/False|4/False/True/False') ($casIps -join '|')
    $et = & $etatP0; $et.Syslog = & $sortieP $false 'Desactive'; $et.Api = & $sortieP $false 'Desactive'
    $blP = & $neuf 'EtatBaseline'; $regT = & $t 'EtatRegle'; $lr = New-Object "Collections.Generic.List[$($regT.FullName)]"
    for ($i = 0; $i -lt 25; $i++) { $rg = [Activator]::CreateInstance($regT); $rg.Profil = 'recommandé'; $rg.Etat = $(if ($i -lt 3) { 'conforme' } else { 'non conforme' }); $lr.Add($rg) }
    $blP.Regles = $lr; $scP = New-Object 'Collections.Generic.Dictionary[string,int]'; $scP['recommandé'] = 12; $blP.Scores = $scP
    $e = & $entreesP $et (& $neuf 'Config'); $e.Baseline = $blP
    $rE = & $lignesP $e
    $vE = @('Syslog', 'Api', 'MajAuto', 'Remontee', 'Baseline' | ForEach-Object { "$_=$($rE[$_].Visuel)=$($rE[$_].Etat)" }) -join '|'
    Cas 'T-18 Protections : éteintes, non recommandées grises (syslog, API, mise à jour automatique), recommandées orange (remontée, baseline à 12 %)' ($vE -eq 'Syslog=1=Désactivé|Api=1=Désactivé|MajAuto=1=Désactivé|Remontee=2=Recommandé · désactivé|Baseline=2=Recommandé · 12 % appliqués' -and $rE['Baseline'].Detail -eq '3 des 25 réglages Windows recommandés sont appliqués.') "$vE ; $($rE['Baseline'].Detail)"
    $scP['recommandé'] = 92
    Cas 'T-18 Protections : baseline à 92 %, vert (même seuil de 90 % que le compteur de la navigation)' ((& $lignesP $e)['Baseline'].Visuel -eq 0)
    $et = & $etatP0; $et.Api = & $sortieP $true 'Joignable'; $et.Syslog = & $sortieP $true 'EnEchec'
    $cfg = & $neuf 'Config'; $cfg.Maj.Auto = $true; $e = & $entreesP $et $cfg; $m = & $neuf 'EtatMaj'; $m.StatutCode = 'ManifesteNonObtenu'; $e.Maj = $m
    $r1 = & $lignesP $e
    $m.StatutCode = ''; $r2 = (& $lignesP $e)['MajAuto']
    $m.StatutCode = 'AJour'; $r3 = (& $lignesP $e)['MajAuto']
    $m.EchecInstallationPrecedente = $true; $r4 = (& $lignesP $e)['MajAuto']
    Cas 'T-18 Protections : API « port ouvert » vert, syslog en échec orange ; mise à jour auto en échec orange, code vide pointillé, à jour vert, installation précédente en échec orange' ($r1['Api'].Visuel -eq 0 -and $r1['Api'].Etat -eq 'Port ouvert' -and $r1['Syslog'].Visuel -eq 2 -and $r1['MajAuto'].Visuel -eq 2 -and $r2.Visuel -eq 4 -and $r3.Visuel -eq 0 -and $r4.Visuel -eq 2) "$($r1['Api'].Etat) / $($r1['Syslog'].Visuel) / $($r1['MajAuto'].Visuel) $($r2.Visuel) $($r3.Visuel) $($r4.Visuel)"
    $casF = foreach ($code in 'Actif', 'ActifSansCategorie', 'Inactif', 'Contourne', 'SuspenduAmont', '') {
        $f = & $neuf 'EtatFiltrage'; $f.MisAJour = '2026-11-23 10:42:00'; $f.EtatCode = $code; $f.Etat = 'contourné sur la carte Wi-Fi'; $cats = New-Object 'Collections.Generic.List[string]'; $cats.Add('sécurité'); $cats.Add('publicité et pistage'); $f.Categories = $cats
        $e = & $entreesP (& $etatP0) (& $neuf 'Config'); $e.Filtrage = $f; $l = (& $lignesP $e)['Filtrage']; "$code=$($l.Visuel)" }
    Cas 'T-18 Protections : filtrage, actif vert, sans catégorie ou contourné ou suspendu orange, inactif gris (non recommandé), code absent pointillé' (($casF -join '|') -eq 'Actif=0|ActifSansCategorie=2|Inactif=1|Contourne=2|SuspenduAmont=2|=4') ($casF -join '|')
    $et = & $etatP0; $et.MisAJour = '2026-11-23 09:00:00'; $ra = & $neuf 'EtatReponsesAuto'; $ra.Rancongiciel = 'Actif'; $ra.BlocageListes = 'Actif'; $et.ReponsesAuto = $ra; $et.Api = & $sortieP $true 'Joignable'
    $rA = & $lignesP (& $entreesP $et (& $neuf 'Config'))
    Cas 'T-18 Protections : état du service ancien, les lignes tirées d''etat.json deviennent non vérifiables (jamais « actif »)' ($rA['Rancongiciel'].Visuel -eq 4 -and $rA['BlocageListes'].Visuel -eq 4 -and $rA['SourceProcessus'].Visuel -eq 4 -and $rA['Api'].Visuel -eq 4)
    $apP = & $neuf 'EtatApprentissage'; $apP.Debut = '2026-11-21 09:14:00'; $apP.Fin = '2026-11-28 09:14:00'
    $e = & $entreesP (& $etatP0) (& $neuf 'Config'); $e.Apprentissage = $apP; $lA = (& $lignesP $e)['Apprentissage']
    Cas 'T-18 Protections : apprentissage en cours en information (bleu), jour 3 sur 7' ($lA.Visuel -eq 3 -and $lA.Etat -eq 'Jour 3 sur 7') "$($lA.Visuel) $($lA.Etat)"
    $coulP = @(0..4 | ForEach-Object { $vp.GetMethod('Couleur').Invoke($null, @([int]$_)) })
    $jet = { param($n) $jetons.GetField($n).GetValue($null) }
    Cas 'T-18 Protections : couleurs des états (vert, gris, orange, bleu information, gris pointillé)' ($coulP[0] -eq (& $jet 'Succes') -and $coulP[1] -eq (& $jet 'TexteSecondaire') -and $coulP[2] -eq (& $jet 'Attention') -and $coulP[3] -eq (& $jet 'Accent') -and $coulP[4] -eq (& $jet 'TexteSecondaire'))
    $kMin = ($coulP | ForEach-Object { $jetons.GetMethod('Contraste').Invoke($null, [object[]]@([Windows.Media.Color]$_, [Windows.Media.Color](& $jet 'Carte'))) } | Measure-Object -Minimum).Minimum
    Cas "T-18 Protections : libellés d'état lisibles sur la carte ($([math]::Round($kMin, 2)):1, 4,5 au moins)" ($kMin -ge 4.5)
    $langue.GetField('En').SetValue($null, $true)
    $et = & $etatP0; $et.Api = & $sortieP $true 'Joignable'; $ra = & $neuf 'EtatReponsesAuto'; $ra.Rancongiciel = 'Desactive'; $ra.BlocageListes = 'SansEffet'; $et.ReponsesAuto = $ra
    $rEn = & $lignesP (& $entreesP $et (& $neuf 'Config'))
    $langue.GetField('En').SetValue($null, $false)
    Cas 'T-18 Protections : libellés anglais (port open, recommended · off, on, no effect)' ($rEn['Api'].Etat -eq 'Port open' -and $rEn['Rancongiciel'].Etat -eq 'Recommended · off' -and $rEn['BlocageListes'].Etat -eq 'On, no effect' -and $rEn['Rancongiciel'].Titre -eq 'Ransomware auto-response') "$($rEn['Api'].Etat) / $($rEn['Rancongiciel'].Etat) / $($rEn['BlocageListes'].Etat)"
    $srcF = [IO.File]::ReadAllText("$src\Fluent.cs") -replace "`r`n", "`n"
    $classeP = $srcF.Substring($srcF.IndexOf('public static class VueProtectionsFluent'), $srcF.IndexOf('// Coquille du pilote') - $srcF.IndexOf('public static class VueProtectionsFluent'))
    $panneauP = $srcF.Substring($srcF.IndexOf('UIElement PanneauProtections('), $srcF.IndexOf('static Style StyleDefilement()') - $srcF.IndexOf('UIElement PanneauProtections('))
    Cas 'T-18 Protections : aucune commande ni réglage dans le panneau (pas de « tout activer »), un seul geste : ouvrir la page de la fonction' (-not (($classeP + $panneauP) -cmatch 'ActionsProtection|ActionsReglages|Commande|Envoyer|ChangerIps|DemanderPanique') -and ([regex]::Matches($panneauP, '\.Click \+=')).Count -eq 1 -and $panneauP.Contains('lien.Click += (s, a) => Ouvrir(page);'))
    $srcG = [IO.File]::ReadAllText("$src\Gui.cs")
    Cas 'T-4 source : comptes de la fenêtre comme les pages (alertes non lues : même liste et même dernière lecture ; incidents critiques : risque confirmé ; compteur Incidents)' ($srcG.Contains('AlertesCritiquesNonLues = a.Count(x => x != null && x.Niveau == "Critique" && VueAlertesFluent.NonLue(x, derniereLue))') -and $srcG.Contains('incidentsCritiques = incidents.Count(i => i != null && VueIncidents.RisqueConfirme(i));') -and $srcG.Contains('incidentsOuverts = incidents.Count(i => i != null && i.Etat != "Clos");') -and $srcG.Contains('navIncidents = Lien(liens, "Incidents", pageIncidents, largeurNav);') -and $srcG.Contains('public EntreesProtections Protections() { return protectionsCourantes; }'))
    # Prérelecture de #310, D1 : état du service ancien ou absent (service arrêté, fichiers restés), aucune ligne verte, quel
    # que soit le fichier qui la porte ; ids.json et filtrage-etat.json anciens : non vérifiables
    $entreesToutVert = { param($etat)
        $cfg = & $neuf 'Config'; $cfg.Ips = $true; $cfg.Maj.Auto = $true; $cfg.Notifications.Ntfy = $true
        $e = & $entreesP $etat $cfg
        $i = & $neuf 'EtatIds'; $i.MisAJour = '2026-11-23 10:42:00'; $i.Ips = $true; $i.Regles = 12; $e.Ids = $i
        $f = & $neuf 'EtatFiltrage'; $f.MisAJour = '2026-11-23 10:42:00'; $f.EtatCode = 'Actif'; $cats = New-Object 'Collections.Generic.List[string]'; $cats.Add('sécurité'); $f.Categories = $cats; $e.Filtrage = $f
        $m = & $neuf 'EtatMaj'; $m.StatutCode = 'AJour'; $m.VerifieLe = '2026-11-23 06:00:00'; $e.Maj = $m
        $rm = & $neuf 'EtatRemontee'; $rm.Envoyes = 3; $rm.DernierEnvoi = '2026-11-23 09:00:00'; $e.Remontee = $rm
        $b9 = & $neuf 'EtatBaseline'; $b9.Regles = $lr; $s9 = New-Object 'Collections.Generic.Dictionary[string,int]'; $s9['recommandé'] = 95; $b9.Scores = $s9; $e.Baseline = $b9
        $a9 = & $neuf 'EtatApprentissage'; $a9.Debut = '2026-11-09 09:00:00'; $a9.Fin = '2026-11-16 09:00:00'; $e.Apprentissage = $a9
        $e }
    $clesVertes = 'Ips', 'Filtrage', 'MajAuto', 'Remontee', 'Baseline', 'Apprentissage'
    $temoin = & $lignesP (& $entreesToutVert (& $etatP0))
    $vT = @($clesVertes | ForEach-Object { "$_=$($temoin[$_].Visuel)" }) -join '|'
    $etVieux = & $etatP0; $etVieux.MisAJour = '2026-11-23 05:42:00'
    $vieux = & $lignesP (& $entreesToutVert $etVieux)
    $sansEtat = & $lignesP (& $entreesToutVert $null)
    $vV = @($vieux.Values | Where-Object { $_.Visuel -eq 0 } | ForEach-Object { $_.Cle }) -join ','
    $vS = @($sansEtat.Values | Where-Object { $_.Visuel -eq 0 } | ForEach-Object { $_.Cle }) -join ','
    Cas 'T-18 Protections (D1) : état du service vieux de 5 h ou etat.json absent, aucune ligne verte (IPS, filtrage, mise à jour, remontée, baseline, apprentissage compris) ; témoin frais : ces six lignes vertes' ($vT -eq 'Ips=0|Filtrage=0|MajAuto=0|Remontee=0|Baseline=0|Apprentissage=0' -and $vV -eq '' -and $vS -eq '' -and $vieux['Ips'].Visuel -eq 4 -and $sansEtat['Filtrage'].Detail.StartsWith('État du service absent')) "témoin $vT ; vieux [$vV] ; absent [$vS]"
    $eF = & $entreesToutVert (& $etatP0); $eF.Ids.MisAJour = '2026-11-23 10:20:00'; $eF.Filtrage.MisAJour = ''
    $rF = & $lignesP $eF
    $eF.Config.Ips = $false; $rF2 = (& $lignesP $eF)['Ips']
    Cas 'T-18 Protections (D1) : ids.json vieux de 22 min et filtrage-etat.json sans date, non vérifiables ; IPS éteint dans les réglages reste gris' ($rF['Ips'].Visuel -eq 4 -and $rF['Filtrage'].Visuel -eq 4 -and $rF['Ips'].Detail.StartsWith('ids.json ancien') -and $rF2.Visuel -eq 1 -and $rF['MajAuto'].Visuel -eq 0) "$($rF['Ips'].Visuel)/$($rF['Filtrage'].Visuel)/$($rF2.Visuel)"
    # Maquette t18-2 : tuile « contrôle de mise à jour en échec », à surveiller, avec la date ; jamais retenue si l'état du
    # service est ancien ou absent (règle D1) ; ouvre Réglages sur la section « Mises à jour »
    $majEchec = { param([hashtable]$h, $etat) $m = & $neuf 'EtatMaj'; foreach ($k in $h.Keys) { $m.$k = $h[$k] }; $d = ''
        $r = [object[]]@($m, $etat, $maintP, $d); $ok = $vue.GetMethod('MajEnEchec').Invoke($null, $r); "$ok/$($r[3])" }
    $etFrais = & $etatP0; $etVieuxM = & $etatP0; $etVieuxM.MisAJour = '2026-11-23 05:42:00'
    $casM = @(
        (& $majEchec @{ Controle = 'EchecRecent'; StatutCode = 'ManifesteNonObtenu'; EchecDepuis = '2026-11-23 06:10:02'; VerifieLe = '2026-11-23 10:10:02' } $etFrais),
        (& $majEchec @{ Controle = 'EchecProlonge'; VerifieLe = '2026-11-23 06:10:02' } $etFrais),
        (& $majEchec @{ StatutCode = 'InstallationImpossible'; VerifieLe = '2026-11-23 06:10:02' } $etFrais),
        (& $majEchec @{ StatutCode = 'AJour'; EchecInstallationPrecedente = $true; VerifieLe = '2026-11-23 06:10:02' } $etFrais),
        (& $majEchec @{ StatutCode = 'AJour'; VerifieLe = '2026-11-23 06:10:02' } $etFrais),
        (& $majEchec @{ Controle = 'EchecProlonge'; StatutCode = 'ManifesteNonObtenu'; VerifieLe = '2026-11-23 06:10:02' } $etVieuxM),
        (& $majEchec @{ Controle = 'EchecProlonge'; VerifieLe = '2026-11-23 06:10:02' } $null)) -join '|'
    Cas 'T-18 maquette t18-2 : contrôle de mise à jour en échec retenu (Controle, StatutCode, installation précédente) avec sa date ; à jour non ; état ancien ou absent jamais' ($casM -eq 'True/2026-11-23 06:10:02|True/2026-11-23 06:10:02|True/2026-11-23 06:10:02|True/2026-11-23 06:10:02|False/|False/|False/') $casM
    $cMaj = & $champs $comptesT @{ MajEnEchec = $true; MajDepuis = '2026-11-23 06:10:02' }
    $secMaj = $vue.GetMethod('Sections').Invoke($null, @((& $points @(0)), $null, $cMaj))
    $tMaj = @($secMaj.Tuiles | ForEach-Object { "$($_.Cle)=$($_.Valeur)=$($_.Gravite)=$($_.Section)=$($_.Libelle)" }) -join '|'
    $iMaj = [array]::IndexOf((& $t 'VueReglagesFluent').GetField('Sections').GetValue($null), 'Mises à jour')
    Cas 'T-18 maquette t18-2 : tuile « à surveiller » vers Réglages, section « Mises à jour », comptée par la tête, jamais à traiter' ($tMaj -eq "Réglages=!=1=$iMaj=Contrôle de mise à jour en échec depuis le 2026-11-23 06:10:02" -and $iMaj -ge 0 -and $secMaj.TuilesATraiter.Count -eq 0 -and (& $resume ($vue.GetMethod('AvecCompteurs').Invoke($null, @((& $points @(0)), $null, $cMaj)))) -eq "Rien d'avéré, 1 point à surveiller|1") $tMaj
    $langue.GetField('En').SetValue($null, $true)
    $libMajEn = @($vue.GetMethod('TuilesComptes').Invoke($null, @($cMaj)))[0].Libelle
    $langue.GetField('En').SetValue($null, $false)
    Cas 'T-18 maquette t18-2 : libellé anglais de la tuile' ($libMajEn -eq 'Update check failed since 2026-11-23 06:10:02') $libMajEn
    Cas 'T-18 source : la fenêtre tire la tuile de maj.json et de l''état publiés, par la même décision' ($srcG.Contains('bool majEchec = pc != null && VueEnsembleFluent.MajEnEchec(pc.Maj, pc.Etat, DateTime.Now, out majDepuis);') -and $srcG.Contains('MajEnEchec = majEchec, MajDepuis = majDepuis,'))
    # D4 : suivi-incidents.json illisible, dit (« ? »), jamais 0 en silence
    $cIll = & $champs $comptesT @{ IncidentsIllisibles = $true; IncidentsOuverts = 0 }
    $secIll = $vue.GetMethod('Sections').Invoke($null, @((& $points @(0)), $null, $cIll))
    $tIll = @($secIll.Tuiles | ForEach-Object { "$($_.Cle)=$($_.Valeur)=$($_.Gravite)" }) -join '|'
    Cas 'T-4 Vue d''ensemble (D4) : suivi-incidents.json illisible, tuile « ? » à surveiller comptée par la tête, jamais 0 en silence' ($tIll -eq 'Incidents=?=1' -and (& $resume ($vue.GetMethod('AvecCompteurs').Invoke($null, @((& $points @(0)), $null, $cIll)))) -eq "Rien d'avéré, 1 point à surveiller|1") $tIll
    Cas 'T-4 source (D2, D4) : fichier absent ou illisible relu au rafraîchissement suivant ; suivi-incidents.json illisible repéré' ($srcG.Contains('if (x != null) datesLues[nom] = d; else datesLues.Remove(nom);') -and $srcG.Contains('incidentsIllisibles = lusIncidents == null && File.Exists(Path.Combine(Commun.Dossier, "suivi-incidents.json"));') -and $srcG.Contains('IncidentsIllisibles = incidentsIllisibles'))

    # Relecture de la refonte (défauts 1 à 3) : la coquille rendue avec une source simulée (mandataire de l'interface
    # ISourceEtat, aucun service) ; ce que l'écran affirme est lu dans l'arbre des contrôles
    Add-Type -TypeDefinition @'
using System; using System.Collections; using System.Runtime.Remoting.Messaging; using System.Runtime.Remoting.Proxies;
public class SourceSimulee : RealProxy
{
    readonly Hashtable r;
    public SourceSimulee(Type t, Hashtable r) : base(t) { this.r = r; }
    public override IMessage Invoke(IMessage m)
    {
        var c = (IMethodCallMessage)m;
        // Méthodes d'object appelées par PowerShell lui-même (GetType, ToString…)
        if (c.MethodBase.DeclaringType == typeof(object))
            return new ReturnMessage(c.MethodName == "GetType" ? (object)GetProxiedType() : c.MethodName == "ToString" ? (object)"SourceSimulee" : c.MethodName == "GetHashCode" ? (object)0 : (object)false, null, 0, c.LogicalCallContext, c);
        var rt = ((System.Reflection.MethodInfo)c.MethodBase).ReturnType;
        object v = r.ContainsKey(c.MethodName) ? r[c.MethodName] : (rt.IsValueType && rt != typeof(void) ? Activator.CreateInstance(rt) : null);
        return new ReturnMessage(v, null, 0, c.LogicalCallContext, c);
    }
}
'@
    $faits = [Activator]::CreateInstance([Collections.Generic.List``1].MakeGenericType($pointT))
    foreach ($f in @(@('Service en ligne', 0, $true), @('Defender (falsification off)', 1, $false), @('Processus : WMI', 0, $false))) {
        $p = [Activator]::CreateInstance($pointT); $pointT.GetField('Texte').SetValue($p, $f[0]); $pointT.GetField('Gravite').SetValue($p, [int]$f[1]); $pointT.GetField('Sain').SetValue($p, [bool]$f[2]); $faits.Add($p)
    }
    $textesDe = { param($racine) $l = New-Object Collections.Generic.List[object]; $pile = New-Object Collections.Stack; $pile.Push($racine)
        while ($pile.Count) { $n = $pile.Pop(); if ($n -is [Windows.Controls.TextBlock]) { $l.Add($n) }; if ($n -is [Windows.DependencyObject]) { foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($n)) { $pile.Push($e) } } }; , $l }
    $nouvelleCoquille = { param([int]$sante)
        $h = @{ Points = $faits; Badges = $badges; Statut = '▸ mis à jour 10:00   ▸ v4.3'; TextePanique = 'Panique'; SanteService = $sante }
        $src = (New-Object SourceSimulee ((& $t 'ISourceEtat'), $h)).GetTransparentProxy()
        $fen = $coquille.GetConstructor([Type[]]@((& $t 'ISourceEtat'))).Invoke([object[]]@($src))
        $null = $coquille.GetMethod('Ouvrir', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fen, @("Vue d'ensemble")); $fen }
    $fen = & $nouvelleCoquille 0
    # Icône unique (constat T-14) : icone.ps1 est la seule source du dessin. L'icône du dépôt est sa sortie exacte, porte
    # toutes les tailles, et le logo de la barre latérale affiche une de ses images ; plus aucun second dessin.
    $icoDepot = [IO.File]::ReadAllBytes("$src\deR4Tizer.ico")
    $icoNeuve = Join-Path $travail 'icone-regeneree.ico'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Depot 'icone.ps1') -Sortie $icoNeuve
    Cas 'icône (T-14) : src\deR4Tizer.ico est exactement la sortie de icone.ps1' ((Test-Path $icoNeuve) -and [Convert]::ToBase64String($icoDepot) -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($icoNeuve)))
    $imagesIco = @{}
    for ($i = 0; $i -lt [BitConverter]::ToUInt16($icoDepot, 4); $i++) {
        $e = 6 + 16 * $i; $l = if ($icoDepot[$e] -eq 0) { 256 } else { [int]$icoDepot[$e] }
        $imagesIco[$l] = [byte[]]$icoDepot[([BitConverter]::ToInt32($icoDepot, $e + 12))..([BitConverter]::ToInt32($icoDepot, $e + 12) + [BitConverter]::ToInt32($icoDepot, $e + 8) - 1)]
    }
    $manque = @(16, 20, 24, 32, 40, 48, 64, 256 | Where-Object { -not $imagesIco.ContainsKey($_) })
    Cas 'icône (T-14) : images de 16, 20, 24, 32, 40, 48, 64 et 256 px' ($manque.Count -eq 0) "manquent : $($manque -join ', ')"
    $sourcesCs = (Get-ChildItem "$src\*.cs" | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
    Cas 'icône (T-14) : plus de second dessin du logo (LogoRat) dans l''interface' (-not $sourcesCs.Contains('LogoRat'))
    $pileL = New-Object Collections.Stack; $pileL.Push($fen.Content); $logos = New-Object Collections.Generic.List[object]
    while ($pileL.Count) { $n = $pileL.Pop(); if ($n -is [Windows.Controls.Image] -and $n.Parent -is [Windows.Controls.StackPanel] -and @($n.Parent.Children | Where-Object { $_ -is [Windows.Controls.TextBlock] -and $_.Text -eq 'deR4Tizer' }).Count) { $logos.Add($n) }; if ($n -is [Windows.DependencyObject]) { foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($n)) { $pileL.Push($e) } } }
    $pixels = { param($bs) $c = New-Object Windows.Media.Imaging.FormatConvertedBitmap $bs, ([Windows.Media.PixelFormats]::Pbgra32), $null, 0; $p = New-Object byte[] ($c.PixelWidth * $c.PixelHeight * 4); $c.CopyPixels($p, $c.PixelWidth * 4, 0); [Convert]::ToBase64String($p) }
    $logoOk = $false; $detailLogo = "$($logos.Count) logo(s) à côté du nom"
    if ($logos.Count -eq 1 -and $logos[0].Source) {
        $lw = $logos[0].Source.PixelWidth; $detailLogo = "image de $lw px affichée à $($logos[0].Width)"
        if ($imagesIco.ContainsKey($lw)) {
            $attendue = [Windows.Media.Imaging.BitmapFrame]::Create((New-Object IO.MemoryStream (, $imagesIco[$lw])), 'None', 'OnLoad')
            $logoOk = $lw -ge 2 * $logos[0].Width -and (& $pixels $logos[0].Source) -eq (& $pixels $attendue)
        }
    }
    Cas 'icône (T-14) : le logo de la barre latérale est une image de deR4Tizer.ico, au moins deux fois sa taille affichée' $logoOk $detailLogo
    $sansIcone = @([regex]::Matches($sourcesCs, 'new Form\s*(\(\s*\))?\s*\{[^}]*') | Where-Object { -not $_.Value.Contains('Icon = Theme.IconeApplication(') })
    Cas 'icône (T-14) : chaque fenêtre WinForms créée porte l''icône de l''application' ($sansIcone.Count -eq 0 -and $sourcesCs.Contains('Icon = Theme.IconeApplication(32);')) "$($sansIcone.Count) sans icône"
    $confirmation = $asm.GetType('DeR4Tizer.Canal').GetMethod('FenetreConfirmation').Invoke($null, @('x', 'essai', $false, $false))
    $iconeParDefaut = (New-Object Windows.Forms.Form).Icon
    Cas 'icône (T-14) : fenêtre de l''assistant élevé avec l''icône de l''application, pas celle de WinForms' (-not [object]::ReferenceEquals($confirmation.Icon, $iconeParDefaut) -and $confirmation.Icon.Width -eq 32)
    $confirmation.Dispose()
    $zoneV = $coquille.GetField('zone', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fen).Content
    $tb = & $textesDe $zoneV
    $orange = @($tb | Where-Object { $_.Text -eq 'Defender (falsification off)' })
    Cas "Vue d'ensemble : un fait orange de l'en-tête est affiché sous « À surveiller » (défaut 1)" ($orange.Count -eq 1 -and @($tb | Where-Object { $_.Text -eq 'À surveiller' }).Count -eq 1) "$($orange.Count) affiché(s)"
    $sections = $vue.GetMethod('Sections').Invoke($null, @($faits, $badges, $null))
    # Compté dans l'arbre rendu : tuiles (boutons du WrapPanel) + faits orange affichés, comparés à la phrase de tête affichée
    $noeuds = New-Object Collections.Generic.List[object]; $pileN = New-Object Collections.Stack; $pileN.Push($zoneV)
    while ($pileN.Count) { $n = $pileN.Pop(); $noeuds.Add($n); if ($n -is [Windows.DependencyObject]) { foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($n)) { $pileN.Push($e) } } }
    $tuilesRendues = @($noeuds | Where-Object { $_ -is [Windows.Controls.Button] -and $_.Parent -is [Windows.Controls.WrapPanel] }).Count
    $nAff = $tuilesRendues + $orange.Count
    $tete = @($tb | Where-Object { $_.Text -like "Rien d'avéré,*" } | ForEach-Object { $_.Text })
    Cas "Vue d'ensemble : la phrase de tête affichée compte exactement les faits orange et les tuiles rendus" ($tete.Count -eq 1 -and $tete[0] -eq "Rien d'avéré, $nAff points à surveiller" -and $tuilesRendues -eq 2) "« $($tete -join ' / ') » ; rendus : $tuilesRendues tuiles + $($orange.Count) fait(s)"
    $tuiles = @($sections.Tuiles | ForEach-Object { "$($_.Cle)=$($_.Valeur)=$($_.Nombre)" }) -join '|'
    Cas "Vue d'ensemble : tuiles des compteurs colorés seulement, un mot n'est pas un nombre" ($tuiles -eq 'Démarrage auto=2=True|Baseline=12%=True' -or $tuiles -eq 'Baseline=12%=True|Démarrage auto=2=True') $tuiles
    Cas "Vue d'ensemble : « LIVE » n'est pas mis en grand comme un nombre" (-not $vue.GetMethod('EstNombre').Invoke($null, @('LIVE')) -and $vue.GetMethod('EstNombre').Invoke($null, @('999+')))
    # Défaut 3 : puce verte pour le seul fait sain, grise pour une information
    $puces = @{}
    foreach ($x in $tb) { if ($x.Text -in 'Service en ligne', 'Processus') { $d = $x.Parent; $pu = @($d.Children | Where-Object { $_ -is [Windows.Controls.Border] })[0]; $puces[$x.Text] = $pu.Background.Color } }
    $vert = $jetons.GetField('Succes').GetValue($null); $gris = $jetons.GetField('TexteSecondaire').GetValue($null)
    Cas "Vue d'ensemble : puce verte pour « Service en ligne », grise pour l'information « Processus » (défaut 3)" ($puces['Service en ligne'] -eq $vert -and $puces['Processus'] -eq $gris) "$($puces['Service en ligne']) / $($puces['Processus'])"
    $fenetreT = & $t 'Fenetre'; $themeT = & $t 'Theme'; $pastilleT = $asm.GetType('DeR4Tizer.Entete+Pastille')
    $sainDe = { param($couleur) $pa = [Activator]::CreateInstance($pastilleT); $pastilleT.GetField('Texte').SetValue($pa, 'X'); $pastilleT.GetField('Couleur').SetValue($pa, $themeT.GetField($couleur).GetValue($null))
        $pt = $fenetreT.GetMethod('PointDe', [Reflection.BindingFlags]'Static,NonPublic').Invoke($null, @($pa)); "$($pointT.GetField('Sain').GetValue($pt))/$($pointT.GetField('Gravite').GetValue($pt))" }
    $sains = @('Vert', 'Cyan', 'TexteDim', 'Jaune', 'Rouge' | ForEach-Object { "$_=$(& $sainDe $_)" }) -join '|'
    Cas "Vue d'ensemble : « sain » pour une pastille verte seulement, pas pour une information cyan ou grise" ($sains -eq 'Vert=True/0|Cyan=False/0|TexteDim=False/0|Jaune=False/1|Rouge=False/2') $sains
    # Défaut 2 : pied du rail selon l'état réel du service
    $piedT = $coquille.GetField('piedTexte', [Reflection.BindingFlags]'Instance,NonPublic'); $piedP = $coquille.GetField('piedPoint', [Reflection.BindingFlags]'Instance,NonPublic')
    $ok0 = $piedT.GetValue($fen).Text -eq 'mis à jour 10:00   · v4.3' -and $piedP.GetValue($fen).Fill.Color -eq $vert
    $fen.Close()
    $fen = & $nouvelleCoquille 2
    $texte2 = $piedT.GetValue($fen).Text; $ok2 = $texte2.StartsWith("Service hors ligne : rien n'est surveillé") -and -not $texte2.Contains('10:00') -and $piedP.GetValue($fen).Fill.Color -eq $jetons.GetField('Danger').GetValue($null)
    $fen.Close()
    $fen = & $nouvelleCoquille 1
    $ok1 = $piedT.GetValue($fen).Text.StartsWith('Service à vérifier · ') -and $piedP.GetValue($fen).Fill.Color -eq $jetons.GetField('Attention').GetValue($null)
    $fen.Close()
    Cas "Pied du rail : vert en ligne, orange à vérifier, rouge hors ligne sans l'ancien statut (défaut 2)" ($ok0 -and $ok1 -and $ok2) "0=$ok0 1=$ok1 2=$ok2 « $texte2 »"
    # Défauts 5, 7, 8 (prérelecture de #205, D3) et focus d'une tuile gardé à la reconstruction (D1)
    $fen = & $nouvelleCoquille 0
    $bp = $coquille.GetField('boutonPanique', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fen)
    $phraseP = "Coupe Internet sur ce poste ; la portée et le retour arrière sont dits avant d'agir."
    Cas "Bouton Panique : phrase S134-01 en infobulle et en aide du lecteur d'écran (défaut 7)" ($bp.ToolTip -eq $phraseP -and [Windows.Automation.AutomationProperties]::GetHelpText($bp) -eq $phraseP) "$($bp.ToolTip)"
    Cas "Pied du rail : texte dans un DockPanel, retour à la ligne (défaut 5)" ($piedT.GetValue($fen).Parent -is [Windows.Controls.DockPanel] -and $piedT.GetValue($fen).TextWrapping -eq 'Wrap')
    $fen.Close()
    # T-18 et T-4 rendus : coquille avec comptes et panneau « Protections » (source simulée, données fictives)
    $eR = & $entreesP (& $etatP0) (& $neuf 'Config')
    $raR = & $neuf 'EtatReponsesAuto'; $raR.Rancongiciel = 'Actif'; $raR.BlocageListes = 'Actif'; $eR.Etat.ReponsesAuto = $raR; $eR.Etat.Syslog = & $sortieP $true 'NonVerifiable'; $eR.Etat.Api = & $sortieP $false 'Desactive'
    $hP = @{ Points = $faits; Badges = $badgesT4; Statut = '▸ mis à jour 10:00   ▸ v4.3'; TextePanique = 'Panique'; SanteService = 0; Protections = $eR; Comptes = $c1 }
    $srcP = (New-Object SourceSimulee ((& $t 'ISourceEtat'), $hP)).GetTransparentProxy()
    $fenP = $coquille.GetConstructor([Type[]]@((& $t 'ISourceEtat'))).Invoke([object[]]@($srcP))
    $null = $coquille.GetMethod('Ouvrir', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fenP, @("Vue d'ensemble"))
    $zoneP = $coquille.GetField('zone', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fenP).Content
    $noeudsP = New-Object Collections.Generic.List[object]; $pileP = New-Object Collections.Stack; $pileP.Push($zoneP)
    while ($pileP.Count) { $n = $pileP.Pop(); $noeudsP.Add($n); if ($n -is [Windows.DependencyObject]) { foreach ($x in [Windows.LogicalTreeHelper]::GetChildren($n)) { $pileP.Push($x) } } }
    $danger = $jetons.GetField('Danger').GetValue($null)
    $tuilesRouges = @($noeudsP | Where-Object { $_ -is [Windows.Controls.Button] -and $_.Parent -is [Windows.Controls.WrapPanel] -and $_.BorderBrush.Color -eq $danger })
    $teteP = @($noeudsP | Where-Object { $_ -is [Windows.Controls.TextBlock] -and $_.Text -like '*à traiter' } | ForEach-Object { $_.Text })
    Cas "T-4 rendu : « 2 points à traiter » et exactement 2 tuiles rouges (incidents critiques, alertes critiques non lues)" ($tuilesRouges.Count -eq 2 -and $teteP.Count -eq 2 -and $teteP -contains '2 points à traiter' -and $teteP -contains 'À traiter') "$($tuilesRouges.Count) tuile(s) ; $($teteP -join ' / ')"
    $titreP = @($noeudsP | Where-Object { $_ -is [Windows.Controls.TextBlock] -and $_.Text -eq 'Protections' })
    $liensP = @()
    if ($titreP.Count -eq 1) {
        $pileP.Push($titreP[0].Parent); $sous = New-Object Collections.Generic.List[object]
        while ($pileP.Count) { $n = $pileP.Pop(); $sous.Add($n); if ($n -is [Windows.DependencyObject]) { foreach ($x in [Windows.LogicalTreeHelper]::GetChildren($n)) { $pileP.Push($x) } } }
        $liensP = @($sous | Where-Object { $_ -is [Windows.Controls.Button] })
    }
    $clesNav = @($nav.GetMethod('Groupes').Invoke($null, @()) | ForEach-Object { $_.Entrees } | ForEach-Object { $_.Cle })
    Cas 'T-18 rendu : panneau « Protections » de 11 lignes, chaque bouton est un lien vers une page de la navigation' ($titreP.Count -eq 1 -and $liensP.Count -eq 11 -and @($liensP | Where-Object { $clesNav -notcontains [string]$_.Tag }).Count -eq 0) "$($liensP.Count) lien(s) : $(@($liensP | ForEach-Object { $_.Tag }) -join ', ')"
    $lienR = @($liensP | Where-Object { [string]$_.Tag -eq 'Menaces' })[0]
    if ($lienR) { $lienR.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
    $ouv = $coquille.GetField('ouverte', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fenP)
    Cas 'T-18 rendu : le lien de la réponse au rançongiciel ouvre la page Menaces (l''activation reste sur cette page)' ($ouv -eq 'Menaces') "$ouv"
    $fenP.Close()
    # Tuile de mise à jour rendue : un clic ouvre Réglages sur la section « Mises à jour »
    $hM = @{ Points = $faits; Badges = (& $badgesDe @()); Statut = '▸ mis à jour 10:00   ▸ v4.3'; TextePanique = 'Panique'; SanteService = 0; Comptes = (& $champs $comptesT @{ MajEnEchec = $true; MajDepuis = '2026-11-23 06:10:02' }) }
    $srcM = (New-Object SourceSimulee ((& $t 'ISourceEtat'), $hM)).GetTransparentProxy()
    $fenM = $coquille.GetConstructor([Type[]]@((& $t 'ISourceEtat'))).Invoke([object[]]@($srcM))
    $null = $coquille.GetMethod('Ouvrir', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fenM, @("Vue d'ensemble"))
    $tuileM = $coquille.GetField('tuilesVue', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fenM)['Réglages']
    if ($tuileM) { $tuileM.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
    $pageM = $coquille.GetField('zone', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fenM).Content
    $fsM = if ($pageM) { $pageM.GetType().GetField('section', [Reflection.BindingFlags]'Instance,NonPublic') } else { $null }; $secM = if ($fsM) { $fsM.GetValue($pageM) } else { -1 }
    Cas 'T-18 rendu : la tuile « contrôle de mise à jour en échec » ouvre Réglages sur « Mises à jour »' ($null -ne $tuileM -and $pageM.GetType().Name -eq 'PageReglagesFluent' -and $secM -eq $iMaj) "$($pageM.GetType().Name) section $secM"
    # Défilement de la Vue d'ensemble gardé à la reconstruction toutes les 2 s (vu sur le poste en v4.4 : la page remontait en haut)
    $null = $coquille.GetMethod('Ouvrir', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fenM, @("Vue d'ensemble"))
    $zoneD = $coquille.GetField('zone', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fenM)
    $poser = { $zoneD.Measure((New-Object Windows.Size 900, 250)); $zoneD.Arrange((New-Object Windows.Rect 0, 0, 900, 250)); $zoneD.UpdateLayout() }
    & $poser; $svAvant = $zoneD.Content; $svAvant.ScrollToVerticalOffset(120); & $poser; $decAvant = $svAvant.VerticalOffset
    $null = $coquille.GetMethod('ReconstruireVueEnsemble', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fenM, @())
    & $poser; $svApres = $zoneD.Content; $decApres = if ($svApres -is [Windows.Controls.ScrollViewer]) { $svApres.VerticalOffset } else { -1 }
    Cas "Vue d'ensemble : la position de défilement est gardée à la reconstruction toutes les 2 s" ($decAvant -ge 100 -and -not [object]::ReferenceEquals($svAvant, $svApres) -and [math]::Abs($decApres - $decAvant) -lt 1) "avant $decAvant, après $decApres"
    $fenM.Close()
    $styleB = $coquille.GetMethod('StyleDefilement', [Reflection.BindingFlags]'Static,NonPublic').Invoke($null, @())
    $sens = foreach ($o in 'Vertical', 'Horizontal') {
        $sb = New-Object Windows.Controls.Primitives.ScrollBar; $sb.Orientation = $o; $sb.Style = $styleB; $sb.Width = 200; $sb.Height = 200
        $sb.Measure((New-Object Windows.Size 200, 200)); $sb.Arrange((New-Object Windows.Rect 0, 0, 200, 200)); $sb.UpdateLayout()
        "$o=$($sb.Track.IsDirectionReversed)" }
    Cas "Barre de défilement : sens inversé pour la verticale seulement (défaut 8)" (($sens -join '|') -eq 'Vertical=True|Horizontal=False') ($sens -join '|')
    Cas "Vue d'ensemble : tuile focalisée retrouvée après la reconstruction toutes les 2 s (prérelecture de #205, D1)" (([IO.File]::ReadAllText("$src\Fluent.cs")).Contains('if (ouverte == NavigationFluent.VueEnsemble) ReconstruireVueEnsemble();') -and ([IO.File]::ReadAllText("$src\Fluent.cs")).Contains('tuilesVue[cle] = b;'))
    # Défaut 4 : focus rendu après le rafraîchissement périodique par la même brique sur toutes les pages de liste
    $fluentTxt = [IO.File]::ReadAllText("$src\Fluent.cs")
    $sansFocus = @(foreach ($cl in 'PageIncidentsFluent', 'PageReponsesFluent', 'PageSanteFluent', 'PageDetectionFluent', 'PageEtatServiceFluent', 'PageProtectionFluent', 'PageTraficFluent') {
        $i = $fluentTxt.IndexOf("class $cl "); $j = $fluentTxt.IndexOf("`n    class ", $i + 10); $k = $fluentTxt.IndexOf("`n    abstract class ", $i + 10)
        if ($k -gt 0 -and ($j -lt 0 -or $k -lt $j)) { $j = $k }
        if ($i -lt 0 -or -not $fluentTxt.Substring($i, $j - $i).Contains('Briques.GarderFocus(')) { $cl } })
    $ligneT = & $t 'LigneBord'; $briquesT = & $t 'Briques'
    $panneau = New-Object Windows.Controls.StackPanel
    0..3 | ForEach-Object { $lb = [Activator]::CreateInstance($ligneT, $true); $lb.Focusable = $true; $ligneT.GetField('EstOuverte').SetValue($lb, [bool]($_ -eq 0)); $null = $panneau.Children.Add($lb) }
    $cible = { param($rang, $premier) $c = $briquesT.GetMethod('CibleFocus').Invoke($null, [object[]]@($panneau.psobject.BaseObject, [int]$rang, [bool]$premier)); if ($null -eq $c) { 'aucune' } else { $panneau.Children.IndexOf($c) } }
    $cibles = "$(& $cible 2 $true)|$(& $cible 9 $true)|$(& $cible -1 $true)"
    $ligneT.GetField('EstOuverte').SetValue($panneau.Children[0], $false)
    $cibles += "|$(& $cible 9 $true)|$(& $cible 9 $false)"
    Cas "Focus rendu : au rang parcouru aux flèches, pas ramené à la ligne ouverte ; ligne ouverte si le rang a disparu ; premier seulement dans la liste (défaut A, D2)" ($cibles -eq '2|0|0|0|aucune') $cibles
    $encoreDans = { param($el) $briquesT.GetMethod('FocusEncoreDans').Invoke($null, [object[]]@($panneau.psobject.BaseObject, $el)) }
    $l3 = $panneau.Children[3]; $avantRetrait = & $encoreDans $l3; $panneau.Children.Clear(); $apresRetrait = & $encoreDans $l3
    Cas "Focus rendu : une ligne retirée par la reconstruction n'est plus « dans la liste », même si WPF n'a pas encore déplacé le focus (essai clavier en VM)" ($avantRetrait -and -not $apresRetrait -and -not (& $encoreDans $null)) "avant $avantRetrait, après $apresRetrait"
    Cas "Focus clavier rendu après le rafraîchissement : même brique sur les sept familles de pages de liste rafraîchies (défaut 4)" ($sansFocus.Count -eq 0) ($sansFocus -join ', ')
    Add-Type -AssemblyName System.ServiceProcess
    $etatT = & $t 'Etat'; [DateTime]$maint = [DateTime]::Now
    $etatDe = { param($date) if ($null -eq $date) { return $null }; $e = [Activator]::CreateInstance($etatT); $etatT.GetProperty('MisAJour').SetValue($e, $date); $e }
    $santeDe = { param($statutSvc, $date) $eo = & $etatDe $date; if ($null -ne $eo) { $eo = $eo.psobject.BaseObject }; if ($null -ne $statutSvc) { $statutSvc = $statutSvc.psobject.BaseObject }; $fenetreT.GetMethod('Sante', [Reflection.BindingFlags]'Static,NonPublic').Invoke($null, [object[]]@($statutSvc, $eo, $maint.psobject.BaseObject)) }
    $frais = $maint.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture); $vieux = $maint.AddDays(-2).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $en = [ServiceProcess.ServiceControllerStatus]::Running; $arr = [ServiceProcess.ServiceControllerStatus]::Stopped
    $santes = "$(& $santeDe $en $frais)|$(& $santeDe $en $vieux)|$(& $santeDe $en $null)|$(& $santeDe $arr $frais)|$(& $santeDe $null $frais)"
    Cas "Pied du rail : santé du service (en marche et frais 0, état ancien 1, état absent 1, arrêté 2, non installé 2)" ($santes -eq '0|1|1|2|2') $santes

    # Page Alertes (U2b) : actions offertes selon l'alerte, ordre et plafond de la liste, détail neutralisé
    $alertes = & $t 'VueAlertesFluent'; $alerteT = & $t 'Alerte'
    $nouvelle = { param([hashtable]$h) $a = [Activator]::CreateInstance($alerteT); foreach ($k in $h.Keys) { $alerteT.GetProperty($k).SetValue($a, $h[$k]) }; $a }
    $actions = { param($a) @($alertes.GetMethod('Actions').Invoke($null, @($a))) -join ',' }
    $complete = & $nouvelle @{ Id = '1'; Heure = '2026-11-09 10:00:00'; Niveau = 'Alerte'; Processus = 'x.exe'; Chemin = 'C:\x.exe'; Pid = [Nullable[int]]1234; Ip = '1.2.3.4' }
    Cas 'Alertes : toutes les actions pour une alerte complète, dans l''ordre' ((& $actions $complete) -eq 'bloquer,exception,isolerProgramme,suspendre,tuerChaine,quarantaine,emplacement') (& $actions $complete)
    $critique = & $nouvelle @{ Id = '2'; Heure = '2026-11-09 10:00:01'; Niveau = 'Critique'; Processus = 'y.exe'; Chemin = 'C:\y.exe'; Pid = [Nullable[int]]4 }
    Cas 'Alertes : critique sans exception, PID système (4) sans suspendre ni tuer, sans destination sans blocage' ((& $actions $critique) -eq 'isolerProgramme,quarantaine,emplacement') (& $actions $critique)
    $nue = & $nouvelle @{ Id = '3'; Heure = '2026-11-09 10:00:02'; Niveau = 'Info'; Processus = 'z' }
    Cas 'Alertes : sans chemin ni PID ni destination, seule l''exception' ((& $actions $nue) -eq 'exception') (& $actions $nue)
    $liste = [Activator]::CreateInstance([Collections.Generic.List``1].MakeGenericType($alerteT)); foreach ($a in $complete, $critique, $nue) { $liste.Add($a) }
    $ids = { param($n) @($alertes.GetMethod('Filtrer').Invoke($null, @($liste, $n)) | ForEach-Object { $_.Id }) -join ',' }
    Cas 'Alertes : plus récentes d''abord, filtre par niveau' ((& $ids $null) -eq '3,2,1' -and (& $ids 'Critique') -eq '2' -and (& $ids 'Alerte') -eq '1') "$(& $ids $null) / $(& $ids 'Critique')"
    for ($i = 0; $i -lt 520; $i++) { $liste.Add((& $nouvelle @{ Id = "n$i"; Heure = '2026-11-09 11:00:00'; Niveau = 'Info' })) }
    $plafond = @($alertes.GetMethod('Filtrer').Invoke($null, @($liste, $null)))
    Cas 'Alertes : au plus 500 affichées, les plus récentes' ($plafond.Count -eq 500 -and $plafond[0].Id -eq 'n519') "$($plafond.Count) ; première $($plafond[0].Id)"
    Cas 'Alertes : non lue après la dernière lecture seulement' ($alertes.GetMethod('NonLue').Invoke($null, @($complete, '2026-11-09 09:59:59')) -and -not $alertes.GetMethod('NonLue').Invoke($null, @($complete, '2026-11-09 10:00:00')))
    $piegee = & $nouvelle @{ Id = '4'; Heure = 'h'; Niveau = 'Alerte'; Processus = 'p'; Raisons = 'ok' + [char]0x202E + "exe.txt`r`nfaux"; Chemin = 'C:\a' + [char]0x200B + 'b.exe'; Conseil = '' }
    $lignes = @($alertes.GetMethod('Detail').Invoke($null, @($piegee)))
    $textes = ($lignes | ForEach-Object { $_.Texte }) -join '|'
    Cas 'Alertes : détail neutralisé (U+202E, largeur nulle, retours à la ligne), lignes vides omises, chemin en chasse fixe' (-not ($textes -match "[\u202E\u200B\r\n]") -and -not ($lignes | Where-Object { $_.Titre -eq 'Que faire' }) -and ($lignes | Where-Object { $_.Titre -eq 'Chemin' }).Chasse) $textes
    $fluentSrc = [IO.File]::ReadAllText("$src\Fluent.cs")
    Cas 'Alertes : niveau affiché par Visible (audit de #136, S136-01)' (-not $fluentSrc.Contains('Text = L.T(a.Niveau') -and ([regex]::Matches($fluentSrc, 'Canal\.Visible\(L\.T\(a\.Niveau')).Count -eq 3)
    # R-4 : bandeau des alertes gardées seulement en mémoire au-dessus de la liste, d'après etat.json (texte : VueSante,
    # testé dans test-incidents-interface.ps1) ; caché sans texte, compté dans la signature de l'affichage
    $fluentN = $fluentSrc -replace "`r`n", "`n"
    $guiN = ([IO.File]::ReadAllText("$src\Gui.cs")) -replace "`r`n", "`n"
    Cas 'R-4 Alertes : bandeau des alertes non écrites branché sur etat.json, caché sans texte, avant le bandeau des collectes' ($guiN.Contains('public string AlertesNonEcrites() { return VueSante.TexteAlertesNonEcrites(dernierEtat); }') -and $fluentN.Contains('string texteNonEcrites = source.AlertesNonEcrites() ?? "";') -and $fluentN.Contains('"|" + texteNonEcrites + "|"') -and $fluentN.Contains("nonEcrites.Text = texteNonEcrites;`n            nonEcrites.Visibility = texteNonEcrites == `"`" ? Visibility.Collapsed : Visibility.Visible;") -and $fluentN.Contains("bandeaux.Children.Add(nonEcrites);`n            bandeaux.Children.Add(bandeau);"))

    # PID d'une alerte ancienne (relecture de #136, remarque 5) : refus si le processus est lancé après l'alerte, heures dites sinon
    $pidA = & $t 'PidAlerte'
    $apres = { param($h, [DateTime]$d) [bool]$pidA.GetMethod('Posterieur').Invoke($null, @($h, [Nullable[DateTime]]$d)) }
    $base = [DateTime]::ParseExact('2026-11-09 10:00:00', 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    Cas 'PID d''alerte : lancé 5 s après l''alerte, refusé' (& $apres '2026-11-09 10:00:00' $base.AddSeconds(5))
    Cas 'PID d''alerte : lancé dans la seconde de l''alerte ou avant, accepté' (-not (& $apres '2026-11-09 10:00:00' $base.AddSeconds(2)) -and -not (& $apres '2026-11-09 10:00:00' $base.AddHours(-3)))
    Cas 'PID d''alerte : heure illisible ou lancement inconnu, rien de refusé (la confirmation élevée tranche)' (-not (& $apres 'h' $base.AddDays(1)) -and -not [bool]$pidA.GetMethod('Posterieur').Invoke($null, @('2026-11-09 10:00:00', $null)))
    Cas 'PID d''alerte : heure de création absente ou nulle, lancement inconnu' ($null -eq $pidA.GetMethod('Lancement').Invoke($null, @($null)) -and $null -eq $pidA.GetMethod('Lancement').Invoke($null, @([Nullable[long]]0)))
    $ligneP = [string]$pidA.GetMethod('Ligne').Invoke($null, @(('2026-11-09 10:00:00' + [char]0x202E), $null))
    Cas 'PID d''alerte : les deux heures dites, heure de l''alerte neutralisée, lancement « illisible »' ($ligneP.Contains('Alerte levée le 2026-11-09 10:00:00') -and -not ($ligneP -match "\u202E") -and $ligneP.EndsWith('lancé le illisible')) $ligneP
    $agir = $g0 = [IO.File]::ReadAllText("$src\Gui.cs") -replace "`r`n", "`n"
    $agir = $agir.Substring($agir.IndexOf('void AgirSur(object tag, string action)')); $agir = $agir.Substring(0, $agir.IndexOf("`n        }`n"))
    Cas 'PID d''alerte : AgirSur vérifie avant la question, et nom affiché neutralisé' ($agir.IndexOf('PidAlerte.Posterieur(a.Heure, lancement)') -gt 0 -and $agir.IndexOf('PidAlerte.Posterieur') -lt $agir.IndexOf('MessageBox.Show(libelles[action]') -and $agir.Contains('string vu = Canal.Visible(nom);') -and $agir.Contains('Raison = "action manuelle sur " + nom'))

    # Incidents (U2c) : transitions offertes, gravité, sections du panneau sans perte ni texte brut
    $vi = & $t 'VueIncidentsFluent'; $incT = & $t 'IncidentSuivi'
    $inc = { param([hashtable]$h) $x = [Activator]::CreateInstance($incT); foreach ($k in $h.Keys) { $incT.GetProperty($k).SetValue($x, $h[$k]) }; $x }
    $regles = { param([string[]]$r) $l = New-Object 'Collections.Generic.List[string]'; foreach ($x in $r) { $l.Add($x) }; , $l }
    $actI = { param($etat) @($vi.GetMethod('Actions').Invoke($null, @((& $inc @{ Id = 'i'; Etat = $etat })))) -join ',' }
    Cas 'Incidents : transitions offertes comme la page d''aujourd''hui' ((& $actI 'Ouvert') -eq 'PrisEnCharge,Clos' -and (& $actI 'PrisEnCharge') -eq 'Clos' -and (& $actI 'Clos') -eq 'Ouvert') "$(& $actI 'Ouvert') / $(& $actI 'PrisEnCharge') / $(& $actI 'Clos')"
    $grav = { param($x) [int]$vi.GetMethod('Gravite').Invoke($null, @($x)) }
    $risque = & $inc @{ Id = 'a'; Etat = 'Ouvert'; Niveau = 'Critique'; Regles = (& $regles 'LEU-001') }
    $sante = & $inc @{ Id = 'b'; Etat = 'Ouvert'; Niveau = 'Critique'; Regles = (& $regles 'SAN-001') }
    $clos = & $inc @{ Id = 'c'; Etat = 'Clos'; Niveau = 'Critique'; Regles = (& $regles 'LEU-001') }
    Cas 'Incidents : rouge pour un risque confirmé seulement, constat de santé à surveiller, clos estompé' ((& $grav $risque) -eq 2 -and (& $grav $sante) -eq 1 -and (& $grav $clos) -eq 0)
    $piege = & $inc @{ Id = 'p'; Etat = 'Ouvert'; Niveau = 'Alerte'; Entite = 'programme:c:\x' + [char]0x202E + 'exe.txt'; Ouverture = '2026-11-09 10:00:00'; Regles = (& $regles 'RES-002'); NombreAlertes = 0 }
    $detailI = [string]((& $t 'VueIncidents').GetMethod('Detail').Invoke($null, @($piege, $null)))
    $sections = @($vi.GetMethod('Sections').Invoke($null, @($detailI)))
    $avant = @(($detailI -replace "`r", '').Split("`n") | Where-Object { $_ -ne '' -and -not $_.StartsWith('-- ') }).Count
    $apresL = @($sections | ForEach-Object { $_.Texte.Split("`n") } | Where-Object { $_ -ne '' }).Count
    Cas 'Incidents : panneau en sections (résumé, Alertes, Chronologie, Transitions), aucune ligne perdue, texte neutralisé' ((@($sections | ForEach-Object { $_.Titre }) -join '|') -eq '|Alertes|Chronologie|Transitions' -and $avant -eq $apresL -and -not ((@($sections | ForEach-Object { $_.Texte }) -join '') -match "\u202E")) "$((@($sections | ForEach-Object { $_.Titre }) -join '|')) ; $avant / $apresL"

    # Réponses en cours (U2c) : détail de la ligne, récupération toujours écrite, cible en chasse fixe
    $lrT = & $t 'LigneReponse'; $lr = [Activator]::CreateInstance($lrT)
    foreach ($kv in @{ Quoi = 'q'; Cible = 'c:\a.exe (PID 9)'; Declencheur = 'LEU-001'; Depuis = '2026-11-09 10:00'; Echeance = '2026-11-09 14:00'; Etat = 'en cours'; Recuperation = 'r'; Bouton = 'Reprendre' }.GetEnumerator()) { $lrT.GetField($kv.Key).SetValue($lr, $kv.Value) }
    $dr = @((& $t 'VueReponsesFluent').GetMethod('Detail').Invoke($null, @($lr)))
    Cas 'Réponses : détail complet, récupération dite, cible en chasse fixe' ((@($dr | ForEach-Object { $_.Titre }) -join '|') -eq 'Cible|Déclencheur|Depuis|Relance|État|Récupération' -and ($dr | Where-Object { $_.Titre -eq 'Cible' }).Chasse) ((@($dr | ForEach-Object { $_.Titre }) -join '|'))
    Cas 'Réponses : sorte inconnue neutralisée (relecture de #137, constat 5)' (-not ([string]((& $t 'VueReponses').GetMethod('Libelle').Invoke($null, @(('Autre' + [char]0x202E + 'x')))) -match "\u202E"))

    # Détection (U3a) : noms TLS, chemins HTTP, noms DNS et messages des règles neutralisés ; gravité ; chasse fixe
    $vd = & $t 'VueDetectionFluent'; $idsT = & $t 'EtatIds'; $dpiT = & $t 'EtatDpi'; $detT = & $t 'DetectionIds'; $sesT = & $t 'SessionDpi'
    $nouv = { param($type, [hashtable]$h) $x = [Activator]::CreateInstance($type); foreach ($k in $h.Keys) { $type.GetProperty($k).SetValue($x, $h[$k]) }; $x }
    $listeDe = { param($type, $elements) $l = [Activator]::CreateInstance([Collections.Generic.List``1].MakeGenericType($type)); foreach ($e in $elements) { $l.Add($e) }; , $l }
    $piegeR = 'evil' + [char]0x202E + 'moc.exe' + "`r`nfaux"
    $ids = & $nouv $idsT @{ Detections = (& $listeDe $detT @((& $nouv $detT @{ Heure = '2026-11-10 10:00:00'; Sid = [long]2000001; Message = $piegeR; Niveau = 'Critique'; Source = '10.0.0.2:5000'; Destination = '1.2.3.4:443'; Bloque = $true }))) }
    $dpi = & $nouv $dpiT @{ Tls = (& $listeDe $sesT @((& $nouv $sesT @{ Heure = 'h'; Programme = 'p.exe'; Ip = '1.2.3.4'; Port = 443; Nom = $piegeR; Ja3 = 'abc'; Remarque = 'JA3 malveillant' }))); Dns = (& $listeDe $sesT @((& $nouv $sesT @{ Heure = 'h'; Programme = 'p.exe'; Ip = '9.9.9.9'; Nom = $piegeR }))) }
    $tout = foreach ($v in 0..4) { foreach ($x in @($vd.GetMethod('Lignes').Invoke($null, @($ids, $dpi, $v)))) { $x.Titre; $x.Etiquette; $x.Sous; foreach ($d in $x.Detail) { $d.Texte } } }
    Cas 'Détection : textes du réseau et des règles neutralisés dans les cinq vues (U+202E, retours à la ligne)' (-not ((@($tout) -join '|') -match "[\u202E\r\n]") -and @($tout).Count -gt 10) "$(@($tout).Count) textes"
    $ids0 = @($vd.GetMethod('Lignes').Invoke($null, @($ids, $dpi, 0)))[0]; $tls0 = @($vd.GetMethod('Lignes').Invoke($null, @($ids, $dpi, 1)))[0]
    Cas 'Détection : critique en rouge et bloqué dit, session TLS signalée en rouge, destination en chasse fixe' ($ids0.Gravite -eq 2 -and $ids0.Etiquette.Contains('bloqué') -and $tls0.Gravite -eq 2 -and ($ids0.Detail | Where-Object { $_.Titre -eq 'Destination' }).Chasse)
    Cas 'Détection : fichiers absents, aucune ligne et aucune exception' (@($vd.GetMethod('Lignes').Invoke($null, @($null, $null, 0))).Count -eq 0)
    $reseauSrc = [IO.File]::ReadAllText("$src\Reseau.cs")
    Cas 'Détection : page d''aujourd''hui neutralisée aussi, IPS et dossier des règles par les mêmes méthodes' ($reseauSrc.Contains('valeurs = valeurs.Select(v => Canal.Visible(v ?? "")).ToArray();') -and $reseauSrc.Contains('VueDetection.ChangerIps(chkIps.Checked);') -and $fluentSrc.Contains('VueDetection.ChangerIps(!ipsActif)') -and ([regex]::Matches($reseauSrc, 'Action = "config", Cible = "Ips"')).Count -eq 1)
    # Préalables de #138 : état de l'IPS inconnu si config.json est illisible ; « Copier » rend la valeur d'origine
    $infoInconnu = [string]((& $t 'VueDetection').GetMethod('Info').Invoke($null, @($null, $null, $null)))
    Cas 'Détection : config.json illisible, IPS dit « inconnu », jamais « inactif » (audit de #138, S138-01)' ($infoInconnu.Contains('IPS inconnu') -and -not $infoInconnu.Contains('inactif')) $infoInconnu
    Cas 'Détection : sans état lu, ni case active (aujourd''hui) ni bouton IPS (coquille)' ($reseauSrc.Contains('chkIps.Enabled = configLue != null;') -and $fluentSrc.Contains('bIps.Visibility = lu && ips.HasValue ? Visibility.Visible : Visibility.Collapsed;'))
    $siemSrc = [IO.File]::ReadAllText("$src\Siem.cs")
    Cas 'Copier : valeur d''origine (Détection, Réseau, Événements), affichage neutralisé (relecture de #138, constat 5)' ($reseauSrc.Contains('item.SubItems[k].Tag = Canal.Echappe(brutes[k]);') -and $reseauSrc.Contains('x.Tag as string ?? x.Text') -and $siemSrc.Contains('item.SubItems[k].Tag = Canal.Echappe(valeurs[k]);') -and $siemSrc.Contains('s.Tag as string ?? s.Text'))
    # Valeur copiée : exacte et lisible, mais sans retour à la ligne ni caractère invisible qui s'exécuterait au collage (audit de #139, S139-01)
    $canalT = $asm.GetType('DeR4Tizer.Canal'); $ech = $canalT.GetMethod('Echappe', [Reflection.BindingFlags]'Static,NonPublic')
    $copie = [string]$ech.Invoke($null, @(("x.exe`r`nStart-Process calc`t" + [char]0x202E + [char]0x2028 + [char]7 + 'é C:\a')))
    Cas 'Copier : retours à la ligne, tabulation, U+202E, U+2028 et contrôles échappés ; accents et chemins gardés' ($copie -ceq 'x.exe\r\nStart-Process calc\t\u202E\u2028\u0007é C:\a' -and -not ($copie -match "[\r\n\t\u202E\u2028\u0007]")) $copie

    # Événements (U3b) : textes des événements et des incidents de corrélation neutralisés, page d'aujourd'hui aussi
    $ve = & $t 'VueEvenementsFluent'; $evT = & $t 'Evenement'; $icT = & $t 'Incident'
    $ev = & $nouv $evT @{ Heure = '2026-11-10 10:00:00'; Source = 'securite'; Type = '4625'; Niveau = 'Alerte'; Utilisateur = 'adm' + [char]0x202E; Processus = 'x.exe'; Pid = [Nullable[int]]42; Ip = '1.2.3.4'; Port = 445; Message = $piegeR; Mitre = 'T1110' }
    $lev = $ve.GetMethod('Ligne', [type[]]@($evT)).Invoke($null, @($ev))
    $txt = (@($lev.Titre, $lev.Etiquette, $lev.Sous) + @($lev.Detail | ForEach-Object { $_.Texte })) -join '|'
    Cas 'Événements : événement neutralisé (message, utilisateur), alerte à surveiller, IP en chasse fixe' (-not ($txt -match "[\u202E\r\n]") -and $lev.Gravite -eq 1 -and ($lev.Detail | Where-Object { $_.Titre -eq 'IP' }).Chasse -and $txt.Contains('x.exe (PID 42)')) $txt
    $evs = New-Object 'Collections.Generic.List[string]'; $evs.Add('ligne 1' + [char]0x202E); $evs.Add("ligne`r`n2")
    $ic = & $nouv $icT @{ Heure = '2026-11-10 10:00:00'; Regle = 'COR-001'; Titre = 'Force brute' + [char]0x200B; Niveau = 'Critique'; Resume = 'r'; Evenements = $evs }
    $lic = $ve.GetMethod('Ligne', [type[]]@($icT)).Invoke($null, @($ic))
    $txtI = (@($lic.Titre, $lic.Etiquette, $lic.Sous) + @($lic.Detail | ForEach-Object { $_.Texte })) -join '|'
    $evDetail = ($lic.Detail | Where-Object { $_.Titre -eq 'Événements' }).Texte
    Cas 'Événements : incident de corrélation neutralisé, critique en rouge, une ligne par événement lié' (-not ($txtI -match "[\u202E\u200B\r]") -and $lic.Gravite -eq 2 -and @($evDetail.Split("`n")).Count -eq 2) $txtI
    Cas 'Événements : avant la première recherche, « Recherche… », jamais « aucun événement »' (([string]$ve.GetMethod('Resume').Invoke($null, @($null, $null, $null))) -eq 'Recherche…')
    $tr = (& $t 'RechercheSiem').GetMethod('Tranche')
    $deb = [DateTime]'2026-11-10 00:00:00'; $fin = $deb.AddHours(24)
    $a = @($deb, $fin, 48, 0, [DateTime]::MinValue, [DateTime]::MinValue); $tr.Invoke($null, $a) | Out-Null
    $b = @($deb, $fin, 48, 47, [DateTime]::MinValue, [DateTime]::MinValue); $tr.Invoke($null, $b) | Out-Null
    $segm = { param($i, $a, $c, $m) @((& $t 'ChronologieFluent').GetMethod('Segments', [Reflection.BindingFlags]'Static,NonPublic').Invoke($null, @([int]$i, [int]$a, [int]$c, [int]$m, [double]66))) }
    $s1 = & $segm 5000 0 3 5003
    Cas 'Événements : 3 critiques parmi 5000 infos, segment critique de 2 px au moins (relecture de #139, constat 6b)' ($s1[2] -ge 2 -and $s1[1] -eq 0 -and $s1[0] -gt 0) ($s1 -join ' / ')
    $s2 = & $segm 0 0 0 10
    Cas 'Événements : tranche vide, aucun segment' (($s2 | Measure-Object -Sum).Sum -eq 0)
    Cas 'Événements : chronologie avec maximum et heures écrits (constat 6a)' ($fluentSrc.Contains('L.T("max {0} par tranche, hauteur en racine carrée")') -and $fluentSrc.Contains('g.DrawText(milieu,'))
    Cas 'Événements : chronologie en 48 tranches, de début à fin' ($a[4] -eq $deb -and $b[5] -eq $fin -and ($a[5] - $a[4]).TotalMinutes -eq 30)
    Cas 'Événements : page d''aujourd''hui neutralisée (cellules, info-bulle, détail), même recherche que la coquille' ($siemSrc.Contains('new ListViewItem(valeurs.Select(v => Canal.Visible(v ?? "")).ToArray())') -and $siemSrc.Contains('item.ToolTipText = Canal.Visible(e.Message ?? "");') -and $siemSrc.Contains('"\n" + v(e.Message);') -and $siemSrc.Contains('RechercheSiem.ChercherSur(texte, source, niveauMin') -and $fluentSrc.Contains('RechercheSiem.ChercherSur(texte, src, niv'))
    # Connexions (U4a) : actions selon la ligne, tri par gravité puis score, détail et copie neutralisés ou échappés
    $vc = & $t 'VueConnexionsFluent'; $fluxT = & $t 'FluxInfo'
    $fx = { param([hashtable]$h) & $nouv $fluxT $h }
    $complet = & $fx @{ Cle = 'a'; Score = 2; Processus = 'x' + [char]0x202E + 'exe'; Pid = 42; Chemin = 'C:\x.exe'; Ip = '1.2.3.4'; NomDns = 'evil.test'; Port = 443; Raisons = 'nouveau'; Signataire = 'S'; PremiereVue = '2026-11-10 09:00:00'; LigneCommande = "x.exe`r`n-c calc"; Origine = 'Internet' }
    $actionsC = { param($f) (@($vc.GetMethod('Actions').Invoke($null, @($f))) -join ',') }
    Cas 'Connexions : toutes les actions pour une ligne complète, dans l''ordre du menu d''aujourd''hui' ((& $actionsC $complet) -eq 'bloquer,bloquerIp,isolerProgramme,suspendre,reprendre,tuer,quarantaine,emplacement,copier') (& $actionsC $complet)
    $systeme = & $fx @{ Cle = 'b'; Score = 0; Processus = 'System'; Pid = 4; Ip = '5.6.7.8'; Port = 80; Raisons = '' }
    Cas 'Connexions : PID système (4) sans suspendre ni tuer, sans chemin ni isoler ni quarantaine, sans nom un seul blocage' ((& $actionsC $systeme) -eq 'bloquer,copier') (& $actionsC $systeme)
    $menace = & $fx @{ Cle = 'c'; Score = 1; Processus = 'm'; Pid = 50; Ip = '9.9.9.9'; Port = 80; Raisons = 'MENACE liste' }
    $alerteF = & $fx @{ Cle = 'd'; Score = 5; Processus = 'n'; Pid = 51; Ip = '8.8.8.8'; Port = 80; Raisons = 'x' }
    $calme = & $fx @{ Cle = 'e'; Score = 0; Processus = 'a'; Pid = 52; Ip = '7.7.7.7'; Port = 80; Raisons = 'BLOQUÉ' }
    $lf = New-Object "Collections.Generic.List[$($fluxT.FullName)]"; foreach ($x in $calme, $complet, $menace, $alerteF) { $lf.Add($x) }
    $cles = { param($n) (@($vc.GetMethod('Filtrer').Invoke($null, [object[]]@($lf.PSObject.BaseObject, [int]$n)) | ForEach-Object { $_.Cle }) -join ',') }
    # « Suspectes » suit le même seuil que la pastille (gravité >= 1) : a (score 2, gravité 0) n'y est plus, comme il n'a pas de pastille
    Cas 'Connexions : menace d''abord, puis score ; « Suspectes » = pastille (gravité >= 1), pas score >= 1' ((& $cles 0) -eq 'c,d,a,e' -and (& $cles 1) -eq 'c,d' -and (& $cles 2) -eq 'c') "$(& $cles 0) / $(& $cles 1) / $(& $cles 2)"
    Cas 'Connexions : gravité (menace 2, score de 3 au moins 1), ligne bloquée estompée' ($vc.GetMethod('Gravite').Invoke($null, @($menace)) -eq 2 -and $vc.GetMethod('Gravite').Invoke($null, @($alerteF)) -eq 1 -and $vc.GetMethod('Gravite').Invoke($null, @($complet)) -eq 0 -and $vc.GetMethod('Bloquee').Invoke($null, @($calme)))
    $dc = @($vc.GetMethod('Detail').Invoke($null, @($complet)))
    $txtC = (@($dc | ForEach-Object { $_.Texte }) + @($vc.GetMethod('Sous').Invoke($null, @($complet)), $vc.GetMethod('Destination').Invoke($null, @($complet)))) -join '|'
    Cas 'Connexions : détail neutralisé (U+202E, retours à la ligne), chemin et ligne de commande en chasse fixe' (-not ($txtC -match "[\u202E\r\n]") -and ($dc | Where-Object { $_.Titre -eq 'Chemin' }).Chasse -and ($dc | Where-Object { $_.Titre -eq 'Ligne de commande' }).Chasse) $txtC
    $copieC = [string]$vc.GetMethod('Copie').Invoke($null, @($complet))
    Cas 'Connexions : copie des colonnes d''aujourd''hui, valeur d''origine échappée (S139-01)' ($copieC -ceq ("2`tx\u202Eexe`t`t42`tevil.test (1.2.3.4)`t443`tS`t2026-11-10 09:00:00`tnouveau")) $copieC
    $res = { param($l, $lu, $ill, $p) [string]$vc.GetMethod('Resume').Invoke($null, [object[]]@($l.PSObject.BaseObject, [bool]$lu, [bool]$ill, '2026-11-10 10:00:00', $p)) }
    $vide = New-Object "Collections.Generic.List[$($fluxT.FullName)]"
    Cas 'Connexions : avant lecture « Lecture en cours… », illisible sans liste « rien n''est conclu », jamais « 0 connexion »' ((& $res $vide $false $false $null) -eq 'Lecture en cours…' -and (& $res $vide $true $true $null).Contains('rien n''est conclu') -and -not (& $res $vide $true $true $null).Contains('0 connexion'))
    $r2 = & $res $lf $true $true 'Connexions indisponible (x) : connexions réseau non vues'
    Cas 'Connexions : illisible après une lecture, dernier affichage gardé et dit ; collecte en panne dite' ($r2.Contains('dernier affichage gardé') -and $r2.Contains('4 connexion(s)') -and $r2.Contains('Liste incomplète')) $r2
    $etatT = & $t 'Etat'; $collT = & $t 'EtatCollecte'
    $lc = New-Object "Collections.Generic.List[$($collT.FullName)]"; $lc.Add((& $nouv $collT @{ Id = 'Connexions'; Etat = 'Indisponible'; Raison = 'r' + [char]0x202E }))
    $etatP = & $nouv $etatT @{ Collectes = $lc }
    $panne = [string](& $t 'VueReseauFluent').GetMethod('Panne').Invoke($null, @($etatP, 'Connexions'))
    Cas 'Connexions : collecte en panne trouvée et neutralisée, aucune pour une autre collecte' ($panne.Contains([string](& $t 'Couverture').GetMethod('Nom').Invoke($null, @('Connexions'))) -and -not ($panne -match "\u202E") -and $null -eq (& $t 'VueReseauFluent').GetMethod('Panne').Invoke($null, @($etatP, 'Processus'))) $panne

    # T-4 : sous-titre de Connexions au même seuil que l'onglet « Suspectes » et la pastille (cause 1 de la PR #308)
    $rT4 = & $res $lf $true $false $null
    $nSus = @($vc.GetMethod('Filtrer').Invoke($null, [object[]]@($lf.PSObject.BaseObject, [int]1))).Count
    Cas 'T-4 Connexions : sous-titre au seuil de l''onglet « Suspectes » (gravité >= 1), score faible compté à part, jamais dit suspect' ($nSus -eq 2 -and $rT4.Contains("dont $nSus suspecte(s)") -and $rT4.Contains('1 avec un score faible (1 à 2), non comptée(s) comme suspecte(s).')) $rT4

    # Chaînes (U4a) : chaînes au score positif, plus lourdes d'abord ; seuil 12 ; arbre, détail et copie
    $vch = & $t 'VueChainesFluent'; $chT = & $t 'Chaine'; $noT = & $t 'NoeudChaine'
    $nds = New-Object "Collections.Generic.List[$($noT.FullName)]"
    $nds.Add((& $nouv $noT @{ Profondeur = 0; Pid = 100; Nom = 'explorer.exe'; Score = 0; Chemin = 'C:\Windows\explorer.exe' }))
    $nds.Add((& $nouv $noT @{ Profondeur = 1; Pid = 101; Nom = 'cmd' + [char]0x202E + '.exe'; Score = 8; Raisons = 'r'; Chemin = 'C:\cmd.exe'; LigneCommande = "cmd /c`r`nwhoami" }))
    $nds.Add((& $nouv $noT @{ Profondeur = 2; Pid = 4; Nom = 'System'; Score = 6 }))
    $forte = & $nouv $chT @{ Racine = 'r1'; Score = 14; Resume = 'chaîne' + [char]0x200B; Depuis = '10:00'; Noeuds = $nds }
    $faible = & $nouv $chT @{ Racine = 'r2'; Score = 3; Resume = 'b'; Depuis = '09:00' }
    $nulle = & $nouv $chT @{ Racine = 'r3'; Score = 0; Resume = 'c'; Depuis = '08:00' }
    $lch = New-Object "Collections.Generic.List[$($chT.FullName)]"; foreach ($x in $faible, $nulle, $forte) { $lch.Add($x) }
    $susL = $vch.GetMethod('Suspectes').Invoke($null, [object[]](, $lch.PSObject.BaseObject)); $sus = @($susL)
    Cas 'Chaînes : score nul écarté (comme aujourd''hui), plus lourdes d''abord' ((@($sus | ForEach-Object { $_.Racine }) -join ',') -eq 'r1,r2') (@($sus | ForEach-Object { $_.Racine }) -join ',')
    Cas 'Chaînes : au-delà de 12 critique, nœud qui compte en rouge, nœud à 0 neutre' ($vch.GetMethod('Gravite').Invoke($null, @($forte)) -eq 2 -and $vch.GetMethod('Gravite').Invoke($null, @($faible)) -eq 1 -and $vch.GetMethod('GraviteNoeud').Invoke($null, @($forte, $nds[1])) -eq 2 -and $vch.GetMethod('GraviteNoeud').Invoke($null, @($forte, $nds[0])) -eq 0)
    $briq = & $t 'Briques'
    $nivCh = { param($g) [string]$briq.GetMethod('NiveauChaine').Invoke($null, @([int]$g)) }
    $nivRi = { param($g) [string]$briq.GetMethod('NiveauRisque').Invoke($null, @([int]$g)) }
    Cas 'Vocabulaire : chaîne au-delà de 12 dit « Alerte » (pas « Menace ») ; Connexions garde « Menace » ; gravité 1 = « Suspecte » ; gravité 0 = rien' ((& $nivCh 2) -eq 'Alerte' -and (& $nivCh 1) -eq 'Suspecte' -and (& $nivCh 0) -eq '' -and (& $nivRi 2) -eq 'Menace' -and (& $nivRi 1) -eq 'Suspecte') "chaîne $(& $nivCh 2) / connexion $(& $nivRi 2)"
    $actionsN = { param($n) (@($vch.GetMethod('Actions').Invoke($null, @($n))) -join ',') }
    Cas 'Chaînes : actions du menu d''aujourd''hui, PID système sans tuer ni suspendre' ((& $actionsN $nds[1]) -eq 'tuerChaine,suspendre,quarantaine,isolerProgramme,emplacement,copier' -and (& $actionsN $nds[2]) -eq 'copier') "$(& $actionsN $nds[1]) / $(& $actionsN $nds[2])"
    $txtN = (@($vch.GetMethod('Detail').Invoke($null, @($nds[1])) | ForEach-Object { $_.Texte }) + @([string]$vch.GetMethod('Resume').Invoke($null, [object[]]@($susL, $true, $false, '2026-11-10 10:00:00', $null)), [string]$vch.GetMethod('Sous').Invoke($null, @($forte)))) -join '|'
    Cas 'Chaînes : détail et résumé neutralisés' (-not ($txtN -match "[\u202E\u200B\r\n]") -and $txtN.Contains('2 chaîne(s) suspecte(s), dont 1 au-delà')) $txtN
    $copieN = [string]$vch.GetMethod('Copie').Invoke($null, @($nds[1]))
    Cas 'Chaînes : copie sans retrait, valeur d''origine échappée' ($copieN -ceq ("cmd\u202E.exe`t101`t8`tr`tcmd /c\r\nwhoami")) $copieN
    $vchVide = New-Object "Collections.Generic.List[$($chT.FullName)]"
    Cas 'Chaînes : avant lecture « Lecture en cours… », lue et vide « aucune chaîne suspecte »' (([string]$vch.GetMethod('Resume').Invoke($null, [object[]]@($vchVide.PSObject.BaseObject, $false, $false, $null, $null))) -eq 'Lecture en cours…' -and ([string]$vch.GetMethod('Resume').Invoke($null, [object[]]@($vchVide.PSObject.BaseObject, $true, $false, $null, $null))).StartsWith('Aucune chaîne suspecte'))
    # T-20, étape 2 : page Chaînes en dossier d'analyse. Données fictives (comptes user01, domaines example.*, RFC 5737),
    # lues par le même désérialiseur que l'interface (Commun.Json) : champs de l'étape 1 (#323) présents ou absents
    $json = (& $t 'Commun').GetMethod('Json').Invoke($null, @())
    # Objets passés à Invoke : jamais l'enveloppe PowerShell (PSObject) d'un résultat de pipeline
    $bo = { param($o) if ($null -ne $o -and $o -is [Management.Automation.PSObject]) { $o.PSObject.BaseObject } else { $o } }
    $lire = { param($texte) $json.GetType().GetMethods() | Where-Object { $_.Name -eq 'Deserialize' -and $_.IsGenericMethod } | Select-Object -First 1 | ForEach-Object { & $bo ($_.MakeGenericMethod((& $t 'Etat')).Invoke($json, @([string]$texte))) } }
    $s = { param($code, $score, $heure, $tech, $raison) '{"Code":"' + $code + '","Score":' + $score + ',"Heure":"2026-11-23 ' + $heure + '","Techniques":[' + (($tech | ForEach-Object { '"' + $_ + '"' }) -join ',') + '],"Raison":"' + $raison + '"}' }
    $n = { param($prof, $pid_, $nom, $chemin, $ppid, $vivant, $fin, $lien, [string[]]$sig, $parentNom = '', $score = -1) $sc = if ($score -ge 0) { $score } else { 0 }; '{"Profondeur":' + $prof + ',"Pid":' + $pid_ + ',"Nom":"' + $nom + '","Chemin":"' + $chemin + '","LigneCommande":"' + $nom + '.exe -x","Score":' + $sc + ',"Raisons":"r","ParentPid":' + $ppid + ',"Creation":"2026-11-23 10:40:49.102","CreationExacte":true,"Vivant":' + $vivant + ',"Fin":"' + $fin + '","Lien":"' + $lien + '","ParentNom":"' + $parentNom + '","Signaux":[' + ($sig -join ',') + '],"SignauxTronques":0}' }
    $sPrc1 = & $s 'PRC-001#interpreteur' 8 '10:40:52' @('T1204.002') 'document Office qui lance un interpréteur'
    $sPrc2 = & $s 'PRC-002#encode' 6 '10:40:53' @('T1059.001', 'T1027') 'PowerShell obscurci ou qui télécharge du code'
    $sRes = & $s 'RES-002#nouvelle' 3 '10:40:55' @('T1071.001') 'réseau : connexion vers 203.0.113.45:443 (cdn.example.net)'
    $sPrc3 = & $s 'PRC-003#rundll32' 5 '10:41:02' @('T1218.011') 'outil Windows détourné : rundll32'
    $w = 'C:\\Windows\\System32\\'
    $c1 = '{"Racine":"WINWORD","Score":31,"Resume":"WINWORD → cmd → powershell → rundll32","Depuis":"2026-11-23 10:40:52","Identite":"WINWORD#4812@1db5","Entite":"programme:C:\\Program Files\\Office\\WINWORD.EXE","NoeudsTronques":212,"Noeuds":[' + ((
            (& $n 0 4812 'WINWORD' 'C:\\Program Files\\Office\\WINWORD.EXE' 3016 'true' '' 'racine-systeme' @() 'explorer' 0),
            (& $n 1 6120 'cmd' ($w + 'cmd.exe') 4812 'false' '2026-11-23 10:40:57.000' 'suivi' @($sPrc1) '' 8),
            (& $n 2 6344 'powershell' ($w + 'powershell.exe') 6120 'false' '2026-11-23 10:41:09.000' 'suivi' @($sPrc2, $sRes) '' 9),
            (& $n 3 6988 'certutil' ($w + 'certutil.exe') 6344 'false' '' 'suivi' @($sPrc3) '' 5),
            (& $n 3 7012 'rundll32' ('C:\\Users\\user01\\AppData\\Local\\Temp\\' + ('x' * 989) + '…') 6344 'true' '' 'suivi' @($sPrc3, $sRes) '' 9)) -join ',') + ']}'
    $ps = (1..11 | ForEach-Object { & $n 2 (5000 + 4 * $_) 'powershell' ($w + 'powershell.exe') 4410 ($(if ($_ -eq 11) { 'true' } else { 'false' })) '' 'suivi' @($sPrc2) '' 6 })
    $c2 = '{"Racine":"wscript","Score":14,"Resume":"wscript → cmd → powershell → rundll32","Depuis":"2026-11-23 10:12:04","Identite":"wscript#3920@1db5","Entite":"chaine:wscript#3920@1db5","Noeuds":[' + ((
            @((& $n 0 3920 'wscript' ($w + 'wscript.exe') 2208 'false' '' 'pid-reutilise' @()), (& $n 1 4410 'cmd' ($w + 'cmd.exe') 3920 'true' '' 'suivi-approche' @())) + $ps +
            @((& $n 2 5532 'powershell' ($w + 'powershell.exe') 4410 'false' '' 'suivi' @($sPrc2, $sRes) '' 9), (& $n 3 8120 'rundll32' ($w + 'rundll32.exe') 5532 'true' '' 'suivi' @($sPrc3) '' 5))) -join ',') + ']}'
    $etatT20 = & $lire ('{"MisAJour":"2026-11-23 10:42:05","ChainesTronquees":true,"Chaines":[' + $c1 + ',' + $c2 + ']}')
    $ancienT20 = & $lire '{"MisAJour":"2026-11-23 10:42:05","Chaines":[{"Racine":"WINWORD","Score":31,"Resume":"WINWORD → cmd","Depuis":"2026-11-23 10:40:52","Noeuds":[{"Profondeur":0,"Pid":4812,"Nom":"WINWORD","Score":0},{"Profondeur":1,"Pid":6120,"Nom":"cmd","Score":8,"Raisons":"document Office qui lance un interpréteur","Chemin":"C:\\Windows\\System32\\cmd.exe"},{"Profondeur":2,"Pid":6344,"Nom":"powershell","Score":9},{"Profondeur":1,"Pid":7000,"Nom":"conhost","Score":2}]}]}'
    $etatT20 = & $bo $etatT20; $ancienT20 = & $bo $ancienT20
    $ch1 = & $bo $etatT20.Chaines[0]; $ch2 = & $bo $etatT20.Chaines[1]; $chA = & $bo $ancienT20.Chaines[0]
    $nd = { param($c, $p) foreach ($x in $c.Noeuds) { if ($x.Pid -eq $p) { return (& $bo $x) } } }
    Cas 'T-20 lecture : champs de l''étape 1 lus (Vivant vrai/faux, Lien, signaux, PID parent, ChainesTronquees) ; absents d''un service plus ancien : null, jamais « terminé »' (
        (& $nd $ch1 4812).Vivant -eq $true -and (& $nd $ch1 6120).Vivant -eq $false -and (& $nd $ch1 6344).Signaux.Count -eq 2 -and (& $nd $ch1 6120).ParentPid -eq 4812 -and $etatT20.ChainesTronquees -and
        $null -eq (& $nd $chA 6120).Vivant -and $null -eq (& $nd $chA 6120).Lien -and -not $ancienT20.ChainesTronquees -and $vch.GetMethod('NouveauFormat').Invoke($null, @($ch1)) -and -not $vch.GetMethod('NouveauFormat').Invoke($null, @($chA)) -and
        -not $vch.GetMethod('Termine').Invoke($null, @((& $nd $chA 6120))))

    # Actions : tuer et suspendre jamais sur un processus vu terminé ; aucune action de chemin sur un chemin coupé (« … »)
    $act = { param($x) (@($vch.GetMethod('Actions').Invoke($null, @($x))) -join ',') }
    Cas 'T-20 actions : processus terminé sans tuer ni suspendre ; en cours ou service plus ancien (état inconnu) : comme avant' (
        (& $act (& $nd $ch1 6120)) -eq 'quarantaine,isolerProgramme,emplacement,copier' -and (& $act (& $nd $ch1 4812)) -eq 'tuerChaine,suspendre,quarantaine,isolerProgramme,emplacement,copier' -and
        (& $act (& $nd $chA 6120)) -eq 'tuerChaine,suspendre,quarantaine,isolerProgramme,emplacement,copier') "$(& $act (& $nd $ch1 6120)) / $(& $act (& $nd $ch1 4812))"
    Cas 'T-20 actions : chemin coupé par le service (1 024 points de code puis « … », 1 025 en tout) : ni quarantaine, ni isolement, ni emplacement ; tuer reste (processus en cours)' ((& $act (& $nd $ch1 7012)) -eq 'tuerChaine,suspendre,copier' -and (& $nd $ch1 7012).Chemin.Length -eq 1025) "$(& $act (& $nd $ch1 7012)) ; $((& $nd $ch1 7012).Chemin.Length)"
    # Prérelecture de #325, D1 : « … » est permis dans un nom de fichier ; seule la coupe du service retire les actions de chemin
    $noT20 = & $t 'NoeudChaine'
    $court = & $nouv $noT20 @{ Pid = 200; Nom = 'notes'; Chemin = 'C:\Partage\notes…'; Lien = 'suivi'; Vivant = [Nullable[bool]]$true }
    $coupe = { param($x) [bool]$vch.GetMethod('CheminCoupe').Invoke($null, @([string]$x)) }
    $emoji = [char]::ConvertFromUtf32(0x1F600)
    Cas 'T-20 actions : chemin court qui finit par « … » (nom de fichier permis) garde quarantaine, isolement et emplacement ; 1 024 points de code finissant par « … » non plus coupé' (
        (& $act $court) -eq 'tuerChaine,suspendre,quarantaine,isolerProgramme,emplacement,copier' -and -not (& $coupe 'C:\a…') -and -not (& $coupe (('x' * 1023) + '…')) -and (& $coupe (('x' * 1024) + '…'))) (& $act $court)
    Cas 'T-20 actions : longueur comptée en points de code, pas en unités UTF-16 (une paire de substitution compte pour un)' (
        (& $coupe (('x' * 1023) + $emoji + '…')) -and -not (& $coupe (('x' * 1022) + $emoji + '…'))) "$((('x' * 1022) + $emoji + '…').Length) unités"

    # Filtres par type de nœud et compteurs ; filtres d'état non proposés à un service plus ancien (« 0 » serait faux)
    $cpt = { param($c) (0..5 | ForEach-Object { if ($vch.GetMethod('FiltrePropose').Invoke($null, @($c, [int]$_))) { [string]$vch.GetMethod('Compter').Invoke($null, @($c, [int]$_)) } else { '-' } }) -join ',' }
    Cas 'T-20 filtres : Tous, Avec signaux, Sans signal, En cours, Terminés, Lien incertain comptés ; lien incertain = heure approchée ou parent non suivi (pas la racine système)' ((& $cpt $ch1) -eq '5,4,1,2,3,0' -and (& $cpt $ch2) -eq '15,13,2,3,12,2') "$(& $cpt $ch1) / $(& $cpt $ch2)"
    Cas 'T-20 filtres : service plus ancien, seuls Tous, Avec signaux, Sans signal' ((& $cpt $chA) -eq '4,3,1,-,-,-') (& $cpt $chA)

    # Graphe : répétitions regroupées (même parent, programme, ligne de commande, codes), case fantôme, couches, placement
    $gr = { param($c, $reg, $choisi) & $bo ($vch.GetMethod('Graphe').Invoke($null, @((& $bo $c), [bool]$reg, $choisi))) }
    $g2 = & $gr $ch2 $true $null
    $cases2 = @($g2.Cases)
    $groupe = $cases2 | Where-Object { $_.Membres.Count -gt 1 }
    $fant = $cases2 | Where-Object { $_.Fantome }
    $desc = ($cases2 | ForEach-Object { if ($_.Fantome) { 'F:' + $_.Titre + '/' + $_.Sous } else { "$($_.Couche):" + $_.Premier.Nom + 'x' + $_.Membres.Count } }) -join ' '
    Cas 'T-20 graphe : 11 PowerShell identiques en une case ×11 ; celui qui a un signal de plus (RES-002) à part, avec son enfant ; 15 processus en 5 cases plus la case fantôme' (
        $cases2.Count -eq 6 -and $groupe.Membres.Count -eq 11 -and @($cases2 | Where-Object { -not $_.Fantome -and $_.Premier.Pid -eq 8120 })[0].Parent.Premier.Pid -eq 5532 -and $g2.Processus -eq 15) $desc
    Cas 'T-20 graphe : case fantôme du parent non suivi de la tête (« PID 2208 », PID repris), à gauche ; tête en couche 1' ($fant.Titre -eq 'PID 2208' -and $fant.Sous -eq 'PID repris' -and $fant.Couche -eq 0 -and $fant.Enfants[0].Premier.Pid -eq 3920 -and $fant.Enfants[0].Couche -eq 1) $desc
    $g2b = & $gr $ch2 $false $null
    Cas 'T-20 graphe : regroupement désactivé, une case par processus (15 plus la fantôme)' (@($g2b.Cases).Count -eq 16 -and @($g2b.Cases | Where-Object { $_.Membres.Count -gt 1 }).Count -eq 0) "$(@($g2b.Cases).Count)"
    $g1 = & $gr $ch1 $true $null
    $c1s = @($g1.Cases)
    $parBox = { param($p) foreach ($x in $c1s) { if (-not $x.Fantome -and $x.Premier.Pid -eq $p) { return (& $bo $x) } } }
    $psB = & $parBox 6344; $cuB = & $parBox 6988; $rdB = & $parBox 7012
    $chev = $false; foreach ($a in $c1s) { foreach ($b in $c1s) { if ($a -ne $b -and $a.Couche -eq $b.Couche -and [math]::Abs($a.Y - $b.Y) -lt $vch.GetField('HauteurCase').GetValue($null)) { $chev = $true } } }
    Cas 'T-20 placement : une colonne par couche (parents à gauche), parent centré sur ses enfants, aucune case en chevauche une autre' (
        $psB.X -lt $cuB.X -and $cuB.X -eq $rdB.X -and [math]::Abs($psB.Y - ($cuB.Y + $rdB.Y) / 2) -lt 0.01 -and -not $chev -and (& $parBox 4812).Parent.Fantome -and (& $parBox 4812).Parent.Titre -eq 'explorer') "ps $($psB.X),$($psB.Y) certutil $($cuB.X),$($cuB.Y) rundll32 $($rdB.X),$($rdB.Y)"
    $style = { param($l, $nv) [int]$vch.GetMethod('StyleLien').Invoke($null, @([string]$l, [bool]$nv)) }
    Cas 'T-20 traits : plein suivi, pointillé heure approchée, tirets parent non suivi, plein discret racine système ; service plus ancien toujours plein' ((& $style 'suivi' $true) -eq 0 -and (& $style 'suivi-approche' $true) -eq 1 -and (& $style 'pid-reutilise' $true) -eq 2 -and (& $style 'parent-service' $true) -eq 2 -and (& $style 'racine-systeme' $true) -eq 3 -and (& $style 'suivi-approche' $false) -eq 0)
    $gA = & $gr $chA $true $null
    $cA = @($gA.Cases)
    Cas 'T-20 graphe, service plus ancien : parent déduit du retrait (comme la vue texte), aucune case fantôme, aucun regroupement' (@($cA | Where-Object { $_.Fantome }).Count -eq 0 -and @($cA | Where-Object { $_.Premier.Pid -eq 6344 })[0].Parent.Premier.Pid -eq 6120 -and @($cA | Where-Object { $_.Premier.Pid -eq 7000 })[0].Parent.Premier.Pid -eq 4812 -and $cA.Count -eq 4) (($cA | ForEach-Object { "$($_.Premier.Pid)<$(if ($_.Parent) { $_.Parent.Premier.Pid })" }) -join ' ')

    # Repli au-delà de 40 cases par couche : 299 enfants distincts de la tête, la case choisie reste visible
    $grand = '{"Racine":"t","Score":40,"Resume":"t","Depuis":"x","Noeuds":[' + ((@((& $n 0 10000 't' 'C:\\t.exe' 900 'true' '' 'parent-inconnu' @())) + (1..299 | ForEach-Object { & $n 1 (10000 + 4 * $_) 'e' 'C:\\e.exe' 10000 'false' '' 'suivi' @() '' ($_ % 7) })) -join ',') + ']}'
    $chG = & $bo (& $lire ('{"Chaines":[' + $grand + ']}')).Chaines[0]
    $gG = & $gr $chG $false ([Nullable[int]]11196)
    $couche2 = @($gG.Cases | Where-Object { $_.Couche -eq 2 })
    $repli = $couche2 | Where-Object { $_.Repli }
    Cas 'T-20 repli : 40 cases au plus par couche puis « +259 de plus », la case choisie (au-delà des 40 premières) reste visible, les plus lourdes d''abord' (
        @($couche2 | Where-Object { -not $_.Repli }).Count -eq 40 -and $repli.Replies.Count -eq 259 -and $repli.Titre -eq '+259 de plus' -and @($couche2 | Where-Object { -not $_.Repli -and $_.Premier.Pid -eq 11196 }).Count -eq 1 -and
        @($couche2 | Where-Object { -not $_.Repli -and $_.Premier.Score -eq 0 -and $_.Premier.Pid -ne 11196 }).Count -eq 0) "$(@($couche2).Count) cases, repli $($repli.Replies.Count)"

    # Clavier du graphe : gauche parent, droite premier enfant, haut / bas case voisine de la couche, début
    $vois = { param($g, $c, $k) $vch.GetMethod('Voisin').Invoke($null, @((& $bo $g), (& $bo $c), [string]$k)) }
    Cas 'T-20 clavier : Gauche = parent, Droite = premier enfant, Haut / Bas = voisine de la même couche, Début = première case' (
        (& $vois $g1 $psB 'Gauche').Premier.Pid -eq 6120 -and (& $vois $g1 $psB 'Droite').Premier.Pid -eq 6988 -and (& $vois $g1 $cuB 'Bas').Premier.Pid -eq 7012 -and (& $vois $g1 $rdB 'Haut').Premier.Pid -eq 6988 -and
        (& $vois $g1 $rdB 'Bas').Premier.Pid -eq 7012 -and (& $vois $g1 $null 'Debut').Fantome)

    # Alerte liée par l'entité (sans casse), jamais par le PID ; incident de même entité
    $alT = (& $t 'Alerte'); $incT = (& $t 'IncidentSuivi')
    $la20 = New-Object "Collections.Generic.List[$($alT.FullName)]"
    $la20.Add((& $nouv $alT @{ Id = 'a1'; Regle = 'CHA-001'; Niveau = 'Critique'; Heure = '2026-11-23 10:41:07'; Pid = [Nullable[int]]7012; Entite = 'PROGRAMME:c:\program files\office\winword.exe'; Conseil = 'Tuez la chaîne.' }))
    $la20.Add((& $nouv $alT @{ Id = 'a2'; Regle = 'PRC-003'; Niveau = 'Alerte'; Heure = '2026-11-23 10:41:08'; Entite = 'programme:C:\Program Files\Office\WINWORD.EXE' }))
    $la20.Add((& $nouv $alT @{ Id = 'a3'; Regle = 'CHA-001'; Niveau = 'Critique'; Heure = '2026-11-23 10:20:09'; Pid = [Nullable[int]]3920; Entite = 'autre' }))
    $li20 = New-Object "Collections.Generic.List[$($incT.FullName)]"
    $li20.Add((& $nouv $incT @{ Id = 'i-clos'; Entite = 'programme:c:\program files\office\winword.exe'; Etat = 'Clos'; DerniereActiviteUtc = '2026-11-23T10:00:00Z' }))
    $li20.Add((& $nouv $incT @{ Id = 'i-ouvert'; Entite = 'programme:c:\program files\office\winword.exe'; Etat = 'Ouvert'; DerniereActiviteUtc = '2026-11-23T09:00:00Z' }))
    $liee = $vch.GetMethod('AlerteLiee').Invoke($null, @($ch1, $la20.PSObject.BaseObject))
    Cas 'T-20 alerte liée : CHA-001 de même entité, comparée sans casse ; une autre règle de même entité ou un CHA-001 de même PID ne comptent pas ; service plus ancien : aucune' (
        $liee.Id -eq 'a1' -and $null -eq $vch.GetMethod('AlerteLiee').Invoke($null, @($ch2, $la20.PSObject.BaseObject)) -and $null -eq $vch.GetMethod('AlerteLiee').Invoke($null, @($chA, $la20.PSObject.BaseObject))) "$($liee.Id)"
    Cas 'T-20 incident lié : même entité, non clos d''abord' ($vch.GetMethod('IncidentLie').Invoke($null, @($ch1, $li20.PSObject.BaseObject)).Id -eq 'i-ouvert')
    $band = { param($c, $al, $inc) (@($vch.GetMethod('Bandeau').Invoke($null, @((& $bo $c), $al, $inc))) | ForEach-Object { $_.Titre + '=' + $_.Valeur + ' [' + $_.Sous + ']' }) -join ' | ' }
    $b1 = & $band $ch1 $la20.PSObject.BaseObject $li20.PSObject.BaseObject
    Cas 'T-20 bandeau : niveau, processus (en cours, terminés, non publiés), signaux et techniques, premier signal et tête, alerte liée et incident' (
        $b1.Contains('Niveau=Alerte [score 31') -and $b1.Contains('Processus=5 [2 en cours  ·  3 terminé(s)  ·  212 de plus non publié(s)]') -and $b1.Contains('Signaux=6 [sur 4 processus  ·  5 technique(s)]') -and
        $b1.Contains('Premier signal=10:40:52 [tête lancée à 10:40:49 (exacte)]') -and $b1.Contains('Alerte liée=Critique [CHA-001  ·  10:41:07  ·  incident ouvert]')) $b1
    $bI = & $band $ch1 $null $li20.PSObject.BaseObject; $bA = & $band $chA $la20.PSObject.BaseObject $li20.PSObject.BaseObject
    Cas 'T-20 bandeau : alertes.json illisible, rien n''est conclu ; service plus ancien : « Non liée », état et signaux dits non publiés' ($bI.Contains('Alerte liée=? [alertes.json illisible : rien n''est conclu]') -and $bA.Contains('Alerte liée=Non liée') -and $bA.Contains('état non publié (service plus ancien)') -and $bA.Contains('Signaux=3 [processus avec un score')) "$bI // $bA"

    # Résumé : chronologie des signaux, identiques regroupés ×N, libellé anglais par code, sinon la raison du service
    $chr = { param($c) (@($vch.GetMethod('Chronologie').Invoke($null, @($c))) | ForEach-Object { $_.Heure + ' ' + $_.Nom + 'x' + $_.Fois + ' ' + $_.Libelle + ' (' + $_.Regle + ') +' + $_.Score }) -join ' | ' }
    $k1 = & $chr $ch1; $k2 = & $chr $ch2; $kA = & $chr $chA
    $langue.GetField('En').SetValue($null, $true); $k1en = & $chr $ch1; $techEn = (@($vch.GetMethod('Techniques').Invoke($null, @($ch1))) -join ','); $langue.GetField('En').SetValue($null, $false)
    Cas 'T-20 résumé : signaux dans l''ordre de leur heure de rattachement ; en français la raison du service' ($k1.StartsWith('10:40:52 cmdx1 document Office qui lance un interpréteur (PRC-001) +8 | 10:40:53 powershellx1 PowerShell obscurci') -and $k1.Contains('(RES-002) +3')) $k1
    Cas 'T-20 résumé : en anglais, libellé par code de règle (titres de regles.md), raison française sinon' ($k1en.Contains('Office document that launches an interpreter (PRC-001)') -and $k1en.Contains('Network: new connection with a suspicious score (RES-002)') -and $techEn -eq 'T1204.002,T1059.001,T1027,T1071.001,T1218.011') $k1en
    Cas 'T-20 résumé : 12 signaux PRC-002 identiques sur la même ligne (×12, à l''heure du premier) ; service plus ancien : raisons sans heure' ($k2.Contains('powershellx12 PowerShell obscurci') -and $kA.StartsWith(' cmdx1 document Office')) "$k2 // $kA"

    # Textes : lien, état, limites ; clé stable par l'identité
    $tl = { param($l) [string]$vch.GetMethod('TexteLien').Invoke($null, @([string]$l)) }
    Cas 'T-20 textes : nature du lien dite pour chaque code, code inconnu neutralisé, absent = « non publiée »' (
        (& $tl 'pid-reutilise').Contains('PID repris') -and (& $tl 'parent-termine').Contains('vu terminé avant') -and (& $tl 'parent-service').Contains('usurpé') -and (& $tl 'suivi-approche').Contains('±10 s') -and
        (& $tl ('x' + [char]0x202E)) -eq 'x?' -and (& $tl $null).Contains('non publiée')) (& $tl ('x' + [char]0x202E))
    $etP = [string]$vch.GetMethod('EtatProcessus').Invoke($null, @((& $nd $ch1 6344)))
    $lim = [string]$vch.GetMethod('Limites').Invoke($null, @($true)); $limA = [string]$vch.GetMethod('Limites').Invoke($null, @($false))
    Cas 'T-20 limites dites : ancêtres des processus signalés, heure de rattachement, fin = borne haute (« vu disparu à ») ; service plus ancien en plus' ($etP -eq 'PID 6344  ·  terminé, vu disparu à 10:41:09' -and $lim.Contains('ancêtres des processus signalés') -and $lim.Contains('rattachement') -and $lim.Contains('borne haute') -and $limA.Length -gt $lim.Length) $etP
    $cleAvant = [string]$vch.GetMethod('Cle').Invoke($null, @($ch1)); $ch1.Depuis = '2026-11-23 11:40:52'; $cleApres = [string]$vch.GetMethod('Cle').Invoke($null, @($ch1)); $ch1.Depuis = '2026-11-23 10:40:52'
    Cas 'T-20 sélection : clé de chaîne par l''identité publiée, stable quand le plus vieux signal expire' ($cleAvant -eq $cleApres -and $cleAvant -eq 'i:WINWORD#4812@1db5') $cleAvant
    Cas 'T-20 que faire : cible proposée = processus encore en cours le plus lourd ; jamais un processus terminé' ($vch.GetMethod('Cible').Invoke($null, @($ch1)).Pid -eq 7012 -and @($vch.GetMethod('Vivants').Invoke($null, @($ch1))).Count -eq 2 -and $null -eq $vch.GetMethod('Cible').Invoke($null, @($chA)))

    # Page : vue graphe par défaut, budget de taille dit, vue texte gardée ; service plus ancien sans plantage
    $pageCh = (& $t 'PageChainesFluent')
    $tout = [Reflection.BindingFlags]'Instance,Static,Public,NonPublic'
    $champ = { param($o, $nom) for ($ty = $o.GetType(); $ty; $ty = $ty.BaseType) { $f = $ty.GetField($nom, $tout); if ($f) { return $f } } }
    $textes = { param($racine) $r = New-Object Collections.Generic.List[string]; $file = New-Object Collections.Queue; $file.Enqueue($racine)
        while ($file.Count) { $x = $file.Dequeue(); if ($x -is [Windows.Controls.TextBlock]) { $r.Add($(if ($x.Inlines.Count) { -join @($x.Inlines | ForEach-Object { if ($_ -is [Windows.Documents.Run]) { $_.Text } }) } else { $x.Text })) } elseif ($x -is [Windows.Controls.Button] -and $x.Content -is [string]) { $r.Add($x.Content) }
            if ($x -is [Windows.DependencyObject]) { foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($x)) { $file.Enqueue($e) } } }; , $r }
    $montrer = { param($etat, [bool]$texte, $choix)
        $p = [Activator]::CreateInstance($pageCh, $tout, $null, [object[]]@($null), $null)
        (& $champ $p 'vueTexte').SetValue($null, $texte)
        (& $champ $p 'lu').SetValue($p, $true)
        [void]$pageCh.GetMethod('Recevoir', $tout).Invoke($p, @((& $bo $etat)))
        if ($choix) { (& $champ $p 'choixCase').SetValue($p, $choix) }
        (& $champ $p 'vu').SetValue($p, $null); [void]$pageCh.GetMethod('Afficher', $tout).Invoke($p, @())
        return $p }
    $pageCh.GetField('vueTexte', $tout).SetValue($null, $false)
    $pG = & $montrer $etatT20 $false 'p6344'
    $txG = (& $textes $pG) -join ' | '
    Cas 'T-20 page : vue graphe par défaut (bascule Graphe / Texte), bandeau, filtres comptés, budget de taille dit, processus terminé sans tuer' (
        $txG.Contains('Graphe') -and $txG.Contains('Texte') -and $txG.Contains('Premier signal') -and $txG.Contains('Lien incertain  0') -and $txG.Contains('laissés hors d''etat.json') -and
        $txG.Contains('Ce processus est terminé : tuer et suspendre ne sont pas proposés') -and $txG.Contains('Qui a lancé quoi') -and -not $txG.Contains('Tuer ce processus et toute sa descendance')) $txG.Substring(0, [math]::Min(400, $txG.Length))
    $pT = & $montrer $etatT20 $true $null
    $txT = (& $textes $pT) -join ' | '
    Cas 'T-20 page : vue texte d''avant gardée (liste des chaînes, arbre en retrait « └ »), même résumé' ($txT.Contains('└ cmd') -and $txT.Contains('Qui a lancé quoi') -and -not $txT.Contains('Premier signal') -and $txT.Contains('laissés hors d''etat.json')) $txT.Substring(0, [math]::Min(300, $txT.Length))
    $pA = & $montrer $ancienT20 $false $null
    $txA = (& $textes $pA) -join ' | '
    Cas 'T-20 page, service plus ancien : lisible sans plantage, rien d''affirmé sur l''état, les signaux ou l''alerte' ($txA.Contains('Non liée') -and $txA.Contains('ne dit pas quels processus tournent encore') -and -not $txA.Contains('En cours  ') -and -not $txA.Contains('terminé :')) $txA.Substring(0, [math]::Min(300, $txA.Length))
    # Prérelecture de #325, D2 : une réécriture d'etat.json qui ne change que l'heure ne reconstruit pas le dossier
    $pH = & $montrer $etatT20 $false 'p6344'
    $bandeauAvant = (& $champ $pH 'hoteBandeau').GetValue($pH).Content; $detailAvant = (& $champ $pH 'hoteDetail').GetValue($pH).Content
    (& $champ $pH 'misAJour').SetValue($pH, '2026-11-23 10:42:35'); [void]$pageCh.GetMethod('Afficher', $tout).Invoke($pH, @())
    $resumeH = (& $champ $pH 'resume').GetValue($pH).Text
    Cas 'T-20 rafraîchissement : seule l''heure d''etat.json change, le texte de l''heure suit sans reconstruire le dossier (bandeau et détail gardés)' (
        [object]::ReferenceEquals($bandeauAvant, (& $champ $pH 'hoteBandeau').GetValue($pH).Content) -and [object]::ReferenceEquals($detailAvant, (& $champ $pH 'hoteDetail').GetValue($pH).Content) -and $resumeH.Contains('10:42:35')) $resumeH
    # « Ouvrir l'alerte liée » seulement si la page Alertes l'affiche (les 500 plus récentes)
    $l501 = New-Object "Collections.Generic.List[$($alT.FullName)]"
    for ($k = 0; $k -le 500; $k++) { $l501.Add((& $nouv $alT @{ Id = "x$k"; Regle = 'CHA-001'; Niveau = 'Alerte' })) }
    $aff = { param($id) [bool]$vch.GetMethod('AlerteAffichee').Invoke($null, @(($l501 | Where-Object { $_.Id -eq $id } | Select-Object -First 1).PSObject.BaseObject, $l501.PSObject.BaseObject)) }
    Cas 'T-20 alerte liée : plus ancienne que les 500 plus récentes de la page Alertes, « Ouvrir » non proposé (c''est dit) ; récente, proposé' (-not (& $aff 'x0') -and (& $aff 'x500') -and (& $aff 'x1') -and $fluentSrc.Contains('elle ne peut pas y être ouverte'))
    $pageCh.GetField('vueTexte', $tout).SetValue($null, $false)
    Cas 'T-20 coquille : « Ouvrir l''alerte liée » ouvre la page Alertes sur cette alerte (tous niveaux)' ($fluentSrc.Contains('pageAlertes.Montrer(id)') -and $fluentSrc.Contains('internal void Montrer(string id) { niveau = null; choisie = id; Rafraichir(); }'))
    $guiSrc = [IO.File]::ReadAllText("$src\Gui.cs")
    Cas 'Connexions : aucun compteur de filtre avant la première lecture (« 0 » ferait croire à une liste vide)' ($fluentSrc.Contains('(lu ? "  " + VueConnexionsFluent.Filtrer(flux, n).Count : "")'))
    Cas 'Connexions et Chaînes : seules les réponses que la question d''AgirSur sait dire partent de la coquille' ($guiSrc.Contains('var permises = new[] { "tuer", "tuerChaine", "suspendre", "reprendre", "quarantaine", "isolerProgramme" };') -and $guiSrc.Contains('permises.Contains(action)) AgirSur(element, action);'))
    Cas 'Connexions et Chaînes d''aujourd''hui : cellules et info-bulles neutralisées, copie échappée' ($guiSrc.Contains('var item = new ListViewItem(brutes.Select(v => Canal.Visible(v ?? "")).ToArray())') -and $guiSrc.Contains('retrait + Canal.Visible(n.Nom)') -and ([regex]::Matches($guiSrc, 'item\.SubItems\[k\]\.Tag = Canal\.Echappe\(brutes\[k\]\);')).Count -eq 2 -and $guiSrc.Contains('s.Tag as string ?? Canal.Echappe(s.Text)'))
    # Trafic (U4b) : échelle logarithmique, résumé honnête, lignes triées et neutralisées, bulle de la carte neutralisée
    $vt = & $t 'VueTraficFluent'; $etT = & $t 'EtatTrafic'; $apT = & $t 'TraficApplication'; $paT = & $t 'TraficPays'; $deT = & $t 'TraficDestination'
    $int = { param($v, $m) [double]$vt.GetMethod('Intensite').Invoke($null, [object[]]@([long]$v, [long]$m)) }
    Cas 'Trafic : échelle logarithmique, 0 sans échange, 1 au maximum, 1 Ko visible à côté de 1 Go' ((& $int 0 100) -eq 0 -and [math]::Abs((& $int 1GB 1GB) - 1) -lt 1e-9 -and (& $int 1KB 1GB) -gt 0.3) "$(& $int 1KB 1GB)"
    $resT = { param($e, $lu, $ill) [string]$vt.GetMethod('Resume').Invoke($null, [object[]]@($e, [bool]$lu, [bool]$ill)) }
    Cas 'Trafic : avant lecture « Lecture en cours… », sans fichier « rien n''est conclu », jamais 0 o rassurant' ((& $resT $null $false $false) -eq 'Lecture en cours…' -and (& $resT $null $true $false).Contains('rien n''est conclu') -and -not (& $resT $null $true $false).Contains(' 0 o'))
    $la = New-Object "Collections.Generic.List[$($apT.FullName)]"
    $la.Add((& $nouv $apT @{ Nom = 'petit'; Entrant = [long]10; Sortant = [long]5; Destinations = 1 }))
    $la.Add((& $nouv $apT @{ Nom = 'gros' + [char]0x202E + 'exe'; Entrant = [long]5000; Sortant = [long]100; Destinations = 3 }))
    $progs = New-Object 'Collections.Generic.List[string]'; $progs.Add('a' + [char]0x200B + "`r`nb")
    $lp = New-Object "Collections.Generic.List[$($paT.FullName)]"; $lp.Add((& $nouv $paT @{ Code = 'FR'; Entrant = [long]100; Sortant = [long]0; Destinations = 2; Programmes = $progs; Active = $true }))
    $ld = New-Object "Collections.Generic.List[$($deT.FullName)]"; $ld.Add((& $nouv $deT @{ Ip = '1.2.3.4'; Nom = 'evil' + [char]0x202E + '.test'; Pays = 'FR'; Programme = "x`r`ny"; Port = 443; Entrant = [long]1; Sortant = [long]1; Active = $false }))
    $etatTr = & $nouv $etT @{ Interface = 'eth' + [char]0x202E; Depuis = '2026-11-10 00:00:00'; MisAJour = '2026-11-10 10:00:00'; Applications = $la; Pays = $lp; Destinations = $ld; DebitEntrant = [long]2048; Paquets = [long]10 }
    $lig = { param($v) @($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etatTr, [int]$v))) }
    $l0 = & $lig 0; $l1 = & $lig 1; $l2 = & $lig 2
    $txtT = (@($l0 + $l1 + $l2 | ForEach-Object { $_.Titre; $_.Sous; $_.Detail | ForEach-Object { $_.Texte } }) + @((& $resT $etatTr $true $false), [string]$vt.GetMethod('Bulle').Invoke($null, [object[]]@('FR', $lp[0])))) -join '|'
    Cas 'Trafic : programmes, pays, destinations, résumé et bulle neutralisés (U+202E, largeur nulle, retours à la ligne)' (-not ($txtT -match "[\u202E\u200B\r]") -and -not (($l1[0].Sous + $l2[0].Sous) -match "\n")) $txtT
    Cas 'Trafic : plus gros volume d''abord, échange récent dit, IP en chasse fixe' ($l0[0].Titre.StartsWith('gros') -and $l1[0].Sous.Contains('en ce moment') -and -not $l2[0].Sous.Contains('en ce moment') -and ($l2[0].Detail | Where-Object { $_.Titre -eq 'Adresse IP' }).Chasse) "$($l0[0].Titre) ; $($l1[0].Sous)"
    $r3 = & $resT $etatTr $true $true
    Cas 'Trafic : illisible après une lecture, dernier affichage gardé et dit' ($r3.StartsWith('trafic.json illisible : dernier affichage gardé') -and $r3.Contains('2 Ko/s')) $r3
    $traficSrc = [IO.File]::ReadAllText("$src\Trafic.cs")
    Cas 'Trafic : courbe sans maximum avant deux mesures (« pas encore de mesure »)' ($fluentSrc.Contains('points.Count < 2 ? (en ? "no measurement yet" : "pas encore de mesure")'))
    Cas 'Trafic d''aujourd''hui : programmes, destinations, interface et bulle neutralisés' ($traficSrc.Contains('Canal.Visible(a.Nom)') -and $traficSrc.Contains('Canal.Visible(t.Interface)') -and ([regex]::Matches($traficSrc, '\.Select\(Canal\.Visible\)')).Count -eq 2 -and $traficSrc.Contains('Canal.Visible(x.Programme)') -and $traficSrc.Contains('Canal.Visible((t.Depuis ?? "").Length >= 16') -and $traficSrc.Contains('Select(p => new[] { VueTraficFluent.NomPays(p.Code),'))
    # T-4 : « ? » du trafic affiché « Programme non identifié », avec les raisons publiées par le service (PR #308)
    $naT = & $t 'TraficNonAttribue'
    $lna = New-Object "Collections.Generic.List[$($naT.FullName)]"
    foreach ($x in @(@('HorsTcpUdp', 5MB, 1MB), @('SansProprietaire', 90MB, 8MB), @('ProcessusTermine', 3MB, 0), @('SansPort', 0, 0))) { $lna.Add((& $nouv $naT @{ Raison = $x[0]; Entrant = [long]$x[1]; Sortant = [long]$x[2] })) }
    $laQ = New-Object "Collections.Generic.List[$($apT.FullName)]"; $laQ.Add((& $nouv $apT @{ Nom = '?'; Entrant = [long]95MB; Sortant = [long]9MB; Destinations = 37 }))
    $ldQ = New-Object "Collections.Generic.List[$($deT.FullName)]"; $ldQ.Add((& $nouv $deT @{ Ip = '192.0.2.7'; Pays = 'FR'; Programme = '?'; Port = 443; Entrant = [long]1; Sortant = [long]1 }))
    $etQ = & $nouv $etT @{ Applications = $laQ; Destinations = $ldQ; NonAttribue = $lna }
    $lq = @($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etQ, [int]0))); $lqD = @($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etQ, [int]2)))
    $titresQ = @($lq[0].Detail | ForEach-Object { $_.Titre })
    $octets = { param($o) [string](& $t 'Format').GetMethod('Octets').Invoke($null, @([long]$o)) }
    Cas 'T-4 Trafic : « ? » devient « Programme non identifié », raisons publiées avec leur volume (plus grosse d''abord), sans les PID terminés ni les raisons vides' ($lq[0].Titre -eq 'Programme non identifié' -and ($titresQ -join '|') -eq ("Reçu|Envoyé|Destinations|Ce que c'est|Port sans programme · " + (& $octets 98MB) + '|Ni TCP ni UDP · ' + (& $octets 6MB)) -and $lqD[0].Sous.Contains('Programme non identifié') -and -not $lqD[0].Sous.Contains('?')) ($titresQ -join '|')
    $etQ2 = & $nouv $etT @{ Applications = $laQ }
    $txtQ2 = @(@($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etQ2, [int]0)))[0].Detail | ForEach-Object { $_.Texte }) -join '|'
    $langue.GetField('En').SetValue($null, $true)
    $titreEn = @($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etQ, [int]0)))[0].Titre
    $langue.GetField('En').SetValue($null, $false)
    Cas 'T-4 Trafic : service plus ancien (raisons absentes), détail dit non publié ; « Unidentified program » en anglais' ($txtQ2.Contains('Détail par raison non publié par ce service') -and $titreEn -eq 'Unidentified program') "$titreEn ; $txtQ2"
    $etQ3 = & $nouv $etT @{ Applications = $laQ; NonAttribue = (New-Object "Collections.Generic.List[$($naT.FullName)]") }
    $txtQ3 = @(@($vt.GetMethod('Lignes').Invoke($null, [object[]]@($etQ3, [int]0)))[0].Detail | ForEach-Object { $_.Texte }) -join '|'
    Cas 'T-4 Trafic (D3) : raisons publiées mais vides, dit tel quel, jamais « version plus ancienne »' ($txtQ3.Contains('Le service ne publie aucune raison pour ce volume') -and -not $txtQ3.Contains('version plus ancienne')) $txtQ3
    $carteSrc = $fluentSrc.Substring($fluentSrc.IndexOf('class CarteFluent'), $fluentSrc.IndexOf('class CourbeFluent') - $fluentSrc.IndexOf('class CarteFluent'))
    Cas 'Trafic : carte sans animation continue ni chargement réseau, contours de l''exécutable' (-not $carteSrc.Contains('DispatcherTimer') -and -not $carteSrc.Contains('http') -and $carteSrc.Contains('PaysCarte.Tous'))
    # T-19 : carte interactive de la page Trafic (filtre, zoom borné, 20 arcs au plus, champs absents, nom du pays au lieu
    # du code, clavier) ; données fictives (domaines example.*, adresses RFC 5737)
    $pvT = & $t 'TraficProgrammePays'; $dpT = & $t 'TraficDestinationPays'; $pcT = & $t 'PaysCarte'; $carteT = & $t 'CarteFluent'; $pageTr = & $t 'PageTraficFluent'
    $np = [Reflection.BindingFlags]'Instance,NonPublic'
    $listeDe = { param($type, $items) $l = New-Object "Collections.Generic.List[$($type.FullName)]"; foreach ($i in $items) { $l.Add($i) }; , $l }
    $chaines = { param($items) $l = New-Object 'Collections.Generic.List[string]'; foreach ($i in $items) { $l.Add([string]$i) }; , $l }
    $pv = { param($n, $e, $s) & $nouv $pvT @{ Nom = $n; Entrant = [long]$e; Sortant = [long]$s } }
    $dp = { param($ip, $n, $p, $o) & $nouv $dpT @{ Ip = $ip; Nom = $n; Programme = $p; Entrant = [long]$o; Sortant = [long]0 } }
    $paysDE = & $nouv $paT @{ Code = 'DE'; Entrant = [long]380MB; Sortant = [long]30MB; Destinations = 41; Programmes = (& $chaines 'msedge.exe', 'svchost.exe', 'Teams.exe'); Active = $true
        ProgrammesVolumes = (& $listeDe $pvT @((& $pv 'svchost.exe' 90MB 5MB), (& $pv 'msedge.exe' 245MB 15MB), (& $pv 'Teams.exe' 45MB 10MB), (& $pv 'OUTLOOK.EXE' 1MB 0)))
        DestinationsPrincipales = (& $listeDe $dpT @((& $dp '203.0.113.10' 'static.example.de' 'msedge.exe' 120MB), (& $dp '198.51.100.7' '' 'Teams.exe' 31MB)))
        DebitEntrantRecent = [long]1MB; DebitSortantRecent = [long]100KB }
    $paysUS = & $nouv $paT @{ Code = 'US'; Entrant = [long]1900MB; Sortant = [long]210MB; Destinations = 142; Programmes = (& $chaines 'msedge.exe'); Active = $true
        ProgrammesVolumes = (& $listeDe $pvT @((& $pv 'msedge.exe' 1500MB 100MB))); DestinationsPrincipales = (& $listeDe $dpT @((& $dp '192.0.2.50' 'www.example.com' 'msedge.exe' 420MB)))
        DebitEntrantRecent = [long]1600KB; DebitSortantRecent = [long]120KB }
    # Russie : au-delà des 30 pays détaillés (aucun programme avec volume, aucune destination principale), signalée
    $paysRU = & $nouv $paT @{ Code = 'RU'; Entrant = [long]180KB; Sortant = [long]40KB; Destinations = 1; Programmes = (& $chaines 'rundll32.exe'); Active = $true
        ProgrammesVolumes = (& $listeDe $pvT @()); DestinationsPrincipales = (& $listeDe $dpT @()); DebitEntrantRecent = [long]2KB }
    $destT19 = & $listeDe $deT @((& $nouv $deT @{ Ip = '203.0.113.10'; Nom = 'static.example.de'; Pays = 'DE'; Programme = 'msedge.exe'; Port = 443; Entrant = [long]120MB; Sortant = [long]1MB; Active = $true }),
        (& $nouv $deT @{ Ip = '192.0.2.50'; Nom = 'www.example.com'; Pays = 'US'; Programme = 'msedge.exe'; Port = 443; Entrant = [long]400MB; Sortant = [long]20MB }),
        (& $nouv $deT @{ Ip = '192.0.2.99'; Pays = ''; Programme = 'svchost.exe'; Port = 53; Entrant = [long]1KB; Sortant = [long]1KB }))
    $somme = 380MB + 30MB + 1900MB + 210MB + 180KB + 40KB
    $et19 = & $nouv $etT @{ Pays = (& $listeDe $paT @($paysDE, $paysUS, $paysRU)); Destinations = $destT19; PaysSignales = (& $chaines 'RU'); TotalEntrant = [long]($somme + 5MB); TotalSortant = [long]0; PlagesGeoip = 1000
        Applications = (& $listeDe $apT @((& $nouv $apT @{ Nom = 'msedge.exe'; Entrant = [long]1600MB; Sortant = [long]110MB; Destinations = 214 }))) }
    $ligT19 = { param($e, $v, $p) @($vt.GetMethod('LignesFiltrees').Invoke($null, [object[]]@($e, [int]$v, $p))) }
    $f0 = @(& $ligT19 $et19 0 'DE'); $f1 = @(& $ligT19 $et19 1 'DE'); $f2 = @(& $ligT19 $et19 2 'DE')
    Cas 'T-19 filtre : programmes du pays avec leur volume dans ce pays, plus gros d''abord ; pays seul ; destinations du pays (liste Destinations puis destinations principales, port non publié dit)' (
        (($f0 | ForEach-Object { $_.Titre }) -join '|') -eq 'msedge.exe|svchost.exe|Teams.exe|OUTLOOK.EXE' -and $f0[0].Etiquette -eq (& $octets 260MB) -and $f0[0].Sous.Contains('avec Allemagne (DE)') -and
        @($f0[0].Detail | Where-Object { $_.Titre -eq 'Reçu de ce pays' -and $_.Texte -eq (& $octets 245MB) }).Count -eq 1 -and
        $f1.Count -eq 1 -and $f1[0].Titre -eq 'Allemagne (DE)' -and $f1[0].Pays -eq 'DE' -and
        (($f2 | ForEach-Object { $_.Titre }) -join '|') -eq 'static.example.de (203.0.113.10)|198.51.100.7' -and @($f2[1].Detail | Where-Object { $_.Titre -eq 'Port' -and $_.Texte -eq 'non publié pour cette ligne' }).Count -eq 1) ((@($f0) + @($f1) + @($f2) | ForEach-Object { $_.Titre + ' / ' + $_.Sous }) -join ' | ')
    $sansF = & $ligT19 $et19 2 $null
    Cas 'T-19 filtre : sans filtre, listes entières (3 destinations, 3 pays) ; pays sans trafic filtré : liste vide' ($sansF.Count -eq 3 -and (& $ligT19 $et19 1 $null).Count -eq 3 -and (& $ligT19 $et19 0 'JP').Count -eq 0)
    $fRU = & $ligT19 $et19 0 'RU'
    Cas 'T-19 infobulle sans détail : pays au-delà des 30 détaillés, programmes nommés sans volume, pourquoi dit (jamais « version plus ancienne »)' ($fRU.Count -eq 1 -and $fRU[0].Titre -eq 'rundll32.exe' -and $fRU[0].Sous.Contains('volume non publié') -and (($fRU[0].Detail | ForEach-Object { $_.Texte }) -join '|').Contains('ne détaille que les 30 plus gros pays') -and -not (($fRU[0].Detail | ForEach-Object { $_.Texte }) -join '|').Contains('version plus ancienne')) (($fRU | ForEach-Object { $_.Sous }) -join '|')
    $bulleT = { param($e, $c, [bool]$f) @($vt.GetMethod('LignesBulle').Invoke($null, [object[]]@($e, [string]$c, $f))) }
    $bDE = & $bulleT $et19 'DE' $false; $bRU = & $bulleT $et19 'RU' $false; $bJP = & $bulleT $et19 'JP' $false
    $txtB = { param($b) ($b | ForEach-Object { "$($_.Key):$($_.Value)" }) -join '|' }
    Cas 'T-19 infobulle : nom, reçu et envoyé, destinations, trois premiers programmes par volume ; clic qui filtre' ((& $txtB $bDE) -eq ("0:Allemagne (DE)|1:↓ " + (& $octets 380MB) + " reçus  ·  ↑ " + (& $octets 30MB) + " envoyés|2:41 destination(s)|2:En ce moment : ↓ 1.0 Mo/s  ↑ 100 Ko/s|2:Principaux programmes : msedge.exe, svchost.exe, Teams.exe|4:Cliquer pour filtrer les listes sur ce pays").Replace('1.0 Mo/s', [string](& $t 'Format').GetMethod('Debit').Invoke($null, @([long]1MB)))) (& $txtB $bDE)
    Cas 'T-19 infobulle : pays signalé en rouge (renvoi vers Connexions), programmes déjà publiés quand le détail manque ; pays sans échange dit' ((& $txtB $bRU).Contains('2:Principaux programmes : rundll32.exe') -and @($bRU | Where-Object { $_.Key -eq 3 -and $_.Value.Contains('Ouvrir dans Connexions') }).Count -eq 1 -and @($bDE | Where-Object { $_.Key -eq 3 }).Count -eq 0 -and (& $txtB $bJP) -eq '0:Japon (JP)|2:Aucun échange depuis minuit') ((& $txtB $bRU) + ' || ' + (& $txtB $bJP))
    # Nom localisé du pays dans la vue Destinations (défaut : code brut affiché)
    $langue.GetField('En').SetValue($null, $true)
    $sansFEn = & $ligT19 $et19 2 $null
    $codeHors = @('SG', 'MT', 'BH', 'MV') | Where-Object { -not $pcT.GetProperty('Tous').GetValue($null).ContainsKey($_) } | Select-Object -First 1
    $nomHors = if ($codeHors) { [string]$vt.GetMethod('NomPays').Invoke($null, @([string]$codeHors)) } else { '' }
    $langue.GetField('En').SetValue($null, $false)
    $nomHorsFr = if ($codeHors) { [string]$vt.GetMethod('NomPays').Invoke($null, @([string]$codeHors)) } else { '' }
    Cas 'T-19 vue Destinations : nom du pays localisé au lieu du code brut (Allemagne, Germany), pays vide dit inconnu ; pays absent de la carte : nom Windows en anglais, code en français' (
        $sansF[1].Sous.StartsWith('Allemagne (DE)  ·  msedge.exe  ·  port 443') -and $sansFEn[1].Sous.StartsWith('Germany (DE)') -and $sansF[2].Sous.StartsWith('pays inconnu  ·  svchost.exe') -and
        ($null -eq $codeHors -or ($nomHors -match "^[A-Z][a-z].* \($codeHors\)$" -and $nomHorsFr -eq $codeHors))) "$($sansF[1].Sous) ; $($sansFEn[1].Sous) ; $($sansF[2].Sous) ; $codeHors=$nomHors/$nomHorsFr"
    # Arcs : 20 au plus, les plus forts débits récents, origine exclue, épaisseur en racine carrée
    $codes = @($pcT.GetProperty('Tous').GetValue($null).Keys | Where-Object { $_ -ne 'FR' } | Sort-Object | Select-Object -First 30)
    $i = 0; $tous30 = foreach ($c in $codes) { $i++; & $nouv $paT @{ Code = $c; Entrant = [long](1MB * $i); Sortant = [long]0; Destinations = 1; Active = $true; DebitEntrantRecent = [long](1000 * $i); DebitSortantRecent = [long]0 } }
    $tous30 += & $nouv $paT @{ Code = 'FR'; Entrant = [long]1GB; Sortant = [long]0; Destinations = 1; Active = $true; DebitEntrantRecent = [long]999999 }
    $et30 = & $nouv $etT @{ Pays = (& $listeDe $paT $tous30); PaysSignales = (& $chaines $codes[29]) }
    $arcs = @($vt.GetMethod('Arcs').Invoke($null, [object[]]@($et30, 'FR')))
    $ep = @($arcs | ForEach-Object { $_.Epaisseur })
    Cas 'T-19 arcs : 20 au plus, plus forts débits d''abord, jamais vers le pays d''origine, épaisseur 1 à 5 en racine carrée, pays signalé marqué' ($arcs.Count -eq 20 -and $arcs[0].Code -eq $codes[29] -and $arcs[0].Signale -and $arcs[19].Code -eq $codes[10] -and -not ($arcs | Where-Object { $_.Code -eq 'FR' }) -and [math]::Abs($ep[0] - 5) -lt 1e-9 -and [math]::Abs($ep[19] - (1 + 4 * [math]::Sqrt(11 / 30))) -lt 1e-9) "$($arcs.Count) arcs ; $($arcs[0].Code) $($ep[0]) ; $($arcs[19].Code) $($ep[19])"
    # Service plus ancien : trafic.json sans les champs T-19 (relu par le même désérialiseur que Commun.Lire)
    $vieux = (& $t 'Commun').GetMethod('Json').Invoke($null, @()).GetType().GetMethod('Deserialize', [type[]]@([string])).MakeGenericMethod($etT).Invoke((& $t 'Commun').GetMethod('Json').Invoke($null, @()), @('{"Pays":[{"Code":"DE","Entrant":1000,"Sortant":10,"Destinations":2,"Programmes":["a.exe"],"Active":true}],"Destinations":[{"Ip":"203.0.113.9","Pays":"DE","Programme":"a.exe","Port":443,"Entrant":1,"Sortant":1,"Active":true}],"TotalEntrant":2000,"PlagesGeoip":5}'))
    $vAncien = $vt.GetMethod('Ancien').Invoke($null, @($vieux)); $vArcs = @($vt.GetMethod('Arcs').Invoke($null, [object[]]@($vieux, 'FR'))).Count
    $v0 = & $ligT19 $vieux 0 'DE'; $vDet = (@($vt.GetMethod('DetailPays').Invoke($null, [object[]]@($vieux, 'DE'))) | ForEach-Object { $_.Texte }) -join '|'
    $vB = & $txtB (& $bulleT $vieux 'DE' $false)
    $erreurV = $null
    try {
        $pv19 = [Activator]::CreateInstance($pageTr, $true); $pageTr.GetField('t', $np).SetValue($pv19, $vieux); $pageTr.GetField('lu', $np).SetValue($pv19, $true)
        $null = $pageTr.GetMethod('Basculer', $np).Invoke($pv19, @('DE'))
        $pv19.Measure((New-Object Windows.Size 900, 900)); $pv19.Arrange((New-Object Windows.Rect 0, 0, 900, 900)); $pv19.UpdateLayout()
        $bmpV = New-Object Windows.Media.Imaging.RenderTargetBitmap 900, 900, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32); $bmpV.Render($pv19)
    } catch { $erreurV = $_.Exception.ToString() }
    Cas 'T-19 champs absents (service plus ancien) : aucun arc, programmes sans volume, détail dit non publié par une version plus ancienne, page filtrée rendue sans erreur' ($vAncien -and $vArcs -eq 0 -and $v0.Count -eq 1 -and $v0[0].Sous.Contains('volume non publié') -and $vDet.Contains('version plus ancienne') -and $vB.Contains('Principaux programmes : a.exe') -and $null -eq $erreurV) "ancien=$vAncien arcs=$vArcs ; $vDet ; $erreurV"
    Cas 'T-19 légende : volume sans pays (total moins la somme des pays)' ([long]$vt.GetMethod('VolumeSansPays').Invoke($null, @($et19)) -eq 5MB -and [long]$vt.GetMethod('VolumeSansPays').Invoke($null, @($vieux)) -eq 990)
    # Zoom borné de 1 à 12, sans retour automatique
    $bz = { param($z) [double]$vt.GetMethod('BornerZoom').Invoke($null, @([double]$z)) }
    $fenT = [Activator]::CreateInstance($coquille, [Reflection.BindingFlags]'Instance,Public,NonPublic', $null, [object[]]@(), $null)
    $null = $coquille.GetMethod('Ouvrir', $np).Invoke($fenT, @('Trafic'))
    $zoneT = $coquille.GetField('zone', $np).GetValue($fenT)
    $pg = $zoneT.Content
    $pageTr.GetField('t', $np).SetValue($pg, $et19); $pageTr.GetField('lu', $np).SetValue($pg, $true); $null = $pageTr.GetMethod('Afficher', $np).Invoke($pg, @())
    $carte = $pageTr.GetField('carte', $np).GetValue($pg); $carte.Measure((New-Object Windows.Size 600, 400)); $carte.Arrange((New-Object Windows.Rect 0, 0, 600, 400))
    1..30 | ForEach-Object { $null = $carteT.GetMethod('Zoomer', $np).Invoke($carte, [object[]]@([double]1.25, $null)) }
    $zHaut = $carteT.GetProperty('Zoom', $np).GetValue($carte); $bornesHaut = $pageTr.GetField('bornes', $np).GetValue($pg).Text
    1..30 | ForEach-Object { $null = $carteT.GetMethod('Zoomer', $np).Invoke($carte, [object[]]@([double]0.8, $null)) }
    $zBas = $carteT.GetProperty('Zoom', $np).GetValue($carte)
    $null = $carteT.GetMethod('Zoomer', $np).Invoke($carte, [object[]]@([double]4, $null)); $z4 = $carteT.GetProperty('Zoom', $np).GetValue($carte)
    $null = $carteT.GetMethod('Touche', $np).Invoke($carte, @([Windows.Input.Key]::Home)); $zMonde = $carteT.GetProperty('Zoom', $np).GetValue($carte)
    Cas 'T-19 zoom : borné de 1 à 12 (molette, boutons, clavier), bornes écrites, gardé tant qu''on ne demande pas la vue monde' ((& $bz 0.2) -eq 1 -and (& $bz 50) -eq 12 -and (& $bz ([double]::NaN)) -eq 1 -and $zHaut -eq 12 -and $bornesHaut -eq '×12  (1 à 12)' -and $zBas -eq 1 -and $z4 -eq 4 -and $zMonde -eq 1 -and [double]$vt.GetMethod('BornerCentre').Invoke($null, @([double]0, [double]1)) -eq 0.5 -and [double]$vt.GetMethod('BornerCentre').Invoke($null, @([double]0, [double]4)) -eq 0.125) "haut $zHaut ($bornesHaut), bas $zBas, ×4 $z4, monde $zMonde"
    # Prérelecture de #322 : molette rendue à la page aux bornes du zoom, légende sans double parenthèse, infobulle fermée
    $molette = { param([int]$d) $ev = New-Object Windows.Input.MouseWheelEventArgs ([Windows.Input.Mouse]::PrimaryDevice), 0, $d; $ev.RoutedEvent = [Windows.UIElement]::MouseWheelEvent; $carte.RaiseEvent($ev); "$($ev.Handled)/$($carteT.GetProperty('Zoom', $np).GetValue($carte))" }
    $m1 = & $molette -120; $m2 = & $molette 120; $null = $carteT.GetMethod('Zoomer', $np).Invoke($carte, [object[]]@([double]20, $null)); $m3 = & $molette 120; $m4 = & $molette -120; $null = $carteT.GetMethod('VueMonde', $np).Invoke($carte, @())
    $mg = { param($z, $d) [bool]$vt.GetMethod('MoletteGardee').Invoke($null, [object[]]@([double]$z, [int]$d)) }
    Cas 'T-19 molette : la page défile au zoom 1 en descente et au zoom 12 en montée ; ailleurs la carte zoome' ($m1 -eq 'False/1' -and $m2 -eq 'True/1.25' -and $m3 -eq 'False/12' -and $m4 -eq 'True/9.6' -and -not (& $mg 1 -120) -and -not (& $mg 12 120) -and (& $mg 1 120) -and (& $mg 12 -120)) "$m1 ; $m2 ; $m3 ; $m4"
    $arcsTxt = [string]$vt.GetMethod('TexteArcs').Invoke($null, [object[]]@($et19, 'FR'))
    $langue.GetField('En').SetValue($null, $true); $arcsEn = [string]$vt.GetMethod('TexteArcs').Invoke($null, [object[]]@($et19, 'FR')); $langue.GetField('En').SetValue($null, $false)
    Cas 'T-19 légende : origine des arcs sans double parenthèse (France (FR, réglage régional))' ($arcsTxt.StartsWith('arcs depuis France (FR, réglage régional) :') -and $arcsEn.StartsWith('arcs from France (FR, regional setting):') -and -not ($arcsTxt + $arcsEn).Contains(') (')) "$arcsTxt ; $arcsEn"
    $carteSrcF = $fluentSrc.Substring($fluentSrc.IndexOf('class CarteFluent'), $fluentSrc.IndexOf('class CourbeFluent') - $fluentSrc.IndexOf('class CarteFluent'))
    $carteT.GetField('survol', $np).SetValue($carte, 'DE'); $carte.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.FrameworkElement]::UnloadedEvent))); $survolApres = $carteT.GetField('survol', $np).GetValue($carte)
    Cas 'T-19 infobulle : fermée au départ de la page, carte cachée ou fenêtre réduite (Unloaded, IsVisibleChanged, StateChanged)' ($null -eq $survolApres -and $carteSrcF.Contains('IsVisibleChanged += (s, e) => { if (!IsVisible) Fermer(); };') -and $carteSrcF.Contains('fenetre.WindowState == WindowState.Minimized) Fermer();') -and $carteSrcF.Contains('internal void Fermer() { survol = null; ToolTip = null; bulle.IsOpen = false; }')) "survol après départ : $survolApres"
    $b0 = & $txtB (& $bulleT $null 'DE' $false); $etSansGeo = & $nouv $etT @{ Pays = (& $listeDe $paT @($paysUS)); PlagesGeoip = 0; PaysSignales = (& $chaines @()) }; $b1 = & $txtB (& $bulleT $etSansGeo 'DE' $false)
    Cas 'T-19 infobulle (D1 de #322) : trafic.json pas lu ou plages d''adresses non chargées, jamais « aucun échange »' ($b0 -eq '0:Allemagne (DE)|2:Trafic pas encore lu : rien n''est conclu' -and $b1 -eq '0:Allemagne (DE)|2:Plages d''adresses non chargées : aucun pays attribuable pour l''instant, rien n''est conclu' -and -not ($b0 + $b1).Contains('Aucun échange')) "$b0 ; $b1"
    # Filtre de la page : écrit au-dessus des listes, appliqué au panneau de détail, remis à zéro en quittant la page
    $null = $pageTr.GetMethod('Basculer', $np).Invoke($pg, @('DE'))
    $barreF = $pageTr.GetField('barreFiltre', $np).GetValue($pg)
    $texteDe = { param($el) $tx = New-Object Collections.Generic.List[string]; $parcourir = $null; $parcourir = { param($x) if ($x -is [Windows.Controls.TextBlock]) { $tx.Add($x.Text) } elseif ($x -is [Windows.Controls.ContentControl] -and $x.Content -is [string]) { $tx.Add($x.Content) }; foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($x)) { if ($e -is [Windows.DependencyObject]) { & $parcourir $e } } }; & $parcourir $el; ($tx -join '|') }
    $filtreDe = { $pageTr.GetProperty('Filtre', $np).GetValue($pg) }
    $txBarre = & $texteDe $barreF; $txDetail = & $texteDe $pageTr.GetField('detail', $np).GetValue($pg); $txListe = & $texteDe $pageTr.GetField('liste', $np).GetValue($pg)
    $filtreCarte = $carteT.GetProperty('Filtre', $np).GetValue($carte)
    Cas 'T-19 filtre : clic sur un pays, filtre écrit au-dessus des listes avec sa croix, liste et panneau de détail filtrés (destinations principales du pays), carte filtrée' ((& $filtreDe) -eq 'DE' -and $filtreCarte -eq 'DE' -and $barreF.Visibility -eq 'Visible' -and $txBarre.Contains('Pays : Allemagne (DE)   ✕') -and $txBarre.Contains('Cliquer à nouveau sur Allemagne ou Échap') -and -not $txBarre.Contains('Ouvrir dans Connexions') -and $txListe.StartsWith('Programmes qui échangent avec Allemagne|') -and $txDetail.Contains('Destinations principales dans ce pays') -and $txDetail.Contains('static.example.de (203.0.113.10)') -and $txDetail.Contains('Pays|Allemagne (DE)|Destinations principales dans ce pays')) "$txBarre ;; $txDetail"
    $null = $pageTr.GetMethod('Basculer', $np).Invoke($pg, @('DE')); $apresSecond = (& $filtreDe)
    $null = $pageTr.GetMethod('Basculer', $np).Invoke($pg, @('DE'))
    $pg.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.FrameworkElement]::UnloadedEvent)))
    Cas 'T-19 filtre : second clic sur le même pays le retire ; remis à zéro en quittant la page' ($null -eq $apresSecond -and $null -eq (& $filtreDe) -and $barreF.Visibility -eq 'Collapsed' -and $null -eq $carteT.GetProperty('Filtre', $np).GetValue($carte)) "second : $apresSecond ; après départ : $((& $filtreDe))"
    # Clavier : pays avec trafic par volume, Entrée filtre, Échap retire ; onglet Pays qui pilote la carte
    $ordre = @($vt.GetMethod('PaysClavier').Invoke($null, @($et19))) -join '|'
    $voisin = { param($c, $s) [string]$vt.GetMethod('Voisin').Invoke($null, [object[]]@((& $chaines 'US', 'DE', 'RU').psobject.BaseObject, $c, [int]$s)) }
    $touche = { param($k) $null = $carteT.GetMethod('Touche', $np).Invoke($carte, @([Windows.Input.Key]::$k)); [string]$carteT.GetProperty('Clavier', $np).GetValue($carte) }
    $parcours = @((& $touche 'Right'), (& $touche 'Right'), (& $touche 'Left'), (& $touche 'Left')) -join '|'
    $null = & $touche 'Enter'; $apresEntree = (& $filtreDe)
    $null = & $touche 'Escape'; $apresEchap = (& $filtreDe)
    $pageTr.GetField('vue', $np).SetValue($pg, 1); $pageTr.GetField('choisie', $np).SetValue($pg, 1); $pageTr.GetField('vu', $np).SetValue($pg, $null); $null = $pageTr.GetMethod('Afficher', $np).Invoke($pg, @())
    $marque = $carteT.GetProperty('Marque', $np).GetValue($carte)
    Cas 'T-19 clavier : flèches sur les pays avec trafic par volume (en boucle), Entrée filtre, Échap retire ; ligne de l''onglet Pays marquée sur la carte' ($ordre -eq 'US|DE|RU' -and (& $voisin 'RU' 1) -eq 'US' -and (& $voisin $null -1) -eq 'RU' -and $parcours -eq 'US|DE|US|RU' -and $apresEntree -eq 'RU' -and $null -eq $apresEchap -and $marque -eq 'DE') "$ordre ; $parcours ; Entrée $apresEntree ; Échap $apresEchap ; marque $marque"
    # Pays signalé : lien « Ouvrir dans Connexions » au-dessus des listes, qui ouvre Connexions sur l'onglet Suspectes
    $null = $pageTr.GetMethod('Basculer', $np).Invoke($pg, @('RU'))
    $txBarreRU = & $texteDe $barreF
    $null = $pageTr.GetMethod('OuvrirConnexions', $np).Invoke($pg, @())
    $pc = $zoneT.Content
    Cas 'T-19 pays signalé : contour rouge sur la carte, lien « Ouvrir dans Connexions » qui ouvre l''onglet Suspectes' ($txBarreRU.Contains('Ouvrir dans Connexions ›') -and $pc.GetType().Name -eq 'PageConnexionsFluent' -and $pc.GetType().GetProperty('FiltreActuel', $np).GetValue($pc) -eq 1 -and $carteSrc.Contains('new Pen(Jetons.Pinceau(Jetons.Danger), 1.8 / zoom)')) "$txBarreRU ; $($pc.GetType().Name)"
    $fenT.Close()
    # Blocages, Quarantaine, Menaces (U5a) : résumés honnêtes, textes neutralisés, mêmes commandes, S139-02
    $vb = & $t 'VueBlocagesFluent'; $blT = & $t 'Blocage'
    $lb = New-Object "Collections.Generic.List[$($blT.FullName)]"
    $lb.Add((& $nouv $blT @{ Type = 'hosts'; Cible = 'evil' + [char]0x202E + '.test'; Raison = "flux de x`r`ny"; Date = '2026-11-10' }))
    $lb.Add((& $nouv $blT @{ Type = 'parefeu'; Cible = '1.2.3.4'; Raison = ''; Date = '2026-11-10' }))
    $lb.Add((& $nouv $blT @{ Type = 'programme'; Cible = 'C:\x.exe'; Raison = 'r'; Date = '2026-11-10' }))
    $lbVide = New-Object "Collections.Generic.List[$($blT.FullName)]"
    $resB = { param($l, $lu, $ill) [string]$vb.GetMethod('Resume').Invoke($null, [object[]]@($l.PSObject.BaseObject, [bool]$lu, [bool]$ill)) }
    Cas 'Blocages : avant lecture « Lecture en cours… », absent « Aucun blocage », illisible sans liste « rien n''est conclu »' ((& $resB $lbVide $false $false) -eq 'Lecture en cours…' -and (& $resB $lbVide $true $false) -eq 'Aucun blocage.' -and (& $resB $lbVide $true $true).Contains('rien n''est conclu'))
    $rb = & $resB $lb $true $true
    Cas 'Blocages : décompte par type, illisible après lecture dit' ($rb.Contains('3 blocage(s) : 1 nom(s)') -and $rb.Contains('1 IP bloquée(s)') -and $rb.Contains('1 programme(s) isolé(s)') -and $rb.StartsWith('blocages.json illisible : dernier affichage gardé')) $rb
    $txtB = @($vb.GetMethod('Detail').Invoke($null, @($lb[0])) | ForEach-Object { $_.Texte }) -join '|'
    Cas 'Blocages : détail neutralisé, type en clair' (-not ($txtB -match "[\u202E\r\n]") -and $txtB.StartsWith('fichier hosts')) $txtB
    $vq = & $t 'VueQuarantaineFluent'; $qT = & $t 'ElementQuarantaine'
    $lq = New-Object "Collections.Generic.List[$($qT.FullName)]"
    $lq.Add((& $nouv $qT @{ Id = 'q1'; CheminOrigine = 'C:\Users\x\facture' + [char]0x202E + 'fdp.exe'; Date = '2026-11-09'; Raison = 'r'; Taille = [long]4096 }))
    $lq.Add((& $nouv $qT @{ Id = 'q2'; CheminOrigine = 'C:\b.exe'; Date = '2026-11-10'; Raison = ''; Taille = [long]1024 }))
    $tri = @($vq.GetMethod('Trier').Invoke($null, [object[]](, $lq.PSObject.BaseObject)))
    $nomQ = [string]$vq.GetMethod('Nom').Invoke($null, @($lq[0]))
    Cas 'Quarantaine : plus récents d''abord, nom du fichier neutralisé' ((@($tri | ForEach-Object { $_.Id }) -join ',') -eq 'q2,q1' -and -not ($nomQ -match "\u202E") -and $nomQ.StartsWith('facture')) "$((@($tri | ForEach-Object { $_.Id }) -join ',')) ; $nomQ"
    $dq = @($vq.GetMethod('Detail').Invoke($null, @($lq[0])))
    Cas 'Quarantaine : emplacement d''origine neutralisé et en chasse fixe, taille en Ko' (-not ((@($dq | ForEach-Object { $_.Texte }) -join '|') -match "\u202E") -and $dq[0].Chasse -and $dq[3].Texte -eq '4 Ko')
    $lqVide = New-Object "Collections.Generic.List[$($qT.FullName)]"
    Cas 'Quarantaine : vide après lecture « Aucun fichier en quarantaine », illisible sans liste rien de conclu' (([string]$vq.GetMethod('Resume').Invoke($null, [object[]]@($lqVide.PSObject.BaseObject, $true, $false))) -eq 'Aucun fichier en quarantaine.' -and ([string]$vq.GetMethod('Resume').Invoke($null, [object[]]@($lqVide.PSObject.BaseObject, $true, $true))).Contains('rien n''est conclu'))
    $vm = & $t 'VueMenacesFluent'; $smT = & $t 'SourceMenace'; $imT = & $t 'InfosMenaces'
    $ls = New-Object "Collections.Generic.List[$($smT.FullName)]"
    $ls.Add((& $nouv $smT @{ Nom = 'Feodo'; Type = 'IP'; Confiance = 'haute'; Entrees = 10; Statut = 'ok' }))
    $ls.Add((& $nouv $smT @{ Nom = 'X'; Type = 'IP'; Confiance = 'réputation'; Entrees = 0; Statut = "échec : HTTP 500`r`n" + [char]0x202E }))
    $ls.Add((& $nouv $smT @{ Nom = 'Y'; Type = 'Domaines'; Confiance = 'réputation'; Entrees = 0; Statut = 'désactivée (licence)' }))
    $im = & $nouv $imT @{ TotalIp = 10; TotalReseaux = 2; TotalDomaines = 3; MisAJour = '2026-11-10 06:00'; Sources = $ls }
    $rm = [string]$vm.GetMethod('Resume').Invoke($null, [object[]]@($im, $true, $false))
    Cas 'Menaces : liste en échec signalée, désactivée par choix non comptée' ($rm.Contains('1 liste(s) en échec') -and $vm.GetMethod('Gravite').Invoke($null, @($ls[2])) -eq 0 -and $vm.GetMethod('Gravite').Invoke($null, @($ls[1])) -eq 1) $rm
    # Navigation (phase 7, PR 7.5b) : filtrage-etat.json ; catégories basculées une à une ; état suspendu signalé ; ligne
    # honnête et lecteurs dits ; noms bloqués neutralisés ; confirmations de l'interface élevée
    $vn = & $t 'VueNavigationFluent'; $efT = & $t 'EtatFiltrage'; $bfT = & $t 'BlocageFiltrage'
    $catsN = New-Object 'Collections.Generic.List[string]'; $catsN.Add('publicité et pistage')
    $dern = New-Object "Collections.Generic.List[$($bfT.FullName)]"
    $dern.Add((& $nouv $bfT @{ Nom = "pisteur.test`r`n" + [char]0x202E; Liste = 'EasyPrivacy'; Heure = '2026-11-13 08:00:00'; Categorie = 'publicité et pistage' }))
    $efA = & $nouv $efT @{ Etat = 'actif'; Categories = $catsN; Derniers = $dern }
    $efS = & $nouv $efT @{ Etat = 'suspendu : amont injoignable'; Categories = $catsN }
    $efI = & $nouv $efT @{ Etat = 'inactif' }
    $resN = [string]$vn.GetMethod('Resume').Invoke($null, [object[]]@($efA, $true, $false))
    $lgN = $vn.GetMethod('Lignes').Invoke($null, @($efA))
    Cas 'Navigation : catégories basculées une à une (securite ajoutée, publicite retirée)' (([string]$vn.GetMethod('ValeurApres').Invoke($null, @($efA, 'securite', $true))) -eq 'securite,publicite' -and ([string]$vn.GetMethod('ValeurApres').Invoke($null, @($efA, 'publicite', $false))) -eq '')
    Cas 'Navigation : suspendu signalé, actif et inactif non' ($vn.GetMethod('Gravite').Invoke($null, @($efS)) -eq 1 -and $vn.GetMethod('Gravite').Invoke($null, @($efA)) -eq 0 -and $vn.GetMethod('Gravite').Invoke($null, @($efI)) -eq 0 -and -not $vn.GetMethod('Actif').Invoke($null, @($efI)))
    Cas 'Navigation : ligne honnête (DNS propre ou chiffré) et lecteurs dits' ($resN.Contains('ne protège pas contre un programme qui utilise son propre DNS') -and $resN.Contains('tous les utilisateurs du poste') -and $resN.Contains('Publicités et pistage')) $resN
    Cas 'Navigation : nom bloqué neutralisé (fin de ligne, contrôle bidirectionnel)' ($lgN.Count -eq 1 -and -not $lgN[0].Value.Titre.Contains("`n") -and -not $lgN[0].Value.Titre.Contains([string][char]0x202E) -and $lgN[0].Key.StartsWith('b')) $lgN[0].Value.Titre
    $langue.GetField('En').SetValue($null, $true)
    $etEn = [string]$vn.GetMethod('EtatTexte').Invoke($null, @('contourné sur la carte Wi-Fi'))
    $langue.GetField('En').SetValue($null, $false)
    Cas 'Navigation : état traduit en anglais' ($etEn -eq 'bypassed on card Wi-Fi') $etEn
    # Relecture de #166, constat 1 : « Navigation sécurisée » activée sans liste de sécurité publiée ne bloque rien, dit
    # dans le résumé, l'interrupteur et la confirmation
    $catsS = New-Object 'Collections.Generic.List[string]'; $catsS.Add('sécurité')
    $efSec = & $nouv $efT @{ Etat = 'actif'; Categories = $catsS }
    $resS = [string]$vn.GetMethod('Resume').Invoke($null, [object[]]@($efSec, $true, $false))
    $intS = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $null))
    $intP = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('publicite', $true, $true, $null))
    Cas 'Navigation : sécurité sans liste, « rien n''est bloqué » dans le résumé et l''interrupteur ; publicité inchangée' ($resS.Contains("aucune liste de sécurité : rien n'est bloqué") -and $intS.Contains("rien n'est bloqué") -and -not $intP.Contains('rien') -and $vn.GetMethod('SansListeSecurite').Invoke($null, @($efSec))) "$resS | $intS"
    $gS = [IO.File]::ReadAllText("$src\Gui.cs")
    # PR 7.6 : Quad9 nommé, envoi des requêtes dit, repli dit ; confirmation qui nomme le tiers
    $efQ = & $nouv $efT @{ Etat = 'actif'; Categories = $catsN; AmontChoisi = 'quad9'; RepliTiers = $true }
    $amQ = [string]$vn.GetMethod('TexteAmont').Invoke($null, @($efQ))
    $amR = [string]$vn.GetMethod('TexteAmont').Invoke($null, @($efA))
    Cas 'Navigation : Quad9 nommé (fondation suisse), requêtes envoyées dites, repli dit ; défaut : résolveur du réseau' ($amQ.Contains('Quad9') -and $amQ.Contains('Suisse') -and $amQ.Contains('vos requêtes DNS non bloquées sont envoyées à Quad9') -and $amQ.Contains('portail captif') -and $amR.Contains('celui de votre réseau')) "$amQ | $amR"
    Cas 'Navigation : choix de l''amont confirmé par Canal, tiers nommé et envoi dit' ($gS.Contains('"filtrageRetirer", "filtrageAmont" };') -and $gS.Contains('vos requêtes DNS non bloquées seront ENVOYÉES À '))
    $decrire = $gS.Substring($gS.IndexOf('public static string Decrire(Commande c)')); $decrire = $decrire.Substring(0, $decrire.IndexOf('public static string DecrireIncident('))
    Cas 'Navigation : confirmation des catégories, sécurité sans liste dite avant d''agir ; Canal.Decrire ne nomme aucune classe de Fluent.cs (S166-01)' ($gS.Contains('var etatF = Commun.Lire<EtatFiltrage>("filtrage-etat.json");') -and $gS.Contains('TextesFiltrage.SansListeSecurite(etatF)') -and $gS.Contains('TextesFiltrage.RienBloqueSecurite(etatF)') -and -not $decrire.Contains('Fluent'))
    # Relecture de #167, R4 : sans liste de sécurité, Quad9 choisi et joignable bloque encore ce qu'il connaît ; en repli,
    # rien n'est bloqué ; l'amont en vigueur est dit à l'activation, Quad9 proposé s'il n'est pas choisi
    $tf = & $t 'TextesFiltrage'
    $efQj = & $nouv $efT @{ Etat = 'actif'; Categories = $catsS; AmontChoisi = 'quad9'; RepliTiers = $false }
    $efQr = & $nouv $efT @{ Etat = 'actif'; Categories = $catsS; AmontChoisi = 'quad9'; RepliTiers = $true }
    $rbJ = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $efQj))
    $rbR = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $efQr))
    $resQ = [string]$vn.GetMethod('Resume').Invoke($null, [object[]]@($efQj, $true, $false))
    $efQs = & $nouv $efT @{ Etat = 'suspendu : amont injoignable'; Categories = $catsS; AmontChoisi = 'quad9'; RepliTiers = $false }
    $rbS = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $efQs))
    $efQi = & $nouv $efT @{ Etat = 'inactif'; Categories = $catsS; AmontChoisi = 'quad9'; RepliTiers = $false }
    $efQc = & $nouv $efT @{ Etat = 'contourné sur la carte Wi-Fi'; Categories = $catsS; AmontChoisi = 'quad9'; RepliTiers = $false }
    $rbI = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $efQi))
    $rbC = [string]$vn.GetMethod('TexteCategorie').Invoke($null, @('securite', $true, $true, $efQc))
    Cas 'Navigation : Quad9 choisi, filtrage inactif : « rien n''est bloqué » ; contourné sur une carte : « seul Quad9 bloque » (S169-03)' ($rbI.Contains("rien n'est bloqué") -and $rbC.Contains('seul Quad9 bloque')) "$rbI | $rbC"
    Cas 'Navigation : sécurité sans liste, Quad9 joignable : « seul Quad9 bloque » ; en repli ou suspendu : « rien n''est bloqué » (R4, S169-02)' ($rbJ.Contains('seul Quad9 bloque les domaines malveillants') -and -not $rbJ.Contains("rien n'est bloqué") -and $rbR.Contains("rien n'est bloqué") -and $rbS.Contains("rien n'est bloqué") -and $resQ.Contains('seul Quad9 bloque')) "$rbJ | $rbR | $rbS"
    $actR = [string]$tf.GetMethod('AmontALActivation').Invoke($null, @($efSec))
    $actQ = [string]$tf.GetMethod('AmontALActivation').Invoke($null, @($efQj))
    $actN = [string]$tf.GetMethod('AmontALActivation').Invoke($null, @($null))
    Cas 'Navigation : activation, amont dit, Quad9 proposé s''il n''est pas choisi (R4)' ($actR.Contains('Quad9') -and $actR.Contains('(dernier état publié)') -and $actQ.Contains('(dernier état publié)') -and $actR.Contains('peut être choisi') -and $actN.Contains('peut être choisi') -and $actQ.Contains('vos requêtes DNS non bloquées lui sont envoyées') -and -not $actQ.Contains('peut être choisi') -and $gS.Contains('TextesFiltrage.AmontALActivation(Commun.Lire<EtatFiltrage>("filtrage-etat.json"))')) "$actR | $actQ"
    Cas 'Navigation : confirmation de Quad9, noms locaux, réseau d''entreprise et délai sans filtrage dits (R6)' ($gS.Contains('sur un réseau d''entreprise, gardez le résolveur de votre réseau') -and $gS.Contains('après jusqu''à 30 s puis jusqu''à 5 minutes SANS filtrage') -and $gS.Contains('on a company network, keep your network''s resolver'))
    $gN = [IO.File]::ReadAllText("$src\Gui.cs") -replace "`r`n", "`n"
    Cas 'Navigation : filtrage, catégories et autorisations confirmés par Canal dans une interface élevée ; activation qui dit ce qui change' ($gN.Contains('"filtrage", "filtrageCategories", "filtrageAutoriser", "filtrageRetirer", "filtrageAmont" };') -and $gN.Contains('vos serveurs DNS actuels restent en secours') -and $gN.Contains('if (!Canal.ConfirmeraLui(c) && MessageBox.Show(Canal.Decrire(c)'))
    Cas 'Menaces : étiquette courte (ok, désactivée, en échec), statut entier dans le détail ; réglage : état d''abord' (([string]$vm.GetMethod('Etiquette').Invoke($null, @($ls[2]))) -eq 'désactivée' -and ([string]$vm.GetMethod('Etiquette').Invoke($null, @($ls[1]))) -eq 'en échec' -and ([string]$vm.GetMethod('TexteReglage').Invoke($null, @('ListesRestreintes', $false))).StartsWith('Désactivé  ·  ') -and $fluentSrc.Contains('Text = VueMenacesFluent.TexteReglage(nom, actif), TextWrapping = TextWrapping.Wrap'))
    Cas 'Menaces : statut neutralisé dans le détail' (-not ((@($vm.GetMethod('Detail').Invoke($null, @($ls[1])) | ForEach-Object { $_.Texte }) -join '|') -match "[\u202E\r\n]"))
    Cas 'Menaces : avant lecture « Lecture en cours… », sans fichier « pas encore chargées », illisible rien de conclu' (([string]$vm.GetMethod('Resume').Invoke($null, [object[]]@($null, $false, $false))) -eq 'Lecture en cours…' -and ([string]$vm.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $false))) -eq 'Listes pas encore chargées.' -and ([string]$vm.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $true))).Contains('rien n''est conclu'))
    $guiSrc2 = [IO.File]::ReadAllText("$src\Gui.cs")
    Cas 'Menaces : config.json illisible, cases grisées et aucun réglage envoyé, dans les deux interfaces (audit de #139, S139-02)' ($guiSrc2.Contains('chkBlocageAuto.Enabled = chkRancongiciel.Enabled = chkListesRestreintes.Enabled = !illisible;') -and $guiSrc2.Contains('if (majCase || configIllisible) return;') -and $fluentSrc.Contains('if (lu && config != null && !configIllisible)') -and -not $guiSrc2.Contains('Commun.Lire<Config>("config.json") ?? new Config()'))
    Cas 'Protection : mêmes commandes dans les deux interfaces, seuls les trois réglages connus, chemin neutralisé dans la question' ($guiSrc2.Contains('if (Array.IndexOf(Reglages, reglage) < 0) return null;') -and ([regex]::Matches($guiSrc2, 'Canal\.Visible\(q\.CheminOrigine\)')).Count -eq 3 -and $guiSrc2.Contains('ActionsProtection.Restaurer(lvQuarantaine.SelectedItems[0].Tag as ElementQuarantaine, false)') -and $fluentSrc.Contains('ActionsProtection.Restaurer(choix, true)') -and $fluentSrc.Contains('ActionsProtection.Debloquer(choix)'))
    Cas 'Blocages, Quarantaine et Menaces d''aujourd''hui : cellules neutralisées' ($guiSrc2.Contains('Canal.Visible(b.Cible), Canal.Visible(b.Raison)') -and $guiSrc2.Contains('Canal.Visible(q.CheminOrigine), Canal.Visible(q.Raison)') -and $guiSrc2.Contains('Canal.Visible(s.Statut) });'))
    Cas 'Protection : accès refusé pris pour illisible, jamais pour absent (audit de #142, S142-01)' ($guiSrc2.Contains('return !Directory.EnumerateFiles(Commun.Dossier, nom).Any();') -and $guiSrc2.Contains('catch { return false; }') -and $guiSrc2.Contains('if (Absent("config.json")) return new Config();') -and $fluentSrc.Contains('absent = ActionsProtection.Absent(nom);'))
    Cas 'Trafic : légende de la carte coupée proprement quand elle est étroite (captures de #141)' ($fluentSrc.Contains('legende.MaxLineCount = 1; legende.Trimming = TextTrimming.CharacterEllipsis;'))
    # Baseline et Pare-feu (U5b) : résumés honnêtes, gravités d'aujourd'hui, textes neutralisés, mêmes opérations
    $vbl = & $t 'VueBaselineFluent'; $ebT = & $t 'EtatBaseline'; $erT = & $t 'EtatRegle'
    $lr = New-Object "Collections.Generic.List[$($erT.FullName)]"
    $lr.Add((& $nouv $erT @{ Id = 'a'; Profil = 'recommandé'; Categorie = 'Réseau'; Titre = 'SMBv1'; Etat = 'non conforme'; Actuel = 'activé' + [char]0x202E; Attendu = 'désactivé'; Pourquoi = 'p'; Appliquee = $false }))
    $lr.Add((& $nouv $erT @{ Id = 'b'; Profil = 'renforcé'; Categorie = 'Comptes'; Titre = 'x'; Etat = 'non conforme'; Actuel = '1'; Attendu = '0'; Appliquee = $false }))
    $lr.Add((& $nouv $erT @{ Id = 'c'; Profil = 'recommandé'; Categorie = 'Audit'; Titre = 'y'; Etat = 'conforme'; Actuel = '1'; Attendu = '1'; Appliquee = $true }))
    $sc = New-Object 'Collections.Generic.Dictionary[string,int]'; $sc['recommandé'] = 50; $sc['journalisation'] = 100; $sc['renforcé'] = 0
    $eb = & $nouv $ebT @{ Regles = $lr; Scores = $sc; Message = "ok`r`n" + [char]0x202E }
    $rbl = [string]$vbl.GetMethod('Resume').Invoke($null, [object[]]@($eb, $true, $false))
    Cas 'Baseline : scores des trois profils, dernière opération neutralisée' ($rbl.StartsWith('Recommandé : 50 % conforme · journalisation 100 % · renforcé 0 %') -and -not ($rbl.Substring($rbl.IndexOf('Dernière')) -match "[\u202E\r]")) $rbl
    Cas 'Baseline : avant lecture « Lecture en cours… », pas encore évaluée dit, illisible rien de conclu' (([string]$vbl.GetMethod('Resume').Invoke($null, [object[]]@($null, $false, $false))) -eq 'Lecture en cours…' -and ([string]$vbl.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $false))).Contains('pas encore évalué') -and ([string]$vbl.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $true))).Contains('rien n''est conclu'))
    $rec = @($vbl.GetMethod('Regles').Invoke($null, [object[]]@($eb, 'recommandé')))
    Cas 'Baseline : règles du profil triées par catégorie ; non conforme du recommandé à surveiller, renforcé jamais' ((@($rec | ForEach-Object { $_.Id }) -join ',') -eq 'c,a' -and $vbl.GetMethod('Gravite').Invoke($null, @($lr[0])) -eq 1 -and $vbl.GetMethod('Gravite').Invoke($null, @($lr[1])) -eq 0) (@($rec | ForEach-Object { $_.Id }) -join ',')
    $dbl = @($vbl.GetMethod('Detail').Invoke($null, @($lr[0])))
    Cas 'Baseline : valeur actuelle neutralisée et en chasse fixe' (-not ((@($dbl | ForEach-Object { $_.Texte }) -join '|') -match "\u202E") -and ($dbl | Where-Object { $_.Titre -eq 'Actuel' }).Chasse)
    $vpf = & $t 'VueParefeuFluent'; $evrT = & $t 'EvenementRegle'; $exT = & $t 'Exposition'; $enT = & $t 'EntreeExposee'
    $piegeRegle = & $nouv $evrT @{ Heure = '10:00'; Operation = 'ajoutée'; Regle = 'Autoriser' + [char]0x202E + "`r`nmoi"; Sens = 'entrant'; Action = 'autoriser'; Ports = '445'; ProgrammeCible = 'C:\x' + [char]0x200B + '.exe'; Auteur = 'C:\Windows\evil.exe' }
    $toutes = & $nouv $evrT @{ Heure = '10:01'; Operation = 'toutes supprimées'; Regle = '*'; Sens = 'entrant'; Action = '' }
    $lpf = $vpf.GetMethod('Ligne', [type[]]@($evrT)).Invoke($null, @($piegeRegle))
    $txtPf = (@($lpf.Titre, $lpf.Sous) + @($lpf.Detail | ForEach-Object { $_.Texte })) -join '|'
    Cas 'Pare-feu : nom de règle, programme visé et auteur neutralisés ; entrée autorisée à surveiller, toutes supprimées critique' (-not ($txtPf -match "[\u202E\u200B\r\n]") -and $lpf.Gravite -eq 1 -and $vpf.GetMethod('Gravite', [type[]]@($evrT)).Invoke($null, @($toutes)) -eq 2) $txtPf
    $entree = & $nouv $enT @{ Source = '203.0.113.5'; PortLocal = 3389; Protocole = 'TCP'; Action = 'ACCEPTÉ'; Nombre = 4; Programme = 'svc' + [char]0x202E; Premiere = 'a'; Derniere = 'b' }
    $lent = $vpf.GetMethod('Ligne', [type[]]@($enT)).Invoke($null, @($entree))
    Cas 'Pare-feu : paquet entrant accepté critique, programme neutralisé' ($lent.Gravite -eq 2 -and -not ((@($lent.Sous) + @($lent.Detail | ForEach-Object { $_.Texte })) -join '|' -match "\u202E"))
    $rs = New-Object 'Collections.Generic.List[string]'; $rs.Add('port 3389 ouvert' + [char]0x202E)
    $expo = & $nouv $exT @{ Exposee = $true; Raisons = $rs; JournalPaquets = $false }
    $rpf = [string]$vpf.GetMethod('Resume').Invoke($null, [object[]]@($expo, $true, $false, 3))
    Cas 'Pare-feu : exposition dite et neutralisée, journal des paquets inactif dit, avant lecture rien de conclu' ($rpf.StartsWith('PC EXPOSÉ À INTERNET : port 3389 ouvert') -and -not ($rpf -match "\u202E") -and $rpf.Contains('Journal des paquets du pare-feu inactif') -and ([string]$vpf.GetMethod('Resume').Invoke($null, [object[]]@($null, $false, $false, 0))) -eq 'Lecture en cours…' -and ([string]$vpf.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $true, 0))).Contains('rien n''est conclu')) $rpf
    $guiSrc3 = [IO.File]::ReadAllText("$src\Gui.cs")
    # U5c-0 (constat C1 du dossier U5c) : rien de non vérifié n'est affiché comme « rien »
    $baseOk = 'journal des paquets du pare-feu : actif ; redirections de la box (UPnP) : 2 redirection(s) sur la box, dont 0 vers ce PC'
    $baseNon = 'journal des paquets du pare-feu : actif ; redirections de la box (UPnP) : pas encore vérifiées'
    $cst = { param($j, $b) [string]$vpf.GetMethod('Constat').Invoke($null, @((& $nouv $exT @{ Exposee = $false; JournalPaquets = [bool]$j; Base = $b }))) }
    $cOk = & $cst $true $baseOk; $cUpnp = & $cst $true $baseNon; $cJournal = & $cst $false $baseOk
    Cas 'Pare-feu : UPnP non vérifié, jamais « aucune redirection » ; contrôles incomplets dits (C1)' (-not $cUpnp.Contains('aucune redirection') -and $cUpnp.StartsWith('Rien relevé, contrôles incomplets') -and $cUpnp.Contains('redirections UPnP de la box (non vérifiées)')) $cUpnp
    Cas 'Pare-feu : journal inactif, jamais « aucun paquet » (C1)' (-not $cJournal.Contains('aucun paquet') -and $cJournal.Contains('journal des paquets du pare-feu inactif')) $cJournal
    Cas 'Pare-feu : tout vérifié, « rien relevé par les contrôles disponibles », jamais « aucune exposition » ni « protégé »' ($cOk.StartsWith('Rien relevé par les contrôles disponibles') -and -not (($cOk + $cUpnp + $cJournal) -match 'Aucune exposition|protégé|non exposé')) $cOk
    $rBase = [string]$vpf.GetMethod('Resume').Invoke($null, [object[]]@((& $nouv $exT @{ Exposee = $false; JournalPaquets = $true; Base = $baseNon + [char]0x202E }), $true, $false, 0))
    Cas 'Pare-feu : ce sur quoi repose le verdict (Base) affiché et neutralisé' ($rBase.Contains('Repose sur : journal des paquets') -and -not ($rBase -match "\u202E")) $rBase
    # R-5 : deux commandes « baseline » de plus, construites par Canal seulement (aperçu, puis application de la liste lue)
    Cas 'Baseline : mêmes questions et même commande dans les deux interfaces, trois opérations seulement (plus l''aperçu et l''application R-5, par Canal)' ($guiSrc3.Contains('if (operation != "appliquer" && operation != "annuler" && operation != "evaluer") return false;') -and $guiSrc3.Contains('if (ActionsProtection.Baseline(operation, cible, question)) detailBaseline.Text') -and $fluentSrc.Contains('ActionsProtection.Baseline("appliquer", "renforcé", ActionsProtection.QuestionRenforce)') -and ([regex]::Matches($guiSrc3, 'Action = "baseline"')).Count -eq 3 -and $guiSrc3.Contains('public static Commande ApercuDefauts() { return new Commande { Action = "baseline", Valeur = "defautsApercu" }; }') -and $guiSrc3.Contains('return new Commande { Action = "baseline", Valeur = "defautsAppliquer", Cible = string.Join(",", (liste ?? new List<DefautAudit>()).Where(d => d != null).Select(d => d.Nom ?? "")) };'))
    # R-5 : valeurs par défaut de Windows des sous-catégories citées par SAN-016
    $canalT = & $t 'Canal'; $daT = & $t 'DefautAudit'
    Cas 'R-5 : bouton absent sans SAN-016 (liste absente ou vide), présent avec une sous-catégorie citée' (-not $vbl.GetMethod('DefautsProposes').Invoke($null, @($eb)) -and -not $vbl.GetMethod('DefautsProposes').Invoke($null, @((& $nouv $ebT @{ Regles = $lr; Scores = $sc; AuditCoupees = (New-Object 'Collections.Generic.List[string]') }))) -and -not $vbl.GetMethod('DefautsProposes').Invoke($null, @($null)) -and $fluentSrc.Contains('if (VueBaselineFluent.DefautsProposes(b)) barre.Children.Add(Outil(L.T("Remettre les valeurs par défaut de Windows…"), false, (s, e) => { if (ActionsProtection.BaselineDefauts()) Charger(); }));'))
    $coupees = New-Object 'Collections.Generic.List[string]'; $coupees.Add('Logoff'); $coupees.Add('Account' + [char]0x202E + 'Lockout')
    $ebc = & $nouv $ebT @{ Regles = $lr; Scores = $sc; AuditCoupees = $coupees; Message = 'valeurs par défaut de Windows : Logoff : succès (posé et relu)' }
    $rbc = [string]$vbl.GetMethod('Resume').Invoke($null, [object[]]@($ebc, $true, $false))
    Cas 'R-5 : bouton présent, sous-catégories citées dites et neutralisées ; compte rendu de la dernière opération affiché' ($vbl.GetMethod('DefautsProposes').Invoke($null, @($ebc)) -and $rbc.Contains('lues à 0 (SAN-016) : Logoff, Account') -and -not ($rbc -match "\u202E") -and $rbc.Contains('Dernière opération : valeurs par défaut de Windows : Logoff : succès (posé et relu)')) $rbc
    $listeDa = [Collections.Generic.List`1].MakeGenericType($daT); $ld = [Activator]::CreateInstance($listeDa)
    $ld.Add((& $nouv $daT @{ Nom = 'System Integrity'; Lue = 0; Posee = 3 })); $ld.Add((& $nouv $daT @{ Nom = 'Logoff'; Lue = 0; Posee = 1 }))
    $cfr = [string]$canalT.GetMethod('DecrireDefauts').Invoke($null, [object[]]@($ld, $false)); $cen = [string]$canalT.GetMethod('DecrireDefauts').Invoke($null, [object[]]@($ld, $true))
    $lignesFr = @($cfr.Split("`n") | Where-Object { $_.StartsWith('  • ') })
    Cas 'R-5 : confirmation avec la liste exacte (nom, valeur lue, valeur posée), en français et en anglais ; rien d''autre' (($lignesFr -join '|') -eq '  • System Integrity : aucun → succès et échec|  • Logoff : aucun → succès' -and $cen.Contains('  • System Integrity : none → success and failure') -and $cen.Contains('  • Logoff : none → success') -and $cfr.Contains('la désinstallation laisse ces valeurs') -and $cen.Contains('auditpol /set')) $cfr
    $ld2 = [Activator]::CreateInstance($listeDa); $ld2.Add((& $nouv $daT @{ Nom = 'Logoff' + [char]0x202E + "`r`nx"; Lue = 0; Posee = 1 }))
    Cas 'R-5 : nom venu du service neutralisé dans la confirmation' (-not ([string]$canalT.GetMethod('DecrireDefauts').Invoke($null, [object[]]@($ld2, $false)) -match "[\u202E\r]"))
    $cd = $canalT.GetMethod('CommandeDefauts').Invoke($null, @(,$ld)); $ca = $canalT.GetMethod('ApercuDefauts').Invoke($null, @())
    Cas 'R-5 : l''application renvoie exactement la liste montrée ; l''aperçu seul est traité à part' ($cd.Action -eq 'baseline' -and $cd.Valeur -eq 'defautsAppliquer' -and $cd.Cible -eq 'System Integrity,Logoff' -and $canalT.GetMethod('EstApercuDefauts').Invoke($null, @($ca)) -and -not $canalT.GetMethod('EstApercuDefauts').Invoke($null, @($cd)) -and -not $canalT.GetMethod('EstApercuDefauts').Invoke($null, @((& $nouv (& $t 'Commande') @{ Action = 'baseline'; Valeur = 'defautsApercu'; Cible = 'Logoff' })))) "$($cd.Valeur) $($cd.Cible)"
    Cas 'R-5 : interface élevée et assistant élevé : aperçu, puis confirmation de la liste lue avant l''application' ($guiSrc3.Contains('if (EstApercuDefauts(c)) { DefautsWindows(); return; }') -and $guiSrc3.Contains('if (Canal.EstApercuDefauts(c)) return Canal.DefautsWindows();') -and $guiSrc3.Contains('using (var fenetre = FenetreConfirmation(TitreConfirmation(c, L.En), DecrireDefauts(r.Liste, L.En), L.En))'))
    Cas 'Baseline et Pare-feu d''aujourd''hui : cellules neutralisées' ($guiSrc3.Contains('Canal.Visible(r.Actuel), Canal.Visible(r.Attendu)') -and $guiSrc3.Contains('"Règle " + Canal.Visible(r.Operation) + " : " + Canal.Visible(r.Regle)') -and $guiSrc3.Contains('Canal.Visible(e.Programme)') -and $guiSrc3.Contains('VueParefeuFluent.DetailVerdict(exp),') -and $fluentSrc.Contains('string.Join(" ; ", (x.Raisons ?? new List<string>()).Select(Canal.Visible)) : Constat(x);'))
    # Démarrage auto, Extensions, Vie privée (U6a) : filtres d'aujourd'hui, résumés honnêtes, textes neutralisés
    $vdm = & $t 'VueDemarrageFluent'; $edT = & $t 'EntreeDemarrage'
    $lde = New-Object "Collections.Generic.List[$($edT.FullName)]"
    $lde.Add((& $nouv $edT @{ Cle = 'a'; Categorie = 'Run'; Nom = 'zz'; Commande = 'c'; Cible = 'C:\a.exe'; Signataire = 'Microsoft Windows'; Remarque = ''; Depuis = 'x' }))
    $lde.Add((& $nouv $edT @{ Cle = 'b'; Categorie = 'Run'; Nom = 'piège' + [char]0x202E; Commande = "cmd /c`r`ncalc"; Cible = 'C:\b.exe'; Signataire = ''; Remarque = 'nouvelle'; Depuis = 'x' }))
    $lde.Add((& $nouv $edT @{ Cle = 'c'; Categorie = 'Tâche'; Nom = 'aa'; Commande = 'c'; Cible = 'C:\c.exe'; Signataire = 'Windows (catalogue)'; Remarque = 'modifiée'; Depuis = 'x' }))
    $flt = { param($m) (@($vdm.GetMethod('Filtrer').Invoke($null, [object[]]@($lde.PSObject.BaseObject, [bool]$m)) | ForEach-Object { $_.Cle }) -join ',') }
    Cas 'Démarrage : Microsoft masqué sauf remarque (filtre d''aujourd''hui), remarques d''abord' ((& $flt $true) -eq 'b,c' -and (& $flt $false) -eq 'b,c,a') "$(& $flt $true) / $(& $flt $false)"
    $txtD = (@($vdm.GetMethod('Detail').Invoke($null, @($lde[1])) | ForEach-Object { $_.Texte }) + @([string]$vdm.GetMethod('Signataire').Invoke($null, @($lde[1])))) -join '|'
    Cas 'Démarrage : nom et commande neutralisés, commande en chasse fixe, non signé dit' (-not ($txtD -match "[\u202E\r\n]") -and $txtD.Contains('non signé') -and (@($vdm.GetMethod('Detail').Invoke($null, @($lde[1])))[1]).Chasse) $txtD
    $copieD = [string]$vdm.GetMethod('Copie').Invoke($null, @($lde[1]))
    Cas 'Démarrage : copie des colonnes d''aujourd''hui, valeur d''origine échappée' ($copieD -ceq ("Run`tpiège\u202E`tcmd /c\r\ncalc`tNON SIGNÉ`tnouvelle`tx")) $copieD
    Cas 'Démarrage : avant lecture « Lecture en cours… », illisible sans liste rien de conclu, décompte des remarques' (([string]$vdm.GetMethod('Resume').Invoke($null, [object[]]@($lde.PSObject.BaseObject, 2, $false, $false))) -eq 'Lecture en cours…' -and ([string]$vdm.GetMethod('Resume').Invoke($null, [object[]]@($lde.PSObject.BaseObject, 2, $true, $false))).Contains('3 entrée(s) de démarrage, dont 2 nouvelle(s)'))
    $vex = & $t 'VueExtensionsFluent'; $xT = & $t 'Extension'
    $lx = New-Object "Collections.Generic.List[$($xT.FullName)]"
    $lx.Add((& $nouv $xT @{ Navigateur = 'Edge'; Id = 'i1'; Nom = 'ok'; Version = '1'; Permissions = 'storage'; Dangereuse = $false; Depuis = 'x' }))
    $lx.Add((& $nouv $xT @{ Navigateur = 'Chrome'; Id = 'i2'; Nom = 'espion' + [char]0x200B; Version = "2`r`n"; Permissions = '<all_urls>, cookies'; Dangereuse = $true; Depuis = 'x' }))
    $trx = @($vex.GetMethod('Trier').Invoke($null, [object[]](, $lx.PSObject.BaseObject)))
    $txtX = (@($vex.GetMethod('Detail').Invoke($null, @($lx[1])) | ForEach-Object { $_.Texte })) -join '|'
    Cas 'Extensions : permissions sensibles d''abord, détail neutralisé, décompte dit' ($trx[0].Id -eq 'i2' -and -not ($txtX -match "[\u200B\r\n]") -and ([string]$vex.GetMethod('Resume').Invoke($null, [object[]]@($lx.PSObject.BaseObject, $true, $false))).Contains('2 extension(s), dont 1 avec des permissions sensibles')) $txtX
    $vv = & $t 'VueVieFluent'; $upT = & $t 'UsagePeripherique'; $odT = & $t 'OutilDistant'; $ecT = & $t 'Ecoute'
    $lu2 = New-Object "Collections.Generic.List[$($upT.FullName)]"
    $lu2.Add((& $nouv $upT @{ Peripherique = 'Caméra'; Programme = 'Zoom'; Chemin = 'C:\z.exe'; DernierDebut = '2026-11-10 09:00'; DerniereFin = '2026-11-10 09:30'; EnCours = $false }))
    $lu2.Add((& $nouv $upT @{ Peripherique = 'Caméra'; Programme = 'zoom'; Chemin = 'C:\z.exe'; DernierDebut = '2026-11-10 10:00'; DerniereFin = ''; EnCours = $true }))
    $lu2.Add((& $nouv $upT @{ Peripherique = 'Micro'; Programme = 'esp' + [char]0x202E; Chemin = 'C:\e.exe'; DernierDebut = '2026-11-09'; DerniereFin = '2026-11-09'; EnCours = $false }))
    $lo = New-Object "Collections.Generic.List[$($odT.FullName)]"; $lo.Add((& $nouv $odT @{ Nom = 'AnyDesk'; Pid = 77; Chemin = 'C:\ad.exe'; Signataire = 's'; Depuis = '10:00' }))
    $le = New-Object "Collections.Generic.List[$($ecT.FullName)]"; $le.Add((& $nouv $ecT @{ Programme = 'srv' + [char]0x202E; Chemin = 'C:\s.exe'; Pid = 9; Adresse = '0.0.0.0'; Port = 8080; Signataire = '-'; Depuis = '09:00' }))
    $etV = & $nouv (& $t 'Etat') @{ Peripheriques = $lu2; OutilsDistants = $lo; Ecoutes = $le; BureauADistance = $true; MisAJour = '2026-11-10 10:05' }
    $us = @($vv.GetMethod('Usages').Invoke($null, @($etV)))
    Cas 'Vie privée : une ligne par programme et périphérique, l''usage en cours d''abord (comme aujourd''hui)' ($us.Count -eq 2 -and $us[0].EnCours) "$($us.Count)"
    $l0v = @($vv.GetMethod('Lignes').Invoke($null, [object[]]@($etV, 0))); $l1v = @($vv.GetMethod('Lignes').Invoke($null, [object[]]@($etV, 1))); $l2v = @($vv.GetMethod('Lignes').Invoke($null, [object[]]@($etV, 2)))
    $txtV = (@($l0v + $l1v + $l2v | ForEach-Object { $_.Titre; $_.Sous; $_.Detail | ForEach-Object { $_.Texte } })) -join '|'
    Cas 'Vie privée : caméra en cours et RDP et outil distant critiques, port non signé à surveiller, textes neutralisés' ($l0v[0].Gravite -eq 2 -and $l1v[0].Gravite -eq 2 -and $l1v[1].Gravite -eq 2 -and $l2v[0].Gravite -eq 1 -and -not ($txtV -match "\u202E") -and $l2v[0].Chemin -eq 'C:\s.exe') $txtV
    $rv = [string]$vv.GetMethod('Resume').Invoke($null, [object[]]@($etV, $true, $false, $null))
    Cas 'Vie privée : résumé en chiffres, avant lecture rien de conclu' ($rv.StartsWith('Caméra ou micro utilisés en ce moment : 1. Bureau à distance : ACTIVÉ. Outils de prise en main en cours : 1. Ports ouverts en attente de connexions entrantes : 1.') -and ([string]$vv.GetMethod('Resume').Invoke($null, [object[]]@($null, $false, $false, $null))) -eq 'Lecture en cours…') $rv
    $guiSrc4 = [IO.File]::ReadAllText("$src\Gui.cs")
    Cas 'Démarrage : seule la quarantaine part de la coquille pour une entrée de démarrage ; chemin neutralisé dans la question (S145-01)' ($guiSrc4.Contains('else if (element is EntreeDemarrage && action == "quarantaine") AgirSur(element, action);') -and $guiSrc4.Contains('en quarantaine ?") + "\n\n" + Canal.Visible(chemin) },') -and $guiSrc4.Contains('(entrant et sortant) ?") + "\n\n" + Canal.Visible(chemin) }'))
    Cas 'Démarrage, Vie privée et Extensions d''aujourd''hui : cellules et info-bulles neutralisées' ($guiSrc4.Contains('Canal.Visible(e.Nom), Canal.Visible(e.Commande)') -and $guiSrc4.Contains('ToolTipText = Canal.Visible(e.Cible)') -and $guiSrc4.Contains('Canal.Visible(u.Programme), Canal.Visible(u.Chemin)') -and $guiSrc4.Contains('Canal.Visible(o.Nom) + "  ● EN COURS"') -and $guiSrc4.Contains('Canal.Visible(e.Programme), Canal.Visible(e.Adresse)') -and $guiSrc4.Contains('Canal.Visible(e.Navigateur), Canal.Visible(e.Nom), Canal.Visible(e.Version), Canal.Visible(e.Permissions)'))
    # Réseau local (U6b) : leurre et DHCP pirate dits, noms annoncés neutralisés, lecture seule
    $vrl = & $t 'VueReseauLocalFluent'; $erT = & $t 'EtatReseau'; $apT = & $t 'Appareil'; $dhT = & $t 'ServeurDhcp'; $rpT = & $t 'Repondeur'; $ruT = & $t 'RedirectionUpnp'
    $la2 = New-Object "Collections.Generic.List[$($apT.FullName)]"
    $la2.Add((& $nouv $apT @{ Ip = '192.168.1.20'; Mac = 'aa'; Passerelle = $false })); $la2.Add((& $nouv $apT @{ Ip = '192.168.1.3'; Mac = 'bb'; Passerelle = $false })); $la2.Add((& $nouv $apT @{ Ip = '192.168.1.254'; Mac = 'cc'; Passerelle = $true }))
    $ld2 = New-Object "Collections.Generic.List[$($dhT.FullName)]"; $ld2.Add((& $nouv $dhT @{ Ip = '192.168.1.66'; Legitime = $false; Vu = 'x' }))
    $nomsR = New-Object 'Collections.Generic.List[string]'; foreach ($n in 'wpad', ('a' + [char]0x202E), "b`r`nc") { $nomsR.Add($n) }
    $lr2 = New-Object "Collections.Generic.List[$($rpT.FullName)]"; $lr2.Add((& $nouv $rpT @{ Ip = '192.168.1.50'; Protocole = 'LLMNR'; Noms = $nomsR; Derniere = 'x' }))
    $lu3 = New-Object "Collections.Generic.List[$($ruT.FullName)]"; $lu3.Add((& $nouv $ruT @{ PortExterne = 3389; Protocole = 'TCP'; Client = '192.168.1.10'; PortInterne = 3389; Description = 'rdp' + [char]0x200B; Active = $true }))
    $er = & $nouv $erT @{ Interface = '192.168.1.10'; Masque = '255.255.255.0'; Passerelle = '192.168.1.254'; MacPasserelle = 'cc'; DhcpInterface = '192.168.1.254'; Appareils = $la2; ServeursDhcp = $ld2; Repondeurs = $lr2; Redirections = $lu3; DernierLeurre = '10:00'; ResultatLeurre = 'RÉPONSE de 192.168.1.50' + [char]0x202E }
    $app = @($vrl.GetMethod('Lignes').Invoke($null, [object[]]@($er, 0)))
    Cas 'Réseau local : passerelle d''abord, puis appareils dans l''ordre des adresses' ((@($app | ForEach-Object { $_.Titre }) -join ',') -eq '192.168.1.254,192.168.1.3,192.168.1.20') (@($app | ForEach-Object { $_.Titre }) -join ',')
    $rrl = [string]$vrl.GetMethod('Resume').Invoke($null, [object[]]@($er, $true, $false))
    Cas 'Réseau local : leurre répondu et DHCP pirate critiques, résumé neutralisé' ($vrl.GetMethod('Gravite').Invoke($null, @($er)) -eq 2 -and $rrl.Contains('1 serveur(s) DHCP pirate(s)') -and -not ($rrl -match "\u202E")) $rrl
    $rep2 = @($vrl.GetMethod('Lignes').Invoke($null, [object[]]@($er, 3))); $red2 = @($vrl.GetMethod('Lignes').Invoke($null, [object[]]@($er, 2)))
    $txtRl = (@($rep2 + $red2 | ForEach-Object { $_.Titre; $_.Sous; $_.Detail | ForEach-Object { $_.Texte } })) -join '|'
    Cas 'Réseau local : noms annoncés et description UPnP neutralisés (une ligne par nom) ; 3 noms LLMNR et redirection vers ce PC à surveiller' (-not ($txtRl -match "[\u202E\u200B\r]") -and $rep2[0].Gravite -eq 1 -and $red2[0].Gravite -eq 1 -and $red2[0].Titre.StartsWith('VERS CE PC') -and @($rep2[0].Detail[0].Texte.Split("`n")).Count -eq 3) $txtRl
    Cas 'Réseau local : avant lecture « Lecture en cours… », sans fichier pas encore de données, illisible rien de conclu' (([string]$vrl.GetMethod('Resume').Invoke($null, [object[]]@($null, $false, $false))) -eq 'Lecture en cours…' -and ([string]$vrl.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $false))).StartsWith('Pas encore de données') -and ([string]$vrl.GetMethod('Resume').Invoke($null, [object[]]@($null, $true, $true))).Contains('rien n''est conclu'))
    $reseauSrc2 = [IO.File]::ReadAllText("$src\Reseau.cs")
    Cas 'Réseau local d''aujourd''hui : résumé neutralisé' ($reseauSrc2.Contains('Canal.Visible(r.Interface), Canal.Visible(r.Masque)') -and $reseauSrc2.Contains('Canal.Visible(r.DernierLeurre), Canal.Visible(r.ResultatLeurre)') -and $reseauSrc2.Contains('" — " + Canal.Visible(r.Upnp)'))
    # Questions des boutons d'aujourd'hui traduites (relecture de #143, constat 5) : chaque clé a son anglais
    $guiSrc5 = [IO.File]::ReadAllText("$src\Gui.cs")
    $cles = @([regex]::Matches(($guiSrc5.Substring($guiSrc5.IndexOf('public static class ActionsProtection'), $guiSrc5.IndexOf('public static class PidAlerte') - $guiSrc5.IndexOf('public static class ActionsProtection')) + $guiSrc5.Substring($guiSrc5.IndexOf('        void AgirSur(object tag, string action)'), 4000) + $guiSrc5.Substring($guiSrc5.IndexOf('        void Bloquer(string processus'), 1500)), 'L\.T\("((?:[^"\\]|\\.)*)"\)') | ForEach-Object { [regex]::Unescape($_.Groups[1].Value) })
    $langue.GetField('En').SetValue($null, $true)
    $manquantes = @($cles | Where-Object { [string]$langue.GetMethod('T').Invoke($null, @([string]$_)) -ceq $_ })
    $qBaseline = @('QuestionRecommande', 'QuestionRenforce', 'QuestionAnnulerRegles', 'QuestionToutAnnuler') | ForEach-Object { [string]((& $t 'ActionsProtection').GetField($_).GetValue($null)) } | Where-Object { [string]$langue.GetMethod('T').Invoke($null, @([string]$_)) -ceq $_ }
    $langue.GetField('En').SetValue($null, $false)
    Cas 'Questions des boutons d''aujourd''hui : chaque texte a sa traduction anglaise (AgirSur, Bloquer, protection, baseline)' ($cles.Count -ge 15 -and $manquantes.Count -eq 0 -and @($qBaseline).Count -eq 0) "$($cles.Count) clés ; manquantes : $($manquantes -join ' | ') $(@($qBaseline) -join ' | ')"
    Cas 'Bloquer : nom DNS, adresse et programme neutralisés dans la question et le titre' ($guiSrc5.Contains('Canal.Visible(nomDns))') -and $guiSrc5.Contains('"deR4Tizer : " + Canal.Visible(processus)'))
    # Réglages (U6c) : actions partagées, CSV sans formule, saisies bornées, configuration illisible jamais écrasée
    $ar = & $t 'ActionsReglages'
    $csvF = { param($v) [string]$ar.GetMethod('ChampCsv').Invoke($null, @($v)) }
    Cas 'Réglages : export CSV, une valeur qui commence par = + - @ ou tabulation est préfixée d''une apostrophe ; guillemets doublés' ((& $csvF '=cmd|calc') -ceq '"''=cmd|calc"' -and (& $csvF '+1') -ceq '"''+1"' -and (& $csvF '-x') -ceq '"''-x"' -and (& $csvF '@a') -ceq '"''@a"' -and (& $csvF "`tx") -ceq ('"''' + "`tx" + '"') -and (& $csvF 'a"b') -ceq '"a""b"' -and (& $csvF 'normal') -ceq '"normal"' -and (& $csvF $null) -ceq '""') (& $csvF '=cmd|calc')
    Cas 'Réglages : formule précédée d''espaces ou d''un caractère invisible protégée aussi (S147-01)' ((& $csvF '  =1+1') -ceq '"''  =1+1"' -and (& $csvF ([string][char]0x200B + '=x')) -ceq ('"''' + [char]0x200B + '=x"') -and (& $csvF ' a') -ceq '" a"')
    Cas 'Réglages : adresse ntfy masquée dans les deux interfaces (S147-02)' ($fluentSrc.Contains('readonly PasswordBox ntfyUrl = Secret(360)') -and ([IO.File]::ReadAllText("$src\Reglages.cs")).Contains('readonly TextBox txtNtfyUrl = Secret(360)'))
    $alT = & $t 'Alerte'; $lal = New-Object "Collections.Generic.List[$($alT.FullName)]"; $lal.Add((& $nouv $alT @{ Heure = 'h'; Niveau = 'Critique'; Processus = '=HYPERLINK("x")'; Chemin = 'C:\x' }))
    $csvT = [string]$ar.GetMethod('Csv').Invoke($null, [object[]](, $lal.PSObject.BaseObject))
    Cas 'Réglages : fichier CSV des alertes, en-tête d''aujourd''hui, nom de programme piégé neutralisé pour le tableur' ($csvT.StartsWith('Heure;Niveau;Score;Programme;Destination;Port;Raisons;MITRE;Chemin;PID') -and $csvT.Contains('"''=HYPERLINK(""x"")"')) $csvT
    $pi = { param($a, $b) $x = 0; $y = 0; $args2 = [object[]]@([string]$a, [string]$b, $x, $y); [string]$ar.GetMethod('PortsInvalides').Invoke($null, $args2) }
    Cas 'Réglages : ports bornés comme aujourd''hui (syslog 1 à 65535, API 1024 à 65535)' ([string]::IsNullOrEmpty((& $pi '514' '8642')) -and (& $pi '0' '8642') -ne '' -and (& $pi '514' '80') -ne '' -and (& $pi 'abc' '8642') -ne '' -and [string]::IsNullOrEmpty((& $pi '65535' '1024')))
    $ni = { param($a, $b) [string]$ar.GetMethod('NotificationsInvalides').Invoke($null, [object[]]@([string]$a, [string]$b, 0, 0)) }
    Cas 'Réglages : messages par heure 1 à 1000, port SMTP 1 à 65535' ([string]::IsNullOrEmpty((& $ni '10' '465')) -and (& $ni '0' '465') -ne '' -and (& $ni '1001' '465') -ne '' -and (& $ni '10' '70000') -ne '')
    $cfgT = & $t 'Config'; $csT = & $t 'ConfigSyslog'; $caT = & $t 'ConfigApi'
    $compose = $ar.GetMethod('Composer')
    $cz = $compose.Invoke($null, [object[]]@((& $nouv $cfgT @{ Ips = $true; Langue = 'en' }), [Activator]::CreateInstance($csT), [Activator]::CreateInstance($caT)))
    $czFr = $compose.Invoke($null, [object[]]@((& $nouv $cfgT @{ Ips = $true }), [Activator]::CreateInstance($csT), [Activator]::CreateInstance($caT)))
    # Langue lue renvoyée telle quelle : elle se règle par utilisateur, sans commande (constat T-17)
    Cas 'Réglages : config.json illisible, rien à enregistrer ; lue, les autres réglages et la langue lue sont gardés (S139-02 étendu, T-17)' ($null -eq $compose.Invoke($null, [object[]]@($null, [Activator]::CreateInstance($csT), [Activator]::CreateInstance($caT))) -and $cz.Langue -eq 'en' -and $czFr.Langue -eq 'fr' -and $cz.Ips)
    $emT = & $t 'EtatMaj'; $enT2 = & $t 'EtatNotifications'; $lcT = & $t 'Lecteur'
    $llc = New-Object "Collections.Generic.List[$($lcT.FullName)]"; $llc.Add((& $nouv $lcT @{ Sid = 'S-1'; Nom = 'PC\eve' + [char]0x202E }))
    $txtRg = ([string]$ar.GetMethod('TexteMaj').Invoke($null, @((& $nouv $emT @{ VerifieLe = 'h'; Statut = "ok`r`n" + [char]0x202E; CleEpinglee = $true })))) + '|' + ([string]$ar.GetMethod('TexteNotifications').Invoke($null, @((& $nouv $enT2 @{ DerniereErreur = '550 ' + [char]0x202E + "`r`nX"; Envoyes = [long]1 })))) + '|' + ([string]$ar.GetMethod('TexteLecteurs').Invoke($null, [object[]](, $llc.PSObject.BaseObject)))
    Cas 'Réglages : statut de mise à jour, erreur d''envoi (réponse d''un serveur) et noms de comptes neutralisés' (-not ($txtRg -match "[\u202E\r\n]") -and $txtRg.Contains('dernière erreur : 550')) $txtRg
    $reglagesSrc = [IO.File]::ReadAllText("$src\Reglages.cs")
    Cas 'Réglages : mêmes commandes dans les deux interfaces, opérations d''apprentissage et de notifications en liste fermée' ($reglagesSrc.Contains('if (Array.IndexOf(OperationsApprentissage, operation) < 0) return null;') -and $reglagesSrc.Contains('if ((action != "notifications" && action != "testerNotifications") || c == null) return null;') -and -not $reglagesSrc.Contains('Commun.Lire<Config>("config.json") ?? new Config()') -and ([regex]::Matches($reglagesSrc, 'Canal\.Executer\(')).Count -eq 1 -and ([regex]::Matches($reglagesSrc, '\bEnvoyer\(')).Count -eq 10 -and ($reglagesSrc -replace "`r`n", "`n").Contains("            if (test != null) { test(c); return; }`n            Canal.Executer(c);") -and -not $fluentSrc.Contains('Canal.Executer('))
    Cas 'Réglages : aucune action avant la première lecture (des champs vides ne partent jamais)' ($fluentSrc.Contains('(s, e) => { if (!rempli) return; if (action()) Charger(); }') -and $fluentSrc.Contains('rempli = true;'))
    # Page Réglages refaite (constat T-15, maquettes validées le 2026-11-23) : sections, une carte par bloc, secrets jamais
    # réaffichés, envois inchangés (mêmes commandes, mêmes champs, mêmes validations), erreurs sous le champ
    $vr = & $t 'VueReglagesFluent'; $prT = & $t 'PageReglagesFluent'; $eaT = & $t 'EtatApprentissage'; $cnT = & $t 'ConfigNotifications'
    $ipT = [Reflection.BindingFlags]'Instance,Public,NonPublic'
    $blocPr = ($fluentSrc -replace "`r`n", "`n"); $iPr = $blocPr.IndexOf('    class PageReglagesFluent'); $blocPr = if ($iPr -ge 0) { $blocPr.Substring($iPr, $blocPr.IndexOf('    // Décisions pures de « Premiers réglages »') - $iPr) } else { '' }
    $appels = @{}; foreach ($m in [regex]::Matches($blocPr, 'ActionsReglages\.(\w+)')) { $appels[$m.Groups[1].Value] = 1 + [int]$appels[$m.Groups[1].Value] }
    $envois = (@('AfficherJeton', 'Apprentissage', 'AutoriserLecteur', 'ChoisirLangue', 'Enregistrer', 'MajConfig', 'MajVerifier', 'Notifications', 'NouveauJeton', 'TesterSyslog') | ForEach-Object { "$_=$($appels[$_])" }) -join ','
    $ops = (@([regex]::Matches($blocPr, 'ActionsReglages\.Apprentissage\("([^"]+)"\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object)) -join ','
    Cas 'Réglages (T-15) : mêmes envois qu''avant, un appel par action (jeton, apprentissage en quatre opérations, lecteur, langue, réglages, mise à jour, notifications, test syslog), rien d''autre' ($envois -eq 'AfficherJeton=1,Apprentissage=4,AutoriserLecteur=1,ChoisirLangue=1,Enregistrer=1,MajConfig=1,MajVerifier=1,Notifications=1,NouveauJeton=1,TesterSyslog=1' -and $ops -eq 'oublier,oublier-perimees,recommencer,terminer' -and -not $blocPr.Contains('Canal.Executer(') -and -not $blocPr.Contains('new Commande') -and -not ($blocPr -match 'WriteAllText|File\.Write|EcrireReglage')) "$envois | $ops"
    Cas 'Réglages (T-15) : les deux « Enregistrer » (syslog, API) appellent la même méthode, qui relit config.json et envoie langue gardée, syslog et API ensemble' (([regex]::Matches($blocPr, 'BoutonValide\("Enregistrer", true, Enregistrer\)')).Count -eq 2 -and $blocPr.Contains('ActionsReglages.Enregistrer(ActionsReglages.Composer(illisible ? null : lue, s.Item1, s.Item2));') -and $blocPr.Contains('"« Enregistrer » envoie ensemble le syslog et l''API d''export'))
    Cas 'Réglages (T-15) : secrets jamais relus ni réaffichés (seule affectation : vide), indice d''après notifications.json' (([regex]::Matches($blocPr, '\.Password\s*=\s*""')).Count -eq 4 -and ([regex]::Matches($blocPr, '\.Password\s*=')).Count -eq 4 -and $blocPr.Contains('indiceNtfyUrl.Text = Enregistre(en == null ? (bool?)null : en.NtfyConfigure);'))
    Cas 'Réglages (T-15) : secrets passés dans l''ordre de la commande (adresse ntfy, jeton ntfy, webhook Teams, mot de passe SMTP), par l''envoi réel' ($blocPr.Contains('ActionsReglages.Notifications(action, c, ntfyUrl.Password, ntfyJeton.Password, teamsUrl.Password, smtpMdp.Password);') -and ([regex]::Matches($blocPr, 'ActionsReglages\.Notifications\(')).Count -eq 1)
    Cas 'Réglages (T-15) : compteur des exceptions périmées lu dans etat.json' ($blocPr.Contains('var etat = Commun.Lire<Etat>("etat.json");') -and $blocPr.Contains('exceptions.Text = VueReglagesFluent.TexteExceptions(app, etat);'))
    if (-not $vr -or -not $prT.GetMethod('Afficher', $ipT)) { Cas 'Réglages (T-15) : décisions pures et navigation des sections présentes' $false 'VueReglagesFluent ou Afficher absent' }
    else {
        foreach ($code in 'fr', 'en') {
            $langue.GetField('En').SetValue($null, $code -eq 'en')
            $noms = @(0..6 | ForEach-Object { [string]$vr.GetMethod('Nom').Invoke($null, @([int]$_)) })
            $attendu = if ($code -eq 'en') { 'Language|Learning|Alert forwarding|Syslog|Export API|Updates|Accounts and data' } else { "Langue|Apprentissage|Remontée des alertes|Syslog|API d'export|Mises à jour|Comptes et données" }
            Cas "Réglages (T-15) $code : sept sections dans l'ordre des maquettes, premiers réglages dans « Langue »" (($noms -join '|') -eq $attendu) ($noms -join '|')
            $pg = [Activator]::CreateInstance($prT, $ipT, $null, [object[]]@(), $null)
            $panneaux = $prT.GetField('panneaux', $ipT).GetValue($pg); $entreesNav = $prT.GetField('entrees', $ipT).GetValue($pg)
            $uneSeule = $true
            foreach ($i in 0..6) {
                $prT.GetMethod('Afficher', $ipT).Invoke($pg, @([int]$i))
                $vis = @($panneaux | Where-Object { $_.Visibility -eq 'Visible' }).Count; $ouv = @($entreesNav | Where-Object { [string]$_.Tag -eq 'ouverte' }).Count
                if ($vis -ne 1 -or $ouv -ne 1 -or $panneaux[$i].Visibility -ne 'Visible' -or $prT.GetField('titreSection', $ipT).GetValue($pg).Text -ne $noms[$i]) { $uneSeule = $false }
            }
            Cas "Réglages (T-15) $code : une section affichée à la fois, son entrée seule ouverte, titre de la section" $uneSeule
            # Une carte par bloc : chaque section ne contient que des cartes et des bandeaux (Border), en nombre attendu
            $compte = @($panneaux | ForEach-Object { $p = $_; if (@($p.Children | Where-Object { $_ -isnot [Windows.Controls.Border] }).Count) { 'x' } else { $p.Children.Count } }) -join ','
            Cas "Réglages (T-15) $code : une carte par bloc (langue 2, apprentissage bandeau + 2, remontée bandeau + règles + 3 canaux + envoi, syslog 1, API 2, mises à jour bandeau + 1, comptes 2)" ($compte -eq '2,3,6,1,2,2,2') $compte
            # Boutons : au plus un principal (bordure accent) par carte ; destructifs en rouge : Recommencer, exceptions, nouveau jeton
            $tous = New-Object Collections.Generic.List[object]
            $parcourir = { param($o) foreach ($e in [Windows.LogicalTreeHelper]::GetChildren($o)) { if ($e -is [Windows.DependencyObject]) { $tous.Add($e); & $parcourir $e } } }
            $principaux = @(); $rouges = @()
            foreach ($p in $panneaux) { foreach ($carte in $p.Children) {
                $tous.Clear(); & $parcourir $carte
                # Boutons de choix (ChoixFluent : niveau, protocole…) à part : leur bordure accent marque la valeur choisie
                $bt = @($tous | Where-Object { $_ -is [Windows.Controls.Button] -and -not (& $t 'ChoixFluent').IsInstanceOfType($_.Parent) })
                $principaux += @($bt | Where-Object { $_.BorderBrush.Color -eq $jetons.GetField('Accent').GetValue($null) }).Count
                $rouges += @($bt | Where-Object { $_.BorderBrush.Color -eq $jetons.GetField('Danger').GetValue($null) -and $_.Foreground.Color -eq $jetons.GetField('Danger').GetValue($null) } | ForEach-Object { [string]$_.Content })
            } }
            $attRouges = if ($code -eq 'en') { 'Restart (7 days)|Clear exceptions from a previous version|Delete exceptions|New token' } else { 'Recommencer (7 jours)|Effacer les exceptions d''une version précédente|Supprimer les exceptions|Nouveau jeton' }
            Cas "Réglages (T-15) $code : un bouton principal au plus par carte ; actions destructives à part, en rouge" (@($principaux | Where-Object { $_ -gt 1 }).Count -eq 0 -and ($rouges -join '|') -eq $attRouges) "$($principaux -join ',') | $($rouges -join '|')"

            # Remplissage avec des données fictives : secrets jamais réaffichés, indice « enregistré / non renseigné »
            $cfgR = [Activator]::CreateInstance($cfgT)
            $cfgR.Syslog = & $nouv $csT @{ Actif = $true; Hote = 'siem.example.lan'; Port = 514; Protocole = 'TCP'; Format = 'CEF'; NiveauMin = 'Alerte' }
            $cfgR.Api = & $nouv $caT @{ Actif = $true; Port = 8642; Reseau = $true; Adresses = '192.168.1.20' }
            $cfgR.Notifications = & $nouv $cnT @{ NiveauMin = 'Critique'; MaxParHeure = 10; Ntfy = $true; Smtp = $true; SmtpServeur = 'smtp.example.org'; SmtpPort = 465; SmtpSecurite = 'STARTTLS'; SmtpUtilisateur = 'alerts@example.org'; Expediteur = 'alerts@example.org'; Destinataires = 'it@example.org' }
            $enN = & $nouv $enT2 @{ NtfyConfigure = $true; TeamsConfigure = $false; SmtpMotDePasse = $true; Envoyes = [long]3 }
            $remplirR = $prT.GetMethod('Remplir', $ipT)
            $rmT = & $t 'EtatRemontee'; $etT = & $t 'Etat'
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $enN, $null, $null, $null))
            $pw = { param($n) $prT.GetField($n, $ipT).GetValue($pg) }
            (& $pw 'ntfyUrl').Password = 'tape-par-erreur'; (& $pw 'smtpMdp').Password = 'x'
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $enN, $null, $null, $null))
            $vides = @('ntfyUrl', 'ntfyJeton', 'teamsUrl', 'smtpMdp' | Where-Object { (& $pw $_).Password -ne '' }).Count
            $ind = @('indiceNtfyUrl', 'indiceTeamsUrl', 'indiceSmtpMdp', 'indiceNtfyJeton' | ForEach-Object { (& $pw $_).Text }) -join '|'
            $attInd = if ($code -eq 'en') { 'Saved|Not set|Saved|Never shown again' } else { 'Enregistré|Non renseigné|Enregistré|Jamais réaffiché' }
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $null, $null, $null, $null))
            $inconnu = (& $pw 'indiceNtfyUrl').Text
            Cas "Réglages (T-15) $code : secrets vidés à chaque lecture, jamais réaffichés ; le champ vide dit « enregistré » ou « non renseigné » (notifications.json), « inconnu » sans lui, rien d'affirmé pour le jeton" ($vides -eq 0 -and $ind -eq $attInd -and $inconnu -eq $(if ($code -eq 'en') { 'Unknown' } else { 'État inconnu' })) "$vides | $ind | $inconnu"

            # Envois inchangés : syslog et API saisis (mêmes champs, mêmes Trim), notifications (même commande, mêmes champs)
            (& $pw 'hote').Text = '  siem.example.lan '; (& $pw 'adresses').Text = ' 192.168.1.20 '; (& $pw 'portSyslog').Text = ' 6514 '
            $sx = $prT.GetMethod('Saisis', $ipT).Invoke($pg, @())
            # JSON comparé sans l'ordre des clés (l'ordre de sérialisation des propriétés n'est pas garanti)
            Add-Type -AssemblyName System.Web.Extensions
            $canon = { param($j) $tri = { param($o) if ($o -is [Collections.IDictionary]) { '{' + ((@($o.Keys) | Sort-Object | ForEach-Object { "$_=" + (& $tri $o[$_]) }) -join ',') + '}' } else { [string]$o } }; & $tri ((New-Object Web.Script.Serialization.JavaScriptSerializer).DeserializeObject($j)) }
            $jsS = [string](& $t 'Commun').GetMethod('Json').Invoke($null, @()).Serialize($sx.Item1); $jsA = [string](& $t 'Commun').GetMethod('Json').Invoke($null, @()).Serialize($sx.Item2)
            Cas "Réglages (T-15) $code : syslog et API saisis comme avant (champs, Trim, ports convertis)" ((& $canon $jsS) -eq (& $canon '{"Actif":true,"Hote":"siem.example.lan","Port":6514,"Protocole":"TCP","Format":"CEF","NiveauMin":"Alerte"}') -and (& $canon $jsA) -eq (& $canon '{"Actif":true,"Port":8642,"Reseau":true,"Adresses":"192.168.1.20"}')) "$jsS $jsA"
            (& $pw 'ntfyUrl').Password = ' https://ntfy.example.org/sujet '; (& $pw 'destinataires').Text = ' it@example.org '
            $cn = $prT.GetMethod('SaisieNotifications', $ipT).Invoke($pg, @())
            $cmdN = $ar.GetMethod('CommandeNotifications').Invoke($null, [object[]]@('notifications', $cn, (& $pw 'ntfyUrl').Password, (& $pw 'ntfyJeton').Password, (& $pw 'teamsUrl').Password, (& $pw 'smtpMdp').Password))
            Cas "Réglages (T-15) $code : notifications saisies comme avant (champs, Trim, secrets tels quels jusqu'à CommandeNotifications), même commande" ($cmdN.Action -eq 'notifications' -and (& $canon $cmdN.Valeur) -eq (& $canon '{"Config":{"NiveauMin":"Critique","MaxParHeure":10,"Ntfy":true,"Teams":false,"Smtp":true,"SmtpServeur":"smtp.example.org","SmtpPort":465,"SmtpSecurite":"STARTTLS","SmtpUtilisateur":"alerts@example.org","Expediteur":"alerts@example.org","Destinataires":"it@example.org"},"NtfyUrl":"https://ntfy.example.org/sujet","NtfyJeton":"","TeamsUrl":"","SmtpMotDePasse":""}')) "$($cmdN.Valeur)"
            # Erreurs de saisie : même validation (rien n'est rendu), dite sous le champ et sous les boutons des deux cartes
            (& $pw 'portSyslog').Text = '70000'; (& $pw 'portApi').Text = '8642'
            $sNul = $prT.GetMethod('Saisis', $ipT).Invoke($pg, @())
            $pi2 = [string]$ar.GetMethod('PortsInvalides').Invoke($null, [object[]]@('70000', '8642', 0, 0))
            $okErr = $null -eq $sNul -and (& $pw 'errPortSyslog').Visibility -eq 'Visible' -and (& $pw 'errPortApi').Visibility -ne 'Visible' -and (& $pw 'errSyslog').Text -eq $pi2 -and (& $pw 'errApi').Text.StartsWith($pi2) -and (& $pw 'errApi').Text.Length -gt $pi2.Length
            (& $pw 'portSyslog').Text = '514'; (& $pw 'maxHeure').Text = '0'
            $nNul = $prT.GetMethod('SaisieNotifications', $ipT).Invoke($pg, @())
            $okErr = $okErr -and $null -eq $nNul -and (& $pw 'errMaxHeure').Visibility -eq 'Visible' -and (& $pw 'errSmtpPort').Visibility -ne 'Visible' -and (& $pw 'errNotif').Text -eq [string]$ar.GetMethod('NotificationsInvalides').Invoke($null, [object[]]@('0', '465', 0, 0))
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $enN, $null, $null, $null))
            Cas "Réglages (T-15) $code : saisie invalide, rien n'est rendu à envoyer ; erreur sous le champ fautif seul, message de la validation d'aujourd'hui sous les boutons (et section du champ dite dans l'autre carte) ; effacée à la lecture suivante" ($okErr -and (& $pw 'errPortSyslog').Visibility -ne 'Visible' -and (& $pw 'errNotif').Visibility -ne 'Visible') "$okErr $((& $pw 'errApi').Text)"
            # Clic réel sur les boutons (prérelecture de #305, D1) : saisie refusée, rien n'est parti, donc pas de relecture ;
            # l'erreur et la saisie fautive restent après que le Dispatcher a tourné (dossier de données vide et temporaire)
            $communT = & $t 'Commun'; $dossierAvant = $communT.GetField('Dossier').GetValue($null)
            $vide = Join-Path $travail ("donnees-vides-" + $code); New-Item -ItemType Directory -Force -Path $vide | Out-Null
            $communT.GetField('Dossier').SetValue($null, $vide)
            # Aucun envoi possible pendant ce test : point d'interception d'ActionsReglages posé (toute commande y est retenue,
            # rien ne part vers le canal ni vers le service installé) ; absent, aucun clic n'est fait
            $crochet = $ar.GetField('EnvoiDeTest', [Reflection.BindingFlags]'Static,NonPublic')
            $envoisTest = New-Object Collections.Generic.List[string]
            $garde = 'point d''interception absent : aucun clic'
            if ($crochet) { $crochet.SetValue($null, [Management.Automation.LanguagePrimitives]::ConvertTo({ param($cm) $envoisTest.Add([string]$cm.Action) }.GetNewClosure(), $crochet.FieldType)) }
            # Témoin : le crochet retient bien une commande (« majVerifier ») ; lancé seulement si la source montre que l'envoi
            # passe par le crochet avant le canal, sinon il pourrait partir vraiment
            $routage = ($reglagesSrc -replace "`r`n", "`n").Contains("            if (test != null) { test(c); return; }`n            Canal.Executer(c);")
            $temoin = 'non lancé'
            if ($crochet -and $null -ne $crochet.GetValue($null)) { try {
                if ($routage) { $ar.GetMethod('MajVerifier').Invoke($null, @()); $temoin = $envoisTest -join ','; $envoisTest.Clear() }
                $boutonDe = { param($panneau, $texte) $tous.Clear(); & $parcourir $panneau; @($tous | Where-Object { $_ -is [Windows.Controls.Button] -and [string]$_.Content -eq $texte })[0] }
                $cliquer = { param($bouton) $bouton.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
                $pomper = { $cadreD = New-Object Windows.Threading.DispatcherFrame; $minut = New-Object Windows.Threading.DispatcherTimer; $minut.Interval = [TimeSpan]::FromMilliseconds(1500); $minut.add_Tick({ $cadreD.Continue = $false; $minut.Stop() }.GetNewClosure()); $minut.Start(); [Windows.Threading.Dispatcher]::PushFrame($cadreD) }
                (& $pw 'portSyslog').Text = '70000'
                & $cliquer (& $boutonDe $panneaux[3] ([string]$langue.GetMethod('T').Invoke($null, @("Tester l'envoi"))))
                (& $pw 'maxHeure').Text = '0'
                & $cliquer (& $boutonDe $panneaux[2] ([string]$langue.GetMethod('T').Invoke($null, @('Enregistrer les notifications'))))
                (& $pw 'compte').Text = 'PC-INEXISTANT-T15\personne-fictive'
                & $cliquer (& $boutonDe $panneaux[6] ([string]$langue.GetMethod('T').Invoke($null, @('Autoriser'))))
                & $pomper
                $garde = @((& $pw 'errPortSyslog').Visibility, (& $pw 'portSyslog').Text, (& $pw 'errMaxHeure').Visibility, (& $pw 'maxHeure').Text, (& $pw 'errCompte').Visibility, (& $pw 'compte').Text, "envois=$($envoisTest.Count)") -join '|'
            } finally { $crochet.SetValue($null, $null); $communT.GetField('Dossier').SetValue($null, $dossierAvant) } }
            $communT.GetField('Dossier').SetValue($null, $dossierAvant)
            Cas "Réglages (T-15) $code : clic réel sur « Tester l'envoi », « Enregistrer les notifications » et « Autoriser » avec une saisie refusée et l'envoi intercepté : aucun envoi, pas de relecture, erreur et saisie fautive gardées après le passage du Dispatcher" ($garde -eq 'Visible|70000|Visible|0|Visible|PC-INEXISTANT-T15\personne-fictive|envois=0' -and $temoin -eq 'majVerifier' -and $crochet -and $null -eq $crochet.GetValue($null)) "$garde | témoin : $temoin"
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $enN, $null, $null, $null))
            # Canal e-mail éteint, port SMTP invalide : champs dépliés pour le corriger (N5)
            $smtpB = & $pw 'smtp'; $smtpB.IsChecked = $false; (& $pw 'smtpPort').Text = '70000'
            $null = $prT.GetMethod('SaisieNotifications', $ipT).Invoke($pg, @())
            Cas "Réglages (T-15) $code : canal e-mail éteint et port SMTP invalide, champs de la carte dépliés et message qui le dit" ($null -ne $prT.GetField('champsSmtp', $ipT) -and (& $pw 'champsSmtp').Visibility -eq 'Visible' -and (& $pw 'errSmtpPort').Visibility -eq 'Visible') "$((& $pw 'errNotif').Text)"
            $remplirR.Invoke($pg, [object[]]@($cfgR, $false, $null, $null, $enN, $null, $null, $null))
        }
        $langue.GetField('En').SetValue($null, $false)
        # États de la navigation et bandeaux (décisions pures)
        $maint = [datetime]'2026-11-24 12:00:00'
        $appT = & $nouv $eaT @{ Debut = '2026-11-22 05:00:00'; Fin = '2026-11-29 05:00:00' }
        $etS = { param($i, $c, $il, $a, $m, $r) $x = $vr.GetMethod('EtatSection').Invoke($null, [object[]]@([int]$i, $c, [bool]$il, $a, $m, $r, $null, $maint)); "$($x.Texte)~$($x.Gravite)" }
        $cAucun = [Activator]::CreateInstance($cfgT)
        $mj = { param($c) & $nouv $emT @{ Controle = $c; Statut = 's' } }
        $etats = @((& $etS 1 $null $false $appT $null $null), (& $etS 2 $cAucun $false $null $null $null), (& $etS 2 $cfgR $true $null $null $null), (& $etS 3 $cAucun $true $null $null $null),
            (& $etS 5 $null $false $null $null $null), (& $etS 5 $null $false $null (& $mj '') $null), (& $etS 5 $null $false $null (& $mj 'EchecRecent') $null), (& $etS 5 $null $false $null (& $mj 'EchecProlonge') $null),
            (& $etS 5 $null $false $null (& $mj 'ManifesteAncien') $null), (& $etS 5 $null $false $null (& $mj 'Inconnu') $null)) -join '|'
        Cas 'Réglages (T-15) : états de la navigation (jour 3/7, aucun canal à surveiller, configuration illisible « ? », code d''état de maj.json : contrôlée, échec récent à surveiller, échec prolongé, manifeste ancien et code inconnu à traiter)' ($etats -eq 'Jour 3/7~0|Aucun~1|?~1|?~1|pas vérifiée~0|contrôlée~0|en échec~1|en échec~2|à vérifier~2|en échec~2') $etats
        $eL = @(@('auto', $null), @('auto', 'en'), @('en', $null), @('fr', 'fr')) | ForEach-Object { $x = $vr.GetMethod('EtatLangue').Invoke($null, [object[]]@($_[0], $_[1])); $x.Texte }
        Cas 'Réglages (T-15) : état « Langue » de la navigation = réglage en vigueur, « en attente » si un autre choix vaut au prochain lancement' (($eL -join '|') -eq 'Automatique|en attente|English|Français') ($eL -join '|')
        $rmT = & $t 'EtatRemontee'
        $bR = { param($n, $r) $b = $vr.GetMethod('BandeauRemontee').Invoke($null, [object[]]@($n, $false, $r)); "$($b.Gravite)~$($b.Titre)" }
        $nN = & $nouv $cnT @{ Ntfy = $true; NiveauMin = 'Critique' }
        $bandeaux = @((& $bR (& $nouv $cnT @{}) $null), (& $bR $nN (& $nouv $rmT @{ NtfyConfigure = $false })), (& $bR $nN (& $nouv $rmT @{ NtfyConfigure = $true; EchecDepuis = 'h' + [char]0x202E })), (& $bR $nN (& $nouv $rmT @{ NtfyConfigure = $true; DerniereErreur = '550' + [char]0x202E }))) -join '|'
        $detR = $vr.GetMethod('BandeauRemontee').Invoke($null, [object[]]@($nN, $false, (& $nouv $rmT @{ NtfyConfigure = $true; Envoyes = [long]2; DerniereErreur = "550 `r`n" + [char]0x202E }))).Detail
        Cas 'Réglages (T-15) : bandeau de la remontée (aucun canal, canal sans adresse, échec, canaux activés ; textes du serveur neutralisés)' ($bandeaux -eq '1~Aucun canal activé|1~Activé sans adresse enregistrée : ntfy|2~Remontée en échec depuis le h?|0~1 canal(aux) activé(s) : ntfy, à partir du niveau Critique' -and -not ($detR -match "[‮\r\n]") -and $detR.Contains('dernière erreur : 550')) "$bandeaux | $detR"
        $bM = $vr.GetMethod('BandeauMaj').Invoke($null, @((& $nouv $emT @{ Controle = 'EchecProlonge'; Statut = 'manifeste illisible'; VerifieLe = 'h'; EchecDepuis = 'd' })))
        Cas 'Réglages (T-15) : bandeau des mises à jour, état de la ligne « Mise à jour » de la page Santé et texte d''aujourd''hui' ($bM.Gravite -eq 2 -and $bM.Titre -eq 'Mise à jour : en échec depuis plus de 24 h' -and $bM.Detail.StartsWith('Version installée : ') -and $bM.Detail.Contains('aucune mise à jour ne peut être vue')) "$($bM.Titre) | $($bM.Detail)"
        $exL = New-Object "Collections.Generic.List[$((& $t 'ExceptionApprise').FullName)]"; 1..3 | ForEach-Object { $exL.Add([Activator]::CreateInstance((& $t 'ExceptionApprise'))) }
        $appX = & $nouv $eaT @{ Exceptions = $exL.PSObject.BaseObject }
        $txE = [string]$vr.GetMethod('TexteExceptions').Invoke($null, [object[]]@($appX, (& $nouv (& $t 'Etat') @{ ExceptionsPerimees = 2 }))); $txE0 = [string]$vr.GetMethod('TexteExceptions').Invoke($null, [object[]]@($appX, $null))
        Cas 'Réglages (T-15) : exceptions en vigueur (apprentissage.json) et périmées (etat.json), dites à part' ($txE -eq '3 exception(s) en vigueur · 2 d''une version précédente, qui ne s''appliquent plus' -and $txE0 -eq '3 exception(s) en vigueur') "$txE | $txE0"
        $pd = @($vr.GetMethod('PortsEnDefaut').Invoke($null, @('0', '80'))) + @($vr.GetMethod('PortsEnDefaut').Invoke($null, @('514', '8642'))) + @($vr.GetMethod('NotificationsEnDefaut').Invoke($null, @('10', '70000')))
        Cas 'Réglages (T-15) : champ en défaut désigné par la validation même d''ActionsReglages' (($pd -join ',') -eq 'True,True,False,False,False,True') ($pd -join ',')
    }
    Cas 'Coquille : plus aucune page WinForms hébergée ni prêtée (WindowsFormsHost, PageDe et la référence de compilation retirés, relecture de #147)' (-not $fluentSrc.Contains('WindowsFormsHost') -and -not $fluentSrc.Contains('Forms.Integration') -and -not $fluentSrc.Contains('pages(cle)') -and -not ([IO.File]::ReadAllText("$src\Gui.cs")).Contains('PageDe(') -and -not ([IO.File]::ReadAllText((Join-Path $src '..\compiler.ps1'))).Contains('WindowsFormsIntegration'))
    # Premiers réglages (U7a) : décisions pures, lecture seule, repère par utilisateur
    $va = & $t 'VueAssistantFluent'; $eaT = & $t 'EtatApprentissage'; $cnT = & $t 'ConfigNotifications'
    $dp = { param($r, $a, $s, $p, $c) [bool]$va.GetMethod('DoitProposer').Invoke($null, [object[]]@([bool]$r, [bool]$a, [bool]$s, [bool]$p, [bool]$c)) }
    Cas 'Premiers réglages : proposés au premier lancement seulement (pas de repère, pas administrateur, source, sans --page ni --cache)' ((& $dp $false $false $true $false $false) -and -not (& $dp $true $false $true $false $false) -and -not (& $dp $false $true $true $false $false) -and -not (& $dp $false $false $false $false $false) -and -not (& $dp $false $false $true $true $false) -and -not (& $dp $false $false $true $false $true))
    $ta = { param($a, $ill = $false) [string]$va.GetMethod('TexteApprentissage').Invoke($null, [object[]]@($a, [bool]$ill, [datetime]'2026-11-11 12:00:00')) }
    $lAp = New-Object 'Collections.Generic.List[string]'; $lAp.Add('a'); $lAp.Add('b')
    $tSans = & $ta (& $nouv $eaT @{ Debut = '2026-11-11 10:00:00'; Fin = '2026-11-11 10:00:00'; Appris = $lAp })
    $tEnCours = & $ta (& $nouv $eaT @{ Debut = '2026-11-11 10:00:00'; Fin = '2026-11-18 10:00:00' + [char]0x202E; Appris = $lAp })
    $tFini = & $ta (& $nouv $eaT @{ Debut = '2026-11-01 10:00:00'; Fin = '2026-11-08 10:00:00'; Appris = $lAp })
    $tNul = & $ta $null
    $tIll = & $ta $null $true
    Cas 'Premiers réglages : apprentissage en trois cas, début égal à la fin dit « pas d''apprentissage automatique » et non « terminé » (dossier U7)' ($tSans.StartsWith('Pas d''apprentissage automatique') -and -not $tSans.Contains('terminé') -and $tEnCours.StartsWith('Apprentissage en cours jusqu''au 2026-11-18') -and $tEnCours.Contains('2 comportement(s)') -and $tFini.StartsWith('Apprentissage terminé le 2026-11-08') -and $tNul.Contains('rien n''est conclu') -and $tIll.StartsWith('apprentissage.json illisible')) "$tSans | $tEnCours | $tFini"
    Cas 'Premiers réglages : apprentissage dit comme le service le fait, comportement nouveau mémorisé pendant l''apprentissage sauf signal fort, alerte critique toujours remontée (relecture de #151, constat 1)' ($tEnCours.Contains('comportement nouveau compris, sauf les signaux forts') -and $tFini.Contains('toute alerte critique, reste une alerte') -and $tFini.Contains('sauf signal fort') -and -not (($tEnCours + $tFini) -match 'seul un comportement nouveau|d''un comportement connu|remontée')) "$tEnCours | $tFini"
    Cas 'Premiers réglages : date d''apprentissage neutralisée' (-not $tEnCours.Contains([string][char]0x202E))
    $tq = { param($c, $i, $e, $ni = $false) [string]$va.GetMethod('TexteQuiPrevenir').Invoke($null, [object[]]@($c, [bool]$i, $e, [bool]$ni)) }
    $cAucun = & $nouv $cfgT @{ Notifications = (& $nouv $cnT @{ NiveauMin = 'Critique' }) }
    $cNtfy = & $nouv $cfgT @{ Notifications = (& $nouv $cnT @{ NiveauMin = 'Alerte'; Ntfy = $true }) }
    $qAucun = & $tq $cAucun $false $null; $qIll = & $tq $null $true $null; $qNtfy = & $tq $cNtfy $false $null
    $qEnvIll = & $tq $cNtfy $false $null $true
    $cSiem = & $nouv $cfgT @{ Notifications = (& $nouv $cnT @{ NiveauMin = 'Critique' }); Syslog = (& $nouv $csT @{ Actif = $true }) }
    $qSiem = & $tq $cSiem $false $null
    Cas 'Premiers réglages : « Personne n''est prévenu » dit tel quel ; config illisible : inconnu ; canal activé sans envoi : test proposé, jamais « sera prévenu »' ($qAucun.StartsWith('Personne n''est prévenu') -and $qIll.StartsWith('config.json illisible') -and $qNtfy.StartsWith('Canaux activés : ntfy, à partir du niveau Alerte.') -and $qNtfy.Contains('Aucun message envoyé') -and -not (($qAucun + $qNtfy) -match 'sera prévenu')) "$qAucun | $qNtfy"
    Cas 'Premiers réglages : notifications.json illisible, jamais « aucun message envoyé » (relecture de #151, constat 3) ; syslog actif cité sans compter comme personne prévenue (R1)' ($qEnvIll.Contains('notifications.json illisible') -and -not $qEnvIll.Contains('Aucun message envoyé') -and $qSiem.StartsWith('Personne n''est prévenu') -and $qSiem.Contains('SIEM (syslog)') -and -not $qAucun.Contains('SIEM')) "$qEnvIll | $qSiem"
    $rp = @($va.GetMethod('TexteReponses').Invoke($null, [object[]]@((& $nouv $cfgT @{ BlocageAutoMenaces = $true; ReponseAutoRancongiciel = $false; Ips = $true }), $false)))
    $rpI = @($va.GetMethod('TexteReponses').Invoke($null, [object[]]@($null, $true)))
    Cas 'Premiers réglages : réponses qui agissent seules avec leurs durées (7 jours ; jamais reprise, relance à 2 h puis 24 h ; IPS 24 h, relecture de #151, constat 2) ; illisible : rien d''affirmé' ($rp.Count -eq 3 -and $rp[2].StartsWith('Prévention d''intrusion (IPS), blocage au pare-feu sans confirmation : activé (blocage levé après 24 h') -and $fluentSrc.Contains('"Seules ces trois réponses agissent seules ; toute autre réponse attend une décision humaine."') -and $rp[0].Contains(': activé (levé après 7 jours') -and $rp[1].Contains(': désactivé (jamais reprise automatiquement') -and $rp[1].Contains('2 h, puis toutes les 24 h') -and $rpI.Count -eq 1 -and -not ($rpI[0] -match 'activé')) ($rp -join ' | ')
    $raf = { param($e, $lu, $ei, $c, $ci) @($va.GetMethod('ResteAFaire').Invoke($null, [object[]]@($e, [bool]$lu, [bool]$ei, $c, [bool]$ci))) }
    $r1 = & $raf $null $true $true $cAucun $false; $r2 = & $raf $null $true $false $cNtfy $false
    Cas 'Premiers réglages : reste à faire, service illisible et personne prévenu signalés ; rien de signalé n''est jamais « tout va bien »' ($r1.Count -eq 2 -and $r1[0].Contains('ne se lit pas') -and $r1[1].StartsWith('Personne n''est prévenu') -and $r2.Count -eq 1 -and ([string]$va.GetMethod('Avertissement').Invoke($null, @())).Contains('pas que le poste est sain')) ($r1 -join ' | ')
    $fl = $fluentSrc -replace "`r`n", "`n"
    $rep = [string](Join-Path $travail 'repere\premiers-reglages.txt')
    $ok1 = [bool]$va.GetMethod('EcrireRepere').Invoke($null, @($rep, 'autre', $false)); $ex1 = [bool]$va.GetMethod('RepereExiste').Invoke($null, @($rep))
    $ok0 = [bool]$va.GetMethod('EcrireRepere').Invoke($null, @($rep, 'termine', $true)); $ex0 = [bool]$va.GetMethod('RepereExiste').Invoke($null, @($rep))
    $ok2 = [bool]$va.GetMethod('EcrireRepere').Invoke($null, @($rep, 'plus_tard', $false)); $ex2 = [bool]$va.GetMethod('RepereExiste').Invoke($null, @($rep))
    Cas 'Premiers réglages : repère « termine » ou « plus_tard » seulement, dans %LOCALAPPDATA%\deR4Tizer, jamais écrit par une interface élevée (S151-01, constat 4)' (-not $ok1 -and -not $ex1 -and -not $ok0 -and -not $ex0 -and $ok2 -and $ex2 -and $fl.Contains('VueAssistantFluent.EcrireRepere(repere, sortie, Canal.EstAdmin());') -and ([string]$va.GetMethod('CheminRepere').Invoke($null, @())).EndsWith('\deR4Tizer\premiers-reglages.txt'))
    $pa = $fl.Substring($fl.IndexOf('    class PageAssistantFluent : Grid'))
    $vaSrc = $fl.Substring($fl.IndexOf('    public static class VueAssistantFluent'), $fl.IndexOf('    class PageAssistantFluent : Grid') - $fl.IndexOf('    public static class VueAssistantFluent'))
    Cas 'Premiers réglages : trois commandes seulement (apprentissage, réponses automatiques de niveau 3, message de test U7c, réglages relus au clic, S154-01), par les actions des pages Réglages et Menaces ; aucune autre commande ni écriture de réglage ; repère sur « Plus tard » et « Terminer »' (-not (($pa + $vaSrc) -match 'Canal\.Executer|ActionsReglages\.(Enregistrer|TesterSyslog|MajConfig|AutoriserLecteur)\(|ActionsProtection\.(Debloquer|ToutDebloquer|Restaurer|Baseline|MajMenaces)\(|WriteAllText\(Commun') -and ([regex]::Matches($pa, 'ActionsReglages\.Apprentissage\(')).Count -eq 1 -and ([regex]::Matches($pa, 'ActionsReglages\.Notifications\(')).Count -eq 1 -and $pa.Contains('ActionsReglages.Notifications("testerNotifications", cfg.Notifications, "", "", "", "")') -and $pa.Contains('var cfg = ActionsProtection.LireConfig(out illisibleAuClic);') -and $pa.Contains('if (VueAssistantFluent.CommandeTest(cfg, illisibleAuClic) == null) return false;') -and $pa.Contains('demande = action() ? VueAssistantFluent.Demande(quoi) : VueAssistantFluent.RienEnvoye();') -and ([regex]::Matches($pa, 'ActionsProtection\.ChangerReglage\(')).Count -eq 1 -and ([regex]::Matches($pa, 'EcrireRepere\(')).Count -eq 1 -and $pa.Contains('() => Sortir("termine")') -and $pa.Contains('() => Sortir("plus_tard")'))
    $ag = $pa.Substring($pa.IndexOf('        Button Agir('), [Math]::Min(900, $pa.Length - $pa.IndexOf('        Button Agir(')))
    $gx = [IO.File]::ReadAllText("$src\Gui.cs") -replace "`r`n", "`n"
    $canal = & $t 'Canal'; $cfa = { param($a) [bool]$canal.GetMethod('ConfirmeEnAdministrateur').Invoke($null, @((& $nouv (& $t 'Commande') @{ Action = $a }))) }
    Cas 'Interface élevée : config, apprentissage (S152-02), debloquer, reglages, notifications, majConfig, autoriserLecteur (S153-01), exception (S153-02), testerNotifications (S154-01) confirmés par Canal ; ni les commandes qui protègent ou testent, ni celles qui ont déjà leur question ; une seule confirmation' ((& $cfa 'config') -and (& $cfa 'apprentissage') -and (& $cfa 'debloquer') -and (& $cfa 'reglages') -and (& $cfa 'notifications') -and (& $cfa 'majConfig') -and (& $cfa 'autoriserLecteur') -and (& $cfa 'exception') -and -not (& $cfa 'majMenaces') -and -not (& $cfa 'bloquer') -and -not (& $cfa 'testerSyslog') -and (& $cfa 'testerNotifications') -and -not (& $cfa 'restaurer') -and $gx.Contains("else if (ConfirmeEnAdministrateur(c))`n                {`n                    using (var fenetre = FenetreConfirmation(TitreConfirmation(c, L.En), Decrire(c), L.En))`n                        if (fenetre.ShowDialog() != DialogResult.Yes) return;") -and -not $ag.Contains('FenetreConfirmation') -and $ag.IndexOf('if (commande == null) return;') -lt $ag.IndexOf('action()') -and $ag.IndexOf('action()') -gt 0)
    $nr = { param($c) [string]$canal.GetMethod('NomReglage').Invoke($null, @([string]$c)) }
    $dIps = [string]$canal.GetMethod('Decrire').Invoke($null, @((& $nouv (& $t 'Commande') @{ Action = 'config'; Cible = 'Ips'; Valeur = 'true' })))
    $dRec = [string]$canal.GetMethod('Decrire').Invoke($null, @((& $nouv (& $t 'Commande') @{ Action = 'apprentissage'; Valeur = 'recommencer' })))
    Cas 'Confirmation : nom lisible du réglage (relecture de #152, R8), inconnu neutralisé ; « recommencer » dit le risque des 7 jours' ((& $nr 'ReponseAutoRancongiciel').StartsWith('suspension automatique') -and $dIps.StartsWith('ACTIVER : prévention d''intrusion (IPS)') -and -not ((& $nr ('X' + [char]0x202E)).Contains([string][char]0x202E)) -and $dRec.Contains('seulement sur un poste que l''on sait sain')) "$dIps | $dRec"
    $rpx = [IO.File]::ReadAllText("$src\Reponses.cs")
    Cas 'Interface élevée : une seule fenêtre quand une page pose sa question avant une commande confirmée par Canal (Libérer, Débloquer, autorisation au démarrage ; relecture de #153, constat 1 et R14)' ($gx.Contains('public static bool ConfirmeraLui(Commande c) { return EstAdmin() && ConfirmeEnAdministrateur(c); }') -and $rpx.Contains('if (!Canal.ConfirmeraLui(c) && MessageBox.Show(question, "deR4Tizer", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;') -and $gx.Contains('if (refuse && (Canal.ConfirmeraLui(autoriser) || MessageBox.Show(L.En'))
    Cas 'Interface élevée : derniere-alerte-lue.txt jamais écrit (lien posé par un programme non élevé, audit de #151, S151-01)' ($gx.Contains("if (!Canal.EstAdmin())`n                try`n                {`n                    Directory.CreateDirectory(Path.GetDirectoryName(fichierLecture));`n                    File.WriteAllText(fichierLecture, derniereLue);"))
    $opA = { param($a, $ill = $false) $r = $va.GetMethod('OperationApprentissage').Invoke($null, [object[]]@($a, [bool]$ill, [datetime]'2026-11-11 12:00:00')); if ($null -eq $r) { '' } else { [string]$r } }
    $aSans = & $nouv $eaT @{ Debut = '2026-11-11 10:00:00'; Fin = '2026-11-11 10:00:00' }; $aCours = & $nouv $eaT @{ Debut = '2026-11-11 10:00:00'; Fin = '2026-11-18 10:00:00' }; $aFini = & $nouv $eaT @{ Debut = '2026-11-01 10:00:00'; Fin = '2026-11-08 10:00:00' }
    Cas 'Premiers réglages : terminer seulement si l''apprentissage est en cours ; jamais recommencer depuis l''assistant, avertissement écrit (relecture de #152, constat 1) ; rien s''il a été écarté, illisible ou absent' ((& $opA $aCours) -eq 'terminer' -and (& $opA $aFini) -eq '' -and -not $pa.Contains('Recommencer l''apprentissage (7 jours)') -and ([string]$va.GetMethod('AvertissementRecommencer').Invoke($null, @())).Contains('à faire seulement sur un poste que l''on sait sain') -and $pa.Contains('VueAssistantFluent.AvertissementRecommencer()') -and (& $opA $aSans) -eq '' -and (& $opA $null) -eq '' -and (& $opA $aFini $true) -eq '')
    $cmA = $va.GetMethod('CommandeApprentissage').Invoke($null, @('terminer')); $cmR = $va.GetMethod('CommandeReglage').Invoke($null, [object[]]@('ReponseAutoRancongiciel', $false))
    $rr = @($va.GetField('ReglagesReponses').GetValue($null))
    $decrire = (& $t 'Canal').GetMethod('Decrire')
    $dR = [string]$decrire.Invoke($null, @($cmR))
    $cmX = $va.GetMethod('CommandeApprentissage').Invoke($null, @('autre')); $cmY = $va.GetMethod('CommandeReglage').Invoke($null, [object[]]@('Ips', $true))
    Cas 'Premiers réglages : commande montrée construite par la fonction même qui l''envoie, listes fermées, rien sans commande valide (audit de #152, S152-01)' ($null -eq $cmX -and $null -eq $cmY -and $vaSrc.Contains('return ActionsReglages.CommandeApprentissage(operation);') -and $vaSrc.Contains('return ActionsProtection.CommandeReglage(reglage, valeur);') -and ([IO.File]::ReadAllText("$src\Reglages.cs")).Contains('var c = CommandeApprentissage(operation);') -and ([IO.File]::ReadAllText("$src\Gui.cs")).Contains('var c = CommandeReglage(reglage, valeur);') -and $pa.Contains('if (commande == null) return;'))
    Cas 'Premiers réglages : mêmes commandes que Réglages et Menaces (apprentissage, config sur les deux réglages de niveau 3 seulement), décrites dans la confirmation' ($cmA.Action -eq 'apprentissage' -and $cmA.Valeur -eq 'terminer' -and $cmR.Action -eq 'config' -and $cmR.Cible -eq 'ReponseAutoRancongiciel' -and $cmR.Valeur -eq 'false' -and ($rr -join '|') -eq 'BlocageAutoMenaces|ReponseAutoRancongiciel' -and $dR.StartsWith('DÉSACTIVER : suspension automatique')) $dR
    $ct = { param($c, $i) $va.GetMethod('CommandeTest').Invoke($null, [object[]]@($c, [bool]$i)) }
    $testNtfy = & $ct $cNtfy $false
    $ser = New-Object Web.Script.Serialization.JavaScriptSerializer
    $dT = if ($testNtfy) { $ser.DeserializeObject($testNtfy.Valeur) } else { $null }
    Cas 'Premiers réglages : message de test seulement si un canal est activé et config.json lu ; mêmes réglages, secrets vides (le service garde les siens), commande de la page Réglages (U7c)' ($null -eq (& $ct $cAucun $false) -and $null -eq (& $ct $null $true) -and $null -eq (& $ct $cNtfy $true) -and $testNtfy.Action -eq 'testerNotifications' -and $dT['NtfyUrl'] -eq '' -and $dT['NtfyJeton'] -eq '' -and $dT['TeamsUrl'] -eq '' -and $dT['SmtpMotDePasse'] -eq '' -and $dT['Config']['Ntfy'] -eq $true -and $dT['Config']['NiveauMin'] -eq 'Alerte' -and $vaSrc.Contains('ActionsReglages.CommandeNotifications("testerNotifications", c.Notifications, "", "", "", "")') -and ([IO.File]::ReadAllText("$src\Reglages.cs")).Contains('var commande = CommandeNotifications(action, c, ntfyUrl, ntfyJeton, teamsUrl, smtpMotDePasse);')) "$($testNtfy.Valeur)"
    $dm = [string]$va.GetMethod('Demande').Invoke($null, @('fin de l''apprentissage'))
    Cas 'Premiers réglages : après un bouton, « demandé » et état relu, jamais « fait »' ($dm.StartsWith('Demandé, si vous l''avez confirmé : fin de l''apprentissage.') -and $dm.Contains('relu dans les fichiers du service') -and -not ($dm -match '\bfait\b|effectué|terminé')) $dm
    Cas 'Premiers réglages : jamais ouverts d''office en administrateur, avec --page ou --cache ; carte dans la Vue d''ensemble ; « Revoir » dans Réglages' ($fl.Contains('VueAssistantFluent.DoitProposer(VueAssistantFluent.RepereVu(Canal.EstAdmin(), VueAssistantFluent.CheminRepere, VueAssistantFluent.RepereExiste), Canal.EstAdmin(), source != null, demandee != null,') -and $fl.Contains('Environment.GetCommandLineArgs().Contains("--cache") && !OuvertureDifferee);') -and $fl.Contains('if (source != null && !VueAssistantFluent.RepereVu(Canal.EstAdmin(), VueAssistantFluent.CheminRepere, VueAssistantFluent.RepereExiste))') -and $fl.Contains('pr.Revoir = () => Ouvrir(VueAssistantFluent.Cle);'))
    $langue.GetField('En').SetValue($null, $true)
    $etEn = @($va.GetField('Etapes').GetValue($null) | ForEach-Object { [string]$langue.GetMethod('T').Invoke($null, @([string]$_)) })
    $langue.GetField('En').SetValue($null, $false)
    Cas 'Premiers réglages : six étapes, titres traduits' ($etEn.Count -eq 6 -and ($etEn -join '|') -eq 'Welcome|Check|Learning|Who to notify|Automatic responses|Summary') ($etEn -join '|')
    # Table des traductions (relecture de #146, remarque 4) : mêmes emplacements {0} {1}… en français et en anglais
    $table = $langue.GetField('Anglais', [Reflection.BindingFlags]'Static,NonPublic').GetValue($null)
    $ecarts = @(foreach ($k in $table.Keys) { $fr = (@([regex]::Matches($k, '\{\d+\}') | ForEach-Object Value | Sort-Object -Unique) -join ','); $en = (@([regex]::Matches($table[$k], '\{\d+\}') | ForEach-Object Value | Sort-Object -Unique) -join ','); if ($fr -ne $en) { "$k => $($table[$k])" } })
    Cas "Traductions : mêmes emplacements {0} {1} en français et en anglais sur les $($table.Count) entrées" ($table.Count -gt 300 -and $ecarts.Count -eq 0) ($ecarts -join ' | ')
    # U5c-2 : verdict du diagnostic du service, vue « Pourquoi », IPv6 seule en orange (décision du mainteneur, Q2)
    $dgT = & $t 'DiagnosticExposition'; $ceT = & $t 'ConstatExposition'
    $mkDiag = { param($verdict, [object[]]$constats) $l = New-Object "Collections.Generic.List[$($ceT.FullName)]"; foreach ($c in $constats) { $l.Add((& $nouv $ceT @{ Piste = $c[0]; Etat = $c[1]; Texte = $c[2] })) }; & $nouv $dgT @{ Verdict = $verdict; Constats = $l } }
    $dSurv = & $mkDiag 'a_surveiller' @(@('adresse_ipv6', 'constate', 'adresse IPv6 globale : 2001:db8::5' + [char]0x202E), @('upnp', 'non_verifie', 'redirections UPnP de la box non vérifiées : pas encore vérifiées'), @('adresse_ipv4', 'pas_constate', 'aucune adresse IPv4 publique sur ce PC'))
    $xSurv = & $nouv $exT @{ Exposee = $false; JournalPaquets = $true; Diagnostic = $dSurv }
    Cas 'Pare-feu : IPv6 seule « à surveiller », jamais « PC exposé » (Q2) ; constats neutralisés, non vérifié dit' ([string]$vpf.GetMethod('TitreVerdict').Invoke($null, @($xSurv)) -eq 'EXPOSITION À SURVEILLER' -and $vpf.GetMethod('ASurveiller').Invoke($null, @($xSurv)) -and ([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xSurv))).Contains('Non vérifié : redirections UPnP') -and -not (([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xSurv))) -match "\u202E")) ([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xSurv)))
    $xInc = & $nouv $exT @{ Exposee = $false; JournalPaquets = $true; Diagnostic = (& $mkDiag 'rien_releve_incomplet' @(, @('parefeu', 'non_verifie', 'état du pare-feu de Windows illisible'))) }
    $xRien = & $nouv $exT @{ Exposee = $false; JournalPaquets = $true; Diagnostic = (& $mkDiag 'rien_releve' @(, @('parefeu', 'pas_constate', 'pare-feu actif'))) }
    $tous = ([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xInc))) + '|' + ([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xRien)))
    Cas 'Pare-feu : rien relevé et contrôles incomplets selon le verdict du service, jamais « protégé » ni « aucune exposition »' (-not $vpf.GetMethod('Complet').Invoke($null, @($xInc)) -and $vpf.GetMethod('Complet').Invoke($null, @($xRien)) -and $tous.Contains('Non vérifié : état du pare-feu') -and -not ($tous -match 'protégé|Aucune exposition|non exposé')) $tous
    $lp = @($vpf.GetMethod('LignesPourquoi').Invoke($null, @($xSurv)))
    Cas 'Pare-feu : vue « Pourquoi », un constat par ligne, gravité (IPv6 constatée et non vérifié à surveiller), que faire, textes neutralisés' ($lp.Count -eq 3 -and $lp[0].Titre -eq 'Adresse IPv6 globale' -and $lp[0].Gravite -eq 1 -and $lp[1].Gravite -eq 1 -and $lp[2].Gravite -eq 0 -and $lp[0].Detail[1].Texte.StartsWith('Vérifiez que le pare-feu IPv6') -and -not ((@($lp | ForEach-Object { $_.Sous })) -join '|' -match "\u202E")) "$($lp.Count)"
    $xAncien = & $nouv $exT @{ Exposee = $false; JournalPaquets = $false; Base = 'x' }
    Cas 'Pare-feu : service plus ancien sans diagnostic, constat de U5c-0 gardé, vue « Pourquoi » vide' ([string]$vpf.GetMethod('Verdict').Invoke($null, @($xAncien)) -eq '' -and ([string]$vpf.GetMethod('TitreVerdict').Invoke($null, @($xAncien))) -eq 'Rien relevé, contrôles incomplets' -and @($vpf.GetMethod('LignesPourquoi').Invoke($null, @($xAncien))).Count -eq 0)
    $xBizarre = & $nouv $exT @{ Exposee = $false; JournalPaquets = $false; Base = 'x'; Diagnostic = (& $mkDiag 'tout_va_bien' @(, @('parefeu', 'pas_constate', 'x'))) }
    Cas 'Pare-feu : verdict inconnu traité comme absent, jamais « tous les contrôles faits » (S149-01)' ([string]$vpf.GetMethod('Verdict').Invoke($null, @($xBizarre)) -eq '' -and -not ([string]$vpf.GetMethod('DetailVerdict').Invoke($null, @($xBizarre))).Contains('Tous les contrôles') -and ([string]$vpf.GetMethod('TitreVerdict').Invoke($null, @($xBizarre))) -eq 'Rien relevé, contrôles incomplets')
    Cas 'Pastille : « EXPOSITION À SURVEILLER » en orange sans clignoter, « PC EXPOSÉ » rouge seulement si exposé' ($guiSrc3.Contains('else if (VueParefeuFluent.ASurveiller(etat.Exposition))') -and $guiSrc3.Contains('Texte = L.T("EXPOSITION À SURVEILLER"), Couleur = Theme.Jaune });'))
    $reponsesSrc = [IO.File]::ReadAllText("$src\Reponses.cs"); $incidentsSrc = [IO.File]::ReadAllText("$src\Incidents.cs")
    Cas 'Incidents et Réponses : la coquille et la page d''aujourd''hui passent par les mêmes actions' ($fluentSrc.Contains('ActionsIncidents.Passer(i, vers, motif, note)') -and $fluentSrc.Contains('ActionsReponses.Recuperer(x)') -and $incidentsSrc.Contains('ActionsIncidents.Passer(Choisi(), vers, motif, note)') -and $reponsesSrc.Contains('ActionsReponses.Recuperer(Choisie())') -and ([regex]::Matches($fluentSrc + $incidentsSrc + $reponsesSrc, 'Canal\.Executer\(')).Count -eq 2)
    # Chaînes du code seulement (les commentaires peuvent citer la règle)
    $chainesProtege = @([regex]::Matches($fluentSrc, '"[^"\r\n]*(prot[eé]g[eé]|protected)[^"\r\n]*"') | ForEach-Object Value)
    Cas "Vue d'ensemble : jamais « protégé » dans les textes du pilote" ($chainesProtege.Count -eq 0) ($chainesProtege -join ' ; ')

    # L'assistant élevé ne charge pas WPF : Main ne nomme aucun type WPF, le pilote est dans une méthode jamais intégrée
    $g = [IO.File]::ReadAllText("$src\Gui.cs") -replace "`r`n", "`n"
    $main = $g.Substring($g.IndexOf('static int Main(string[] args)'))
    $main = $main.Substring(0, $main.IndexOf("`n        }`n"))
    $nommes = @([regex]::Matches($main, 'System\.Windows\.(Application|Window|Controls|Media)|Coquille|Jetons') | ForEach-Object Value)
    Cas 'assistant élevé : Main ne nomme aucun type WPF' ($nommes.Count -eq 0 -and $main.Contains('try { return LancerPilote(args.Contains("--cache")); }')) "types nommés : $($nommes -join ', ')"
    # Bascule (B1) : mode décidé par une fonction pure ; l'assistant élevé sort avant le mutex et avant toute coquille
    $prog = $asm.GetType('DeR4Tizer.Programme'); $modeM = $prog.GetMethod('Mode', [Reflection.BindingFlags]'Static,NonPublic')
    $mode = { param([string[]]$a) [string]$modeM.Invoke($null, [object[]](, $a)) }
    Cas 'Bascule : coquille par défaut (aussi avec --cache, --relance, --page, --fluent), --classique pour l''interface d''avant, assistant élevé jamais en coquille' ((& $mode @()) -eq 'coquille' -and (& $mode @('--cache')) -eq 'coquille' -and (& $mode @('--cache', '--relance')) -eq 'coquille' -and (& $mode @('--page', 'Alertes')) -eq 'coquille' -and (& $mode @('--fluent')) -eq 'coquille' -and (& $mode @('--classique')) -eq 'classique' -and (& $mode @('--cache', '--classique')) -eq 'classique' -and (& $mode @('--commande-fichier', 'x.json')) -eq 'commande' -and (& $mode @('--commande-fichier', 'x.json', '--langue', 'en')) -eq 'commande' -and (& $mode @('--commande-fichier', 'x.json', '--autre', 'en')) -eq 'coquille')
    $iCmd = $main.IndexOf('if (Mode(args) == "commande")'); $iMutex = $main.IndexOf('new Mutex('); $iPilote = $main.IndexOf('LancerPilote(')
    $sp = $prog.GetMethod('SignalerPremiere', [Reflection.BindingFlags]'Static,NonPublic')
    $sig = { param([string[]]$a) [bool]$sp.Invoke($null, [object[]](, $a)) }
    Cas 'Fin de session sous la coquille : WM_ENDSESSION accordé ferme toute l''interface, comme « Quitter » (correctif de B1 : redémarrage demandé par msiexec en VM)' ($g.Contains('if (m.Msg == WM_ENDSESSION && m.WParam != IntPtr.Zero && FinSession != null) FinSession();') -and $g.Contains('ancienne.FinSession = ancienne.QuitterTout;') -and $g.Contains('public void QuitterTout() { quitter = true; Close(); }'))
    Cas 'Seconde instance (B2) : signale la première sur un geste (menu Démarrer, --page, --fluent), jamais avec --cache, --relance, --commande-fichier, --dossier ni --classique' ((& $sig @()) -and (& $sig @('--page', 'Alertes')) -and (& $sig @('--fluent')) -and -not (& $sig @('--cache')) -and -not (& $sig @('--cache', '--relance')) -and -not (& $sig @('--commande-fichier', 'x.json')) -and -not (& $sig @('--dossier', 'C:\x')) -and -not (& $sig @('--classique')))
    Cas 'Seconde instance (B2) : événement de session sans donnée, écouté sur un fil d''arrière-plan et montré sur le fil de l''interface ; la seconde sort aussitôt' ($main.Contains('if (!premier) { if (SignalerPremiere(args)) SignalerInstance(); return 0; }') -and $g.Contains('@"Local\deR4Tizer.Interface.Montrer"') -and $g.Contains('f.BeginInvoke((Action)f.MontrerDemande);') -and $g.Contains('IsBackground = true') -and -not $g.Contains('AllowSetForegroundWindow(-1)') -and $g.Contains('if (pid > 0) AllowSetForegroundWindow(pid);'))
    $ec = $g.Substring($g.IndexOf('static void Ecouter(Fenetre f)'), 1400)
    $lc = $g.Substring($g.IndexOf('static int LancerCoquille(Fenetre ancienne, bool cache)'), 3000)
    Cas 'Seconde instance (B2) : écoute seulement si cette instance a créé l''événement, au plus quelques signaux par seconde, posée après la construction de la coquille (audit de #158, S158-01 ; relecture, R32)' ($ec.Contains('if (!cree) { e.Dispose(); return; }') -and $ec.Contains('Thread.Sleep(300);') -and $lc.IndexOf('Ecouter(ancienne);') -lt $lc.IndexOf('piloteDemarre = true;') -and $lc.IndexOf('Ecouter(ancienne);') -gt $lc.IndexOf('obtenir'))
    Cas 'Bascule : l''assistant élevé sort avant le mutex et avant la coquille ; repli sur l''interface classique seulement si la coquille n''a pas démarré' ($iCmd -ge 0 -and $iCmd -lt $iMutex -and $iMutex -lt $iPilote -and $main.Contains('if (piloteDemarre) throw;') -and $main.Contains('repli.Signaler('))
    $programme = $asm.GetType('DeR4Tizer.Programme')
    $lp = $programme.GetMethod('LancerPilote', [Reflection.BindingFlags]'Static,NonPublic')
    Cas 'assistant élevé : pilote dans une méthode jamais intégrée (NoInlining)' ($lp -ne $null -and ($lp.MethodImplementationFlags -band [Reflection.MethodImplAttributes]::NoInlining))
    # Rendu logiciel demandé avant la création de l'application (VM de test : le rendu matériel laissait la fenêtre blanche)
    $pilote = $g.Substring($g.IndexOf('static int LancerCoquille(Fenetre ancienne, bool cache)'))
    $pilote = $pilote.Substring(0, $pilote.IndexOf("`n        }`n"))
    $iRendu = $pilote.IndexOf('RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly')
    Cas 'pilote : rendu logiciel demandé avant l''application WPF' ($iRendu -ge 0 -and $iRendu -lt $pilote.IndexOf('new System.Windows.Application'))
    Cas 'pilote : « Quitter » de la zone de notification ferme aussi la coquille' ($pilote.Contains('ancienne.FormClosed += (s, e) => { if (coquille != null) coquille.Quitter(); app.Shutdown(); };') -and $pilote.IndexOf('FormClosed') -lt $pilote.IndexOf('app.Run(') -and $pilote.Contains('ShutdownMode.OnExplicitShutdown'))
    Cas 'Bascule : démarrage caché sans fenêtre, coquille construite au premier geste et montrée sur la page demandée, « Premiers réglages » alors possibles' ($pilote.Contains('if (!cache) obtenir().Show();') -and $pilote.Contains('ancienne.RejouerPilote(cle);') -and $pilote.Contains('Coquille.OuvertureDifferee = cache;') -and $pilote.IndexOf('piloteDemarre = true;') -lt $pilote.IndexOf('app.Run();') -and $fluentSrc.Contains('Environment.GetCommandLineArgs().Contains("--cache") && !OuvertureDifferee);'))
    $premierGeste = $g.Substring($g.IndexOf('ancienne.Rattacher(cle =>'), 700)
    Cas 'Bascule : repli aussi au premier geste après un démarrage caché (coquille qui ne se construit pas : interface classique montrée et signalée, pour toute la session ; relecture de #156, constat 2)' ($premierGeste.Contains('try { obtenir(); }') -and $premierGeste.Contains('ancienne.Rattacher(null);') -and $premierGeste.Contains('ancienne.MontrerClassique();') -and $premierGeste.Contains('ancienne.Signaler(') -and $premierGeste.IndexOf('return;') -lt $premierGeste.IndexOf('ancienne.RejouerPilote(cle);'))
    $ctor = ($fluentSrc -replace "`r`n", "`n"); $ctor = $ctor.Substring($ctor.IndexOf('        public Coquille(ISourceEtat source)')); $ctor = $ctor.Substring(0, $ctor.IndexOf("`n        }`n"))
    Cas 'Bascule : la coquille s''abonne à l''état en dernier (construction qui échoue : aucun abonnement restant ; audit de #156, S156-02)' ($ctor.Contains('source.Change += suivre;') -and $ctor.TrimEnd().EndsWith("source.Change += suivre;`n            }") -and $ctor.IndexOf('MettreAJourPastillesNav();') -lt $ctor.IndexOf('source.Change += suivre;'))
    Cas 'Bascule : repli, la fenêtre cachée du pilote est libérée avant l''interface classique (icône, minuteurs ; audit de #156, S156-01)' ($g.Contains('catch { if (!piloteDemarre) ancienne.Liberer(); throw; }') -and $g.Contains('icone.Visible = false; icone.Dispose();'))
    Cas 'Bascule : coquille cachée, page déchargée et Vue d''ensemble plus reconstruite ; remontrée, page reconstruite' ($fluentSrc.Contains('if (!IsVisible) return;') -and $fluentSrc.Contains('if (!IsVisible) zone.Content = null;') -and $fluentSrc.Contains('else if (zone.Content == null) Ouvrir(ouverte ?? NavigationFluent.VueEnsemble);'))
    # Pages d'aujourd'hui : palette de la coquille par défaut, palette néon avec --classique (processus séparés : la palette
    # est fixée au chargement, d'après la ligne de commande du processus)
    $sonde = Join-Path $travail 'sonde-theme.ps1'
    Set-Content $sonde -Encoding UTF8 -Value @'
param([string]$Exe)
$a = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($Exe))
$t = $a.GetType('DeR4Tizer.Theme')
$f = { param($n) $t.GetField($n, [Reflection.BindingFlags]'Static,Public').GetValue($null) }
$fond = & $f 'Fond'; $cyan = & $f 'Cyan'; $mag = & $f 'Magenta'
$casse = $t.GetMethod('Casse').Invoke($null, @('Alertes'))
$titre = $t.GetMethod('TitreDePage').Invoke($null, [object[]]@('Alertes', [Windows.Forms.Padding]::Empty))
# Visibilité demandée (état interne) : Visible rend faux pour tout contrôle sans parent affiché
$visible = [Windows.Forms.Control].GetMethod('GetState', [Reflection.BindingFlags]'NonPublic,Instance').Invoke($titre, @(2))
"$(& $f 'Fluent')|{0:X2}{1:X2}{2:X2}|{3:X2}{4:X2}{5:X2}|{6:X2}{7:X2}{8:X2}|$casse|$visible|$((& $f 'TitrePage').Name)" -f $fond.R, $fond.G, $fond.B, $cyan.R, $cyan.G, $cyan.B, $mag.R, $mag.G, $mag.B
'@
    Add-Type -AssemblyName System.Windows.Forms
    $avec = (powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.Windows.Forms; & '$sonde' -Exe '$out'" --fluent | Select-Object -Last 1)
    $sans = (powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.Windows.Forms; & '$sonde' -Exe '$out'" --classique | Select-Object -Last 1)
    $defaut = (powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.Windows.Forms; & '$sonde' -Exe '$out'" | Select-Object -Last 1)
    Cas 'pages d''aujourd''hui avec --fluent : palette neutre, un seul accent, pas de capitales, titre « // » caché, Segoe UI' ($avec -eq 'True|141518|3BA7F0|3BA7F0|Alertes|False|Segoe UI Semibold') $avec
    Cas 'pages d''aujourd''hui avec --classique : palette néon d''avant la refonte' ($sans -like 'False|0A0E14|00E5FF|FF2BD6|ALERTES|True|*') $sans
    Cas 'Bascule : palette neutre par défaut, sans --fluent (menu de la zone de notification, dialogues, assistant élevé)' ($defaut -eq 'True|141518|3BA7F0|3BA7F0|Alertes|False|Segoe UI Semibold') $defaut
    # Rendu hors écran : coquille construite sans Show(), contenu mesuré, arrangé et rendu
    foreach ($code in 'fr', 'en') {
        $langue.GetField('En').SetValue($null, $code -eq 'en')
        foreach ($page in "Vue d'ensemble", 'Connexions', 'Incidents', 'Réponses en cours', 'Santé', 'Détection', 'Événements', 'Chaînes', 'Trafic', 'Blocages', 'Quarantaine', 'Menaces', 'Baseline', 'Pare-feu', 'Navigation', 'Démarrage auto', 'Extensions', 'Vie privée', 'Réseau local', 'Réglages', 'Premiers réglages') {
            $fen = [Activator]::CreateInstance($coquille, [Reflection.BindingFlags]'Instance,Public,NonPublic', $null, [object[]]@(), $null)
            $coquille.GetMethod('Ouvrir', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fen, @($page))
            $natif = @{ 'Incidents' = 'PageIncidentsFluent'; 'Réponses en cours' = 'PageReponsesFluent'; 'Santé' = 'PageSanteFluent'; 'Détection' = 'PageDetectionFluent'; 'Événements' = 'PageEvenementsFluent'; 'Connexions' = 'PageConnexionsFluent'; 'Chaînes' = 'PageChainesFluent'; 'Trafic' = 'PageTraficFluent'; 'Blocages' = 'PageBlocagesFluent'; 'Quarantaine' = 'PageQuarantaineFluent'; 'Menaces' = 'PageMenacesFluent'; 'Baseline' = 'PageBaselineFluent'; 'Pare-feu' = 'PageParefeuFluent'; 'Navigation' = 'PageNavigationFluent'; 'Démarrage auto' = 'PageDemarrageFluent'; 'Extensions' = 'PageExtensionsFluent'; 'Vie privée' = 'PageVieFluent'; 'Réseau local' = 'PageReseauLocalFluent'; 'Réglages' = 'PageReglagesFluent'; 'Premiers réglages' = 'PageAssistantFluent' }[$page]
            if ($natif) {
                $zoneC = $coquille.GetField('zone', [Reflection.BindingFlags]'Instance,NonPublic').GetValue($fen).Content
                Cas "$page $code : page native WPF (U2c)" ($zoneC.GetType().Name -eq $natif) $zoneC.GetType().Name
            }
            $ouvertes = $coquille.GetMethod('Ouvertes', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fen, @())
            # Premiers réglages : hors de la navigation, aucune entrée ouverte
            if ($page -eq 'Premiers réglages') { Cas "navigation $code : aucune entrée ouverte pour « $page » (hors navigation)" ($ouvertes -eq 0) "$ouvertes" }
            else { Cas "navigation $code : une seule entrée ouverte après « $page »" ($ouvertes -eq 1) "$ouvertes" }
            $zt = [Windows.SystemParameters]::WorkArea
            Cas "fenêtre $code : tient dans la zone de travail ($([int]$fen.Width) x $([int]$fen.Height) pour $([int]$zt.Width) x $([int]$zt.Height))" ($fen.Width -le $zt.Width -and $fen.Height -le $zt.Height -and $fen.Width -ge $fen.MinWidth)
            $kNav = $coquille.GetMethod('ContrasteNavigation', [Reflection.BindingFlags]'Instance,NonPublic').Invoke($fen, @())
            Cas "navigation $code : couleur réellement donnée aux libellés, $([math]::Round($kNav, 2)):1 sur le panneau (4,5 au moins)" ($kNav -ge 4.5)
            $contenu = $fen.Content; $fen.Content = $null
            $cadre = New-Object Windows.Controls.Border -Property @{ Background = $fen.Background; Child = $contenu }
            [Windows.Documents.TextElement]::SetFontFamily($cadre, $fen.FontFamily); [Windows.Documents.TextElement]::SetFontSize($cadre, $fen.FontSize)
            [Windows.Documents.TextElement]::SetForeground($cadre, $fen.Foreground)
            foreach ($echelle in 100, 125, 150, 200) {
                $taille = New-Object Windows.Size 1200, 780
                $cadre.Measure($taille); $cadre.Arrange((New-Object Windows.Rect $taille)); $cadre.UpdateLayout()
                $f = $echelle / 100.0
                $bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap ([int](1200 * $f)), ([int](780 * $f)), (96 * $f), (96 * $f), ([Windows.Media.PixelFormats]::Pbgra32)
                $bmp.Render($cadre)
                $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
                $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
                $nom = (($page.Normalize([Text.NormalizationForm]::FormD) -replace '\p{Mn}', '') -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLowerInvariant()
                $fichier = Join-Path $Sortie "pilote-$code-$nom-$echelle.png"
                $flux = [IO.File]::Create($fichier); try { $enc.Save($flux) } finally { $flux.Dispose() }
                Cas "rendu $code $page $echelle %" ((Get-Item $fichier).Length -gt 5000) $fichier
            }
            $fen.Close()
        }
    }
    $langue.GetField('En').SetValue($null, $false)
    "Rendus : $Sortie"
} finally {
    if ($Sortie -notlike "$travail*") { Remove-Item $travail -Recurse -Force -ErrorAction SilentlyContinue }
}
if ($ko) { "$ko échec(s)"; exit 1 } else { 'Tous les cas réussis.' }
