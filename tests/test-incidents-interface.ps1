# Compile l'interface et vérifie les pages Incidents et Santé (PR 4.6) : décisions pures (état en texte, transitions, note, pastille, état ancien, lignes de
# santé), lecture des fichiers tels que le service les écrit, confirmation, construction des pages ; puis contrôle du source de Gui.cs. La fenêtre n'est pas lancée.
# Usage (Windows PowerShell 5.1) : powershell -File tests\test-incidents-interface.ps1 [-Depot <racine du dépôt>]
param([string]$Depot = (Split-Path $PSScriptRoot))
$ErrorActionPreference = 'Stop'
$src = Join-Path $Depot 'src'
$travail = Join-Path $env:TEMP ("d4t-incidents-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $travail | Out-Null
$ko = 0
function Cas([string]$Nom, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { "RÉUSSI  $Nom" } else { "ÉCHOUÉ  $Nom $Detail"; $script:ko++ }
}
try {
    $out = Join-Path $travail 'interface.exe'
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $wpf = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\WPF'
    & $csc /nologo /platform:anycpu /codepage:65001 /target:winexe /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll "/r:$wpf\PresentationFramework.dll" "/r:$wpf\PresentationCore.dll" "/r:$wpf\WindowsBase.dll" /r:System.Xaml.dll "/out:$out" "$src\Commun.cs" "$src\Langue.cs" "$src\Theme.cs" "$src\Gui.cs" "$src\Reglages.cs" "$src\Siem.cs" "$src\Incidents.cs" "$src\Reponses.cs" "$src\Trafic.cs" "$src\Reseau.cs" "$src\Fluent.cs" "/resource:$src\carte-pays.txt,carte-pays.txt"
    if ($LASTEXITCODE) { throw 'compilation' }
    Add-Type -AssemblyName System.Windows.Forms, System.Web.Extensions
    $asm = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($out))
    $t = { param($n) $asm.GetType("DeR4Tizer.$n") }
    $vi = & $t 'VueIncidents'; $vs = & $t 'VueSante'; $langue = & $t 'L'; $canal = & $t 'Canal'
    $appel = { param($type, $m, [object[]]$a) $type.GetMethod($m).Invoke($null, $a) }
    $json = New-Object Web.Script.Serialization.JavaScriptSerializer
    $json.MaxJsonLength = 2147483647
    $lire = { param($nomType, $texte) $json.GetType().GetMethods() | Where-Object { $_.Name -eq 'Deserialize' -and $_.IsGenericMethod } | ForEach-Object { $_.MakeGenericMethod((& $t $nomType)).Invoke($json, @($texte)) } }
    # Une clé en double dans le dictionnaire ferait échouer l'initialisation de L : l'interface ne démarrerait plus
    $ok = $true; try { $langue.GetField('En').SetValue($null, $false) } catch { $ok = $false }
    Cas 'dictionnaire de langue : pas de clé en double' $ok
    if (-not $ok) { throw 'dictionnaire de langue' }

    # Fichier tel que le service l'écrit (noms de incidents.rs, en PascalCase)
    $texteIncident = @'
{"Modele":1,"Id":"inc-1","Ouverture":"2026-11-01 10:00:00","OuvertureUtc":"2026-11-01T09:00:00Z","DerniereActiviteUtc":"2026-11-01T09:05:00Z","Niveau":"Critique","Entite":"programme:c:\\temp\\x\u202e.exe","Regles":["LEU-001"],"Etat":"Clos","MotifCloture":"FauxPositif","Precedent":"inc-0","Alertes":[{"Id":"a","Heure":"2026-11-01 10:00:00","HeureUtc":"","Niveau":"Critique","Regle":"LEU-001","Processus":"x.exe","Chemin":"c:\\temp\\x.exe","Destination":"d","Raisons":"ligne\nfausse"}],"NombreAlertes":3,"Transitions":[{"Heure":"2026-11-01 10:05:00","HeureUtc":"","De":"Ouvert","Vers":"Clos","Motif":"FauxPositif","Auteur":"S-1-5-21","Note":"vu"}]}
'@
    $i = & $lire 'IncidentSuivi' $texteIncident
    Cas 'fichier du service lu : état, motif, règles, alertes, transitions' ($i.Id -eq 'inc-1' -and $i.Etat -eq 'Clos' -and $i.MotifCloture -eq 'FauxPositif' -and $i.Regles[0] -eq 'LEU-001' -and $i.Alertes.Count -eq 1 -and $i.Transitions[0].Vers -eq 'Clos' -and $i.NombreAlertes -eq 3)
    Cas 'état en texte, motif compris' ((& $appel $vi 'EtatComplet' @($i)) -eq 'Clos : faux positif')

    # Transitions : mêmes que incidents.rs
    $permise = { param($de, $vers) [bool](& $appel $vi 'Permise' @($de, $vers)) }
    foreach ($c in @(@('Ouvert', 'PrisEnCharge', $true), @('Ouvert', 'Clos', $true), @('PrisEnCharge', 'Clos', $true), @('Clos', 'Ouvert', $true), @('Clos', 'PrisEnCharge', $false), @('PrisEnCharge', 'Ouvert', $false), @('Ouvert', 'Ouvert', $false), @('Clos', 'Clos', $false))) {
        Cas "transition $($c[0]) vers $($c[1]) : $($c[2])" ((& $permise $c[0] $c[1]) -eq $c[2])
    }
    # Liste : jamais de « 0 incident » sans preuve
    $resume = { param($l, $absent, $n) & $appel $vi 'ResumeListe' @($l, [bool]$absent, $n) }
    $aVoir = { param($l, $absent, $n) [bool](& $appel $vi 'ResumeAVerifier' @($l, [bool]$absent, $n)) }
    $vide = [Activator]::CreateInstance([Collections.Generic.List`1].MakeGenericType((& $t 'IncidentSuivi')))
    Cas 'suivi illisible : pas de zéro, rien de conclu, à vérifier' ((& $resume $null $false 0) -match 'rien n''est conclu' -and (& $resume $null $false 0) -notmatch '\b0\b' -and (& $aVoir $null $false 0))
    Cas 'suivi absent, poste sain : calme' ((& $resume $null $true 0) -eq 'Aucun incident enregistré.' -and -not (& $aVoir $null $true 0))
    Cas 'aucun incident, collectes en panne : dit' ((& $resume $vide $false 2) -match '2 collecte' -and (& $resume $vide $false 2) -match 'ne peuvent pas' -and (& $aVoir $vide $false 2))
    Cas 'suivi absent, collectes en panne : dit' ((& $resume $null $true 2) -match '2 collecte' -and (& $aVoir $null $true 2))
    Cas 'aucun incident, collectes saines' ((& $resume $vide $false 0) -eq 'Aucun incident enregistré.' -and -not (& $aVoir $vide $false 0))
    Cas 'aucun incident, état des collectes illisible : rien de conclu' ((& $resume $vide $false $null) -match 'rien n''est conclu' -and (& $aVoir $vide $false $null))
    [string]$dossierV = Join-Path $travail 'vide'; New-Item -ItemType Directory -Path $dossierV | Out-Null
    Cas 'dossier lisible sans suivi : absent' ([bool](& $appel $vi 'SuiviAbsent' @($dossierV)))
    Set-Content (Join-Path $dossierV 'suivi-incidents.json') 'x'
    Cas 'dossier avec suivi : pas absent' (-not [bool](& $appel $vi 'SuiviAbsent' @($dossierV)))
    Cas 'dossier introuvable : pas absent' (-not [bool](& $appel $vi 'SuiviAbsent' @([string](Join-Path $travail 'nulle-part'))))
    $bloquee = { param($s) [bool](& $appel $vs 'LectureBloquee' @($maintenantB.AddSeconds(-$s), $maintenantB)) }
    $maintenantB = [datetime]'2026-11-01 12:00:00'
    Cas 'lecture en cours depuis 30 s : pas encore dite' (-not (& $bloquee 30))
    Cas 'lecture en cours depuis plus de 30 s : dite' (& $bloquee 31)
    # Rouge réservé : un constat de santé seul reste en jaune ; un incident clos, jamais
    $ri = { param($niv, $etatI, [string[]]$regles) $x = [Activator]::CreateInstance((& $t 'IncidentSuivi')); $x.Niveau = $niv; $x.Etat = $etatI; $l = [Activator]::CreateInstance([Collections.Generic.List`1].MakeGenericType([string])); foreach ($g in $regles) { $l.Add($g) }; $x.Regles = $l; [bool](& $appel $vi 'RisqueConfirme' @($x)) }
    Cas 'rouge : critique avec règle de détection' (& $ri 'Critique' 'Ouvert' @('LEU-001'))
    Cas 'rouge : pas pour SAN-* seuls' (-not (& $ri 'Critique' 'Ouvert' @('SAN-010')))
    Cas 'rouge : SAN-* et détection : oui' (& $ri 'Critique' 'Ouvert' @('SAN-010', 'LEU-001'))
    Cas 'rouge : pas pour une alerte' (-not (& $ri 'Alerte' 'Ouvert' @('LEU-001')))
    Cas 'rouge : pas pour un incident clos' (-not (& $ri 'Critique' 'Clos' @('LEU-001')))
    $cmd = & $appel $vi 'Transition' @('inc-1', 'Clos', 'Resolu', 'vu')
    Cas 'commande : action, cible, valeur, motif, note' ($cmd.Action -eq 'incident' -and $cmd.Cible -eq 'inc-1' -and $cmd.Valeur -eq 'Clos' -and $cmd.Type -eq 'Resolu' -and $cmd.Raison -eq 'vu')

    # Note : mêmes refus que le service
    Cas 'note vide acceptée' ((& $appel $vi 'NoteRefusee' @('')) -eq '')
    Cas 'note de 300 caractères acceptée' ((& $appel $vi 'NoteRefusee' @(('x' * 300))) -eq '')
    Cas 'note de 301 caractères refusée' ((& $appel $vi 'NoteRefusee' @(('x' * 301))) -ne '')
    Cas 'note avec retour à la ligne refusée' ((& $appel $vi 'NoteRefusee' @("a`nb")) -ne '')
    Cas 'note avec mise en forme refusée' ((& $appel $vi 'NoteRefusee' @("a$([char]0x202E)b")) -ne '')

    # Identifiant : rien n'est lu hors du dossier des chronologies
    foreach ($c in @(@('inc-1', $true), @('..\..\etat', $false), @('', $false), @('a/b', $false), @(('a' * 65), $false), @(('a' * 64), $true))) {
        Cas "identifiant « $($c[0]) » : $($c[1])" ([bool](& $appel $vi 'IdentifiantValide' @($c[0])) -eq $c[1])
    }

    # Tri : non clos d'abord, puis les plus récents
    $liste = [Activator]::CreateInstance([Collections.Generic.List`1].MakeGenericType((& $t 'IncidentSuivi')))
    foreach ($c in @(@('a', 'Clos', '2026-11-03'), @('b', 'Ouvert', '2026-11-01'), @('c', 'PrisEnCharge', '2026-11-02'))) {
        $x = [Activator]::CreateInstance((& $t 'IncidentSuivi')); $x.Id = $c[0]; $x.Etat = $c[1]; $x.DerniereActiviteUtc = $c[2]; $liste.Add($x)
    }
    $trie = & $appel $vi 'Trier' @(, $liste)
    Cas 'tri : non clos d''abord, puis récents' ((($trie | ForEach-Object Id) -join '') -eq 'cba')

    # Détail : textes neutralisés, une ligne par élément, chronologie incomplète dite
    $texteChrono = '{"CalculeeUtc":"2026-11-01T09:06:00Z","Elements":[{"Heure":"2026-11-01 10:00:00","HeureUtc":"","Seq":1,"Source":"securite","Type":"t","Niveau":"","Texte":"ouverture","ParNom":true}],"Tronquee":true,"SansHeureUtc":2,"PertesSiem":5,"FenetreSiemIncomplete":true}'
    $chrono = & $lire 'ChronologieIncident' $texteChrono
    $d = & $appel $vi 'Detail' @($i, $chrono)
    Cas 'détail : caractère de mise en forme neutralisé' (-not $d.Contains([string][char]0x202E))
    Cas 'détail : pas de fausse ligne dans une alerte' ($d -notmatch "(?m)^fausse")
    Cas 'détail : récidive, alertes partielles' ($d.Contains('inc-0') -and $d.Contains('(alertes gardées ici : 1 sur 3)'))
    Cas 'détail : transition, motif, note' ($d.Contains('Ouvert → Clos (faux positif)') -and $d.Contains('« vu »'))
    Cas 'détail : lien par le seul nom signalé' ($d.Contains('rattaché par le seul nom'))
    Cas 'détail : chronologie incomplète dite' ($d.Contains('Tronquée') -and $d.Contains('Lecture des événements incomplète') -and $d.Contains('5 événement(s) perdus') -and $d.Contains('2 événement(s) sans heure'))
    $d2 = & $appel $vi 'Detail' @($i, $null)
    Cas 'détail : chronologie absente dite' ($d2.Contains('Pas encore calculée'))
    $i.Transitions = $null
    Cas 'détail : aucune transition dite' ((& $appel $vi 'Detail' @($i, $null)).Contains('Aucune.'))

    # Pastille et état ancien
    $etatT = & $t 'Etat'; $colT = & $t 'EtatCollecte'
    $maintenant = [datetime]'2026-11-01 12:00:00'
    $etat = {
        param([object[]]$cols, $maj = '2026-11-01 11:59:30')
        $e = [Activator]::CreateInstance($etatT); $e.MisAJour = $maj; $e.Version = '4.3'; $e.Demarrage = '2026-11-01 08:00:00'; $e.ProtectionDonnees = ''
        $l = [Activator]::CreateInstance([Collections.Generic.List`1].MakeGenericType($colT))
        foreach ($c in $cols) { $o = [Activator]::CreateInstance($colT); $o.Id = $c[0]; $o.Etat = $c[1]; $o.Depuis = $c[2]; $l.Add($o) }
        $e.Collectes = $l; $e
    }
    $niveau = { param($e) [int](& $appel $vs 'NiveauPastille' @($e, $maintenant)) }
    $ilya = { param($m) $maintenant.AddMinutes(-$m).ToString('yyyy-MM-dd HH:mm:ss') }
    Cas 'pastille : tout va bien' ((& $niveau (& $etat @(, @('Connexions', 'Active', '')))) -eq 0)
    Cas 'pastille : collecte critique indisponible : jaune' ((& $niveau (& $etat @(, @('Connexions', 'Indisponible', (& $ilya 1))))) -eq 1)
    Cas 'pastille : Persistance est critique' ((& $niveau (& $etat @(, @('Persistance', 'Indisponible', (& $ilya 1))))) -eq 1)
    Cas 'pastille : collecte non critique : rien' ((& $niveau (& $etat @(, @('Sysmon', 'Indisponible', (& $ilya 90))))) -eq 0)
    # « Inconnue » : Depuis vide, comme le publie le service (collectes.rs), mesuré depuis son démarrage
    $demarre = { param($min, [object[]]$cols) $x = & $etat $cols; $x.Demarrage = (& $ilya $min); $x }
    Cas 'pastille : pas encore lue au démarrage : rien' ((& $niveau (& $demarre 2 @(, @('Connexions', 'Inconnue', '')))) -eq 0)
    Cas 'pastille : jamais lue depuis plus de 30 min : jaune' ((& $niveau (& $demarre 31 @(, @('Connexions', 'Inconnue', '')))) -eq 1)
    Cas 'pastille : jamais lue, démarrage illisible : jaune' ((& $niveau (& { $x = & $etat @(, @('Connexions', 'Inconnue', '')); $x.Demarrage = ''; $x })) -eq 1)
    Cas 'pastille : Defender jamais lu : rouge, comme SAN-003' ((& $niveau (& $demarre 31 @(@('JournalDefender', 'Inconnue', ''), @('EtatDefender', 'Inconnue', '')))) -eq 2)
    Cas 'pastille : un volet jamais lu, l''autre indisponible : rouge' ((& $niveau (& $demarre 31 @(@('JournalDefender', 'Inconnue', ''), @('EtatDefender', 'Indisponible', (& $ilya 31))))) -eq 2)
    Cas 'pastille : jamais de rouge sur un état ancien' ((& $niveau (& $etat @(@('JournalDefender', 'Indisponible', (& $ilya 31)), @('EtatDefender', 'Indisponible', (& $ilya 31))) (& $ilya 5))) -eq 1)
    Cas 'pastille : un seul volet de Defender : jaune' ((& $niveau (& $etat @(, @('JournalDefender', 'Indisponible', (& $ilya 90))))) -eq 1)
    Cas 'pastille : Defender aveugle depuis moins de 30 min : jaune' ((& $niveau (& $etat @(@('JournalDefender', 'Indisponible', (& $ilya 10)), @('EtatDefender', 'Indisponible', (& $ilya 10))))) -eq 1)
    Cas 'pastille : Defender aveugle depuis plus de 30 min : rouge' ((& $niveau (& $etat @(@('JournalDefender', 'Indisponible', (& $ilya 31)), @('EtatDefender', 'Indisponible', (& $ilya 31))))) -eq 2)
    Cas 'pastille : état nul : rien' ((& $appel $vs 'NiveauPastille' @($null, $maintenant)) -eq 0)
    Cas 'pastille : texte selon le niveau' ((& $appel $vs 'TextePastille' @(0)) -eq '' -and (& $appel $vs 'TextePastille' @(1)) -match 'À VÉRIFIER' -and (& $appel $vs 'TextePastille' @(2)) -match 'DEFENDER')
    $ancien = { param($maj) [bool](& $appel $vs 'EtatAncien' @((& $etat @() $maj), $maintenant)) }
    Cas 'état récent : pas ancien' (-not (& $ancien (& $ilya 1)))
    Cas 'état de plus de 2 min : ancien' (& $ancien (& $ilya 3))
    Cas 'état sans heure lisible : ancien' (& $ancien 'illisible')
    Cas 'état daté du futur : ancien' (& $ancien ($maintenant.AddMinutes(10).ToString('yyyy-MM-dd HH:mm:ss')))
    # Test croisé : mêmes collectes critiques que le service
    $rs = [IO.File]::ReadAllText("$Depot\service-rs\src\sante.rs")
    $bloc = [regex]::Match($rs, 'pub const CRITIQUES[^=]*=\s*\[(.*?)\];', 'Singleline').Groups[1].Value
    $duService = @([regex]::Matches($bloc, 'Collecte::(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object)
    $iciChamp = $vs.GetField('Critiques', [Reflection.BindingFlags]'NonPublic,Static').GetValue($null)
    Cas 'collectes critiques identiques à sante.rs' ($duService.Count -gt 0 -and (($duService -join ',') -eq ((@($iciChamp) | Sort-Object) -join ','))) "service : $($duService -join ',')"

    # Lignes de santé : chaque ligne a sa source ; les pannes disent leur conséquence
    $remT = & $t 'EtatRemontee'
    $r = [Activator]::CreateInstance($remT); $r.NtfyConfigure = $true; $r.Envoyes = 2; $r.EnAttente = 1; $r.EchecDepuis = '2026-11-01 11:00:00'; $r.DerniereErreur = 'refus'; $r.DernierEnvoi = '2026-11-01 10:00:00'
    $e = & $etat @(@('Connexions', 'Indisponible', (& $ilya 5)), @('Sysmon', 'Active', ''))
    $lignes = @(& $appel $vs 'Lignes' @($e, $r, $maintenant))
    Cas 'santé : chaque ligne dit sa source' (@($lignes | Where-Object { -not $_.Source }).Count -eq 0)
    $li = $lignes | Where-Object Sujet -eq 'Table des connexions'
    Cas 'santé : panne avec conséquence, en tête du détail' ($li.Gravite -eq 1 -and $li.Detail -match '^connexions réseau non vues')
    $ep = & $etat @(@('Persistance', 'Partielle', (& $ilya 5)), @('Sysmon', 'Desactivee', ''))
    $lp = @(& $appel $vs 'Lignes' @($ep, $r, $maintenant))
    Cas 'santé : collecte partielle à vérifier' ((($lp | Where-Object Sujet -eq 'Démarrages automatiques').Gravite -eq 1))
    $sy = $lp | Where-Object Sujet -eq 'Sysmon (facultatif)'
    Cas 'santé : collecte désactivée : rien à vérifier, pas de séparateur vide' ($sy.Gravite -eq 0 -and $sy.Detail -eq '')
    Cas 'santé : remontée en échec' (@($lignes | Where-Object { $_.Sujet -eq 'Remontée' -and $_.Gravite -eq 1 -and $_.Detail -match 'refus' -and $_.Detail -match '1 en attente' }).Count -eq 1)
    Cas 'santé : interface par session dite non publiée' (@($lignes | Where-Object { $_.Sujet -eq 'Interface par session' -and $_.Etat -eq 'non publié' }).Count -eq 1)
    Cas 'santé : remontée sans dire « active »' (@($lignes | Where-Object { $_.Sujet -eq 'Remontée' -and $_.Etat -eq 'active' }).Count -eq 0)
    $rOk = [Activator]::CreateInstance($remT); $rOk.TeamsConfigure = $true
    Cas 'santé : secrets enregistrés, sans échec' (@(& $appel $vs 'Lignes' @($e, $rOk, $maintenant) | Where-Object { $_.Sujet -eq 'Remontée' -and $_.Etat -eq 'secrets enregistrés' -and $_.Gravite -eq 0 }).Count -eq 1)
    Cas 'santé : jamais lue, Depuis vide : à vérifier' ((@(& $appel $vs 'Lignes' @((& $demarre 31 @(, @('Connexions', 'Inconnue', ''))), $r, $maintenant)) | Where-Object Sujet -eq 'Table des connexions').Gravite -eq 1)
    Cas 'santé : remontée illisible dite' (@(& $appel $vs 'Lignes' @($e, $null, $maintenant) | Where-Object { $_.Sujet -eq 'Remontée' -and $_.Gravite -eq 1 }).Count -eq 1)
    Cas 'santé : état absent dit' (@(& $appel $vs 'Lignes' @($null, $null, $maintenant))[0].Gravite -eq 1)
    $vieux = @(& $appel $vs 'Lignes' @((& $etat @() (& $ilya 10)), $r, $maintenant))
    Cas 'santé : état ancien dit en première ligne' ($vieux[0].Etat -eq 'état ancien' -and $vieux[0].Gravite -eq 1)
    # Revue de l'auditeur du 2026-11-22, point 2 : exceptions d'un format précédent dites, jamais perdues en silence
    Cas 'santé : aucune exception périmée, aucune ligne' (@($lignes | Where-Object Sujet -eq 'Exceptions').Count -eq 0)
    $per = & { $x = & $etat @(); $x.ExceptionsPerimees = 3; $x.ApprisPerimes = 5; $x }
    $lper = @(& $appel $vs 'Lignes' @($per, $r, $maintenant) | Where-Object Sujet -eq 'Exceptions')
    Cas 'santé : exceptions périmées dites avec leur nombre' ($lper.Count -eq 1 -and $lper[0].Gravite -eq 1 -and $lper[0].Detail -match '^3 exception' -and $lper[0].Detail -match '5 comportement') "$($lper.Detail)"
    $seulAppris = & { $x = & $etat @(); $x.ApprisPerimes = 2; $x }
    $lsa = @(& $appel $vs 'Lignes' @($seulAppris, $r, $maintenant) | Where-Object Sujet -eq 'Exceptions')
    Cas 'santé : appris seuls, sans « 0 exception »' ($lsa.Count -eq 1 -and $lsa[0].Detail -match '^2 comportement' -and $lsa[0].Detail -notmatch '0 exception') "$($lsa.Detail)"
    # Suivi de #255 : apprentissage.json non chargé, exceptions en mémoire seulement
    $nc = & { $x = & $etat @(); $x.ApprentissageNonCharge = $true; $x }
    $lnc = @(& $appel $vs 'Lignes' @($nc, $r, $maintenant) | Where-Object { $_.Sujet -eq 'Exceptions' -and $_.Etat -eq 'en mémoire seulement' })
    Cas 'santé : apprentissage non chargé dit' ($lnc.Count -eq 1 -and $lnc[0].Gravite -eq 1)
    Cas 'santé : apprentissage chargé, aucune ligne' (@($lignes | Where-Object { $_.Etat -eq 'en mémoire seulement' }).Count -eq 0)
    # Audit du 2026-11-23, A-3-2 et T-12 : ligne « Mise à jour » d'après le code publié dans maj.json (lu tel que le service l'écrit)
    $maj = { param($texte) & $lire 'EtatMaj' $texte }
    $lm = { param($m) $vs.GetMethod('LigneMaj').Invoke($null, @(, $m)) }
    $ancienM = & $lm (& $maj '{"VerifieLe":"2026-11-23 10:00:00","VersionInstallee":"4.3","VersionDisponible":"4.2","Statut":"manifeste plus ancien que la version installée (manifeste 4.2, installée 4.3) : un manifeste remplacé peut geler les mises à jour","CleEpinglee":true,"Controle":"ManifesteAncien","EchecDepuis":"","EchecDepuisS":0}')
    Cas 'santé : manifeste plus ancien, à vérifier' ($ancienM.Sujet -eq 'Mise à jour' -and $ancienM.Etat -eq 'manifeste plus ancien' -and $ancienM.Gravite -eq 1 -and $ancienM.Detail -match 'version 4\.2, plus ancienne que la version installée \(4\.3\)' -and $ancienM.Source -eq 'maj.json') "$($ancienM.Etat) / $($ancienM.Detail)"
    $ajour = & $lm (& $maj '{"VerifieLe":"2026-11-23 10:00:00","VersionInstallee":"4.3","VersionDisponible":"4.3","Statut":"à jour","Controle":""}')
    Cas 'santé : mise à jour à jour, rien à vérifier' ($ajour.Etat -eq 'contrôlée' -and $ajour.Gravite -eq 0 -and $ajour.Detail -eq 'à jour')
    $recent = & $lm (& $maj '{"VerifieLe":"2026-11-23 10:00:00","Statut":"manifeste introuvable (404)","Controle":"EchecRecent","EchecDepuis":"2026-11-23 09:45:00","EchecDepuisS":1}')
    Cas 'santé : échec récent dit, sans alerte' ($recent.Etat -eq 'dernier contrôle en échec' -and $recent.Gravite -eq 0 -and $recent.Detail -match '^manifeste introuvable \(404\)' -and $recent.Detail -match '2026-11-23 09:45:00') "$($recent.Detail)"
    $long = & $lm (& $maj '{"VerifieLe":"2026-11-23 23:14:00","Statut":"manifeste introuvable (404)","Controle":"EchecProlonge","EchecDepuis":"2026-11-22 22:59:24","EchecDepuisS":1}')
    Cas 'santé : échec depuis plus de 24 h, à vérifier' ($long.Etat -eq 'en échec depuis plus de 24 h' -and $long.Gravite -eq 1 -and $long.Detail -match '2026-11-22 22:59:24' -and $long.Detail -match '404') "$($long.Detail)"
    $inconnu = & $lm (& $maj '{"Statut":"x","Controle":"CodeFutur"}')
    Cas 'santé : code inconnu, à vérifier, jamais « contrôlée »' ($inconnu.Etat -eq 'en échec' -and $inconnu.Gravite -eq 1)
    $vieuxSvc = & $lm (& $maj '{"VerifieLe":"2026-11-23 10:00:00","Statut":"à jour"}')
    Cas 'santé : service plus ancien (sans code), statut repris' ($vieuxSvc.Etat -eq 'contrôlée' -and $vieuxSvc.Detail -eq 'à jour')
    Cas 'santé : maj.json absent dit' ((& $lm $null).Etat -eq 'pas encore vérifiée')
    $avecMaj = $vs.GetMethod('Lignes').Invoke($null, @($e, $r, $maintenant))
    [void]$vs.GetMethod('AjouterMaj').Invoke($null, @($avecMaj, (& $maj '{"Statut":"à jour","Controle":"ManifesteAncien"}')))
    $iRem = -1; for ($k = 0; $k -lt $avecMaj.Count; $k++) { if ($avecMaj[$k].Sujet -eq 'Remontée') { $iRem = $k } }
    Cas 'santé : ligne Mise à jour juste après Remontée' ($iRem -ge 0 -and $avecMaj[$iRem + 1].Sujet -eq 'Mise à jour' -and @($avecMaj | Where-Object Sujet -eq 'Mise à jour').Count -eq 1)
    Cas 'santé : ligne Mise à jour branchée sur les deux pages' (([regex]::Matches((Get-Content (Join-Path $src 'Fluent.cs') -Raw -Encoding UTF8) + (Get-Content (Join-Path $src 'Incidents.cs') -Raw -Encoding UTF8), 'VueSante\.AjouterMaj\(l, Commun\.Lire<EtatMaj>\("maj\.json"\)\)')).Count -eq 2)
    Cas 'santé : protection en échec dite' (@(& $appel $vs 'Lignes' @((& { $x = & $etat @(); $x.ProtectionDonnees = 'droits'; $x }), $r, $maintenant) | Where-Object { $_.Etat -eq 'en échec' -and $_.Detail -eq 'droits' }).Count -eq 1)
    # R-4 : alertes gardées seulement en mémoire (alertes.json pas écrit), lues dans etat.json tel que le service l'écrit :
    # bandeau de la liste des alertes et ligne Santé, même texte, heure neutralisée ; rien à 0, rien pour un service plus ancien
    $etatR4 = { param($partie) & $lire 'Etat' ('{"MisAJour":"' + $maintenant.ToString('yyyy-MM-dd HH:mm:ss') + '","AlertesNonEcrites":' + $partie + '}') }
    $texteR4 = { param($e) $vs.GetMethod('TexteAlertesNonEcrites').Invoke($null, @(, $e)) }
    $avecR4 = & $etatR4 ('{"Nombre":2,"Depuis":"2026-12-02 14:05:12' + [char]0x202E + '"}')
    $tR4 = & $texteR4 $avecR4
    Cas 'R-4 : bandeau des alertes non écrites, nombre et heure neutralisée' ($tR4.StartsWith("2 alerte(s) récente(s) pas encore dans la liste") -and $tR4.Contains('depuis 2026-12-02 14:05:12?') -and -not $tR4.Contains([string][char]0x202E) -and $tR4.Contains('remontées si la remontée est réglée et si leur niveau atteint le niveau minimal de la remontée')) $tR4
    $lR4 = @(& $appel $vs 'Lignes' @($avecR4, $r, $maintenant) | Where-Object Sujet -eq 'Liste des alertes')
    Cas 'R-4 : ligne Santé, même texte, à vérifier, date du premier échec' ($lR4.Count -eq 1 -and $lR4[0].Detail -eq $tR4 -and $lR4[0].Gravite -eq 1 -and $lR4[0].Etat -eq 'pas à jour' -and $lR4[0].Date.StartsWith('2026-12-02 14:05:12') -and $lR4[0].Source -eq 'etat.json') "$($lR4.Detail)"
    $zeroR4 = & $etatR4 '{"Nombre":0,"Depuis":""}'
    Cas 'R-4 : rien en mémoire seulement, ni bandeau ni ligne' ((& $texteR4 $zeroR4) -eq '' -and @(& $appel $vs 'Lignes' @($zeroR4, $r, $maintenant) | Where-Object Sujet -eq 'Liste des alertes').Count -eq 0)
    $ancienR4 = & $lire 'Etat' '{"MisAJour":"2026-12-02 14:00:00"}'
    Cas 'R-4 : service plus ancien (champ absent), état absent : rien' ((& $texteR4 $ancienR4) -eq '' -and (& $texteR4 $null) -eq '')
    $langue.GetField('En').SetValue($null, $true)
    $enR4 = & $texteR4 $avecR4
    $enLigneR4 = @(& $appel $vs 'Lignes' @($avecR4, $r, $maintenant) | Where-Object Sujet -eq 'List of alerts')
    $langue.GetField('En').SetValue($null, $false)
    Cas 'R-4 : anglais' ($enR4.StartsWith('2 recent alert(s) not yet in the list') -and $enR4.Contains('forwarded if alert forwarding is set up and their level reaches the minimum forwarding level') -and $enLigneR4.Count -eq 1 -and $enLigneR4[0].Etat -eq 'not up to date') $enR4

    # Confirmation : l'incident et la transition, textes neutralisés ; sans fichier, « inconnu »
    $cmdT = & $t 'Commande'
    $c = [Activator]::CreateInstance($cmdT); $c.Action = 'incident'; $c.Cible = 'inconnu-1'; $c.Valeur = 'Clos'; $c.Type = 'FauxPositif'; $c.Raison = "note$([char]0x202E)`nfausse"
    $texte = $canal.GetMethod('Decrire').Invoke($null, @($c))
    Cas 'confirmation : identifiant, inconnu dit, état visé, motif, note' ($texte.Contains('inconnu-1') -and $texte.Contains('(inconnu, ou suivi illisible)') -and $texte.Contains('nouvel état : Clos') -and $texte.Contains('faux positif') -and $texte.Contains('note'))
    $ic = & $lire 'IncidentSuivi' $texteIncident
    $ic.Etat = 'Ouvert'
    $t2 = $canal.GetMethod('DecrireIncident').Invoke($null, @($c, $ic))
    Cas 'confirmation avec le suivi : entité, niveau, règles, alertes, transition' ($t2.Contains('Critique') -and $t2.Contains('LEU-001') -and $t2.Contains('3 alerte(s)') -and $t2.Contains('Ouvert → Clos') -and -not $t2.Contains([string][char]0x202E))
    Cas 'confirmation : note neutralisée' (-not $texte.Contains([string][char]0x202E) -and $texte -notmatch "(?m)^fausse")

    # Anglais : textes des pages présents au dictionnaire
    $langue.GetField('En').SetValue($null, $true)
    Cas 'anglais : état, pastille, note' ((& $appel $vi 'EtatEnTexte' @('PrisEnCharge')) -eq 'In progress' -and (& $appel $vs 'TextePastille' @(1)) -eq 'HEALTH: TO CHECK' -and (& $appel $vi 'NoteRefusee' @(('x' * 301))) -match 'characters')
    $langue.GetField('En').SetValue($null, $false)

    # Construction des pages (jamais affichées)
    foreach ($nom in 'PageIncidents', 'PageSante') {
        $ok = $true; $m = ''
        try { $p = [Activator]::CreateInstance((& $t $nom), $true); $p.Dispose() } catch { $ok = $false; $m = $_.Exception.InnerException.Message }
        Cas "$nom construite" $ok $m
    }

    # Branchements dans Gui.cs (la fenêtre n'est pas lancée par ce script)
    $g = [IO.File]::ReadAllText("$src\Gui.cs") -replace "`r`n", "`n"
    Cas 'navigation : Incidents et Santé' ($g.Contains('Lien(liens, "Incidents", pageIncidents, largeurNav)') -and $g.Contains('Lien(liens, "Santé", pageSante, largeurNav)'))
    Cas 'état illisible, service en marche : dit' ($g.Contains('etat == null && etatService == ServiceControllerStatus.Running'))
    Cas 'pastille branchée, rouge seulement au niveau 2' ($g.Contains('VueSante.NiveauPastille(etat, DateTime.Now)') -and $g.Contains('niveauSante == 2 ? Theme.Rouge : Theme.Jaune'))
    Cas 'état ancien branché' ($g.Contains('VueSante.EtatAncien(etat, DateTime.Now)'))
    $p = [IO.File]::ReadAllText("$src\Incidents.cs")
    Cas 'transitions par le canal (assistant élevé)' ($p.Contains('Canal.Executer(VueIncidents.Transition('))
    Cas 'lectures hors du fil de l''interface' (([regex]::Matches($p, 'ThreadPool\.QueueUserWorkItem')).Count -eq 3)
    Cas 'une lecture à la fois par page' (([regex]::Matches($p, 'Interlocked\.CompareExchange\(ref enCours, 1, 0\)')).Count -eq 2)
    Cas 'un calcul de chronologie à la fois par incident' ($p.Contains('if (!chronologiesEnCours.Add(id)) return;'))
    Cas 'autre incident : jamais le détail du précédent' ($p.Contains('if (id != idAffiche) { idAffiche = id; detail.Text = VueIncidents.Detail(i, null); }'))
    Cas 'lecture bloquée dite sur les deux pages' (([regex]::Matches($p, 'VueSante\.LectureBloquee\(debutLecture, DateTime\.Now\)')).Count -eq 2)
    Cas 'compilation : fichier listé' (([IO.File]::ReadAllText("$Depot\compiler.ps1")).Contains('"$src\Incidents.cs"'))
} finally {
    Remove-Item $travail -Recurse -Force -ErrorAction SilentlyContinue
}
if ($ko) { "$ko cas en échec"; exit 1 }
'Tous les cas réussis.'
