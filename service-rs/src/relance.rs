//! Relance de l'interface par une tâche planifiée (phase 4, PR 4.5b ; décision D4-1, option C, accord du mainteneur le
//! 2026-10-27). Le service en fonctionnement ne lance rien : la tâche est posée par le MSI (action différée, SYSTEM), et
//! Windows la lance sous l'identité de chaque utilisateur connecté, sans élévation. L'interface sort aussitôt si elle tourne
//! déjà dans la session (mutex). Un compte standard ne peut pas modifier une tâche posée par SYSTEM.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub const NOM_TACHE: &str = "deR4Tizer Relance interface";
/// Groupe local « Utilisateurs » (SID, indépendant de la langue de Windows)
const GROUPE_UTILISATEURS: &str = "S-1-5-32-545";
/// Droits de la tâche, posés explicitement : SYSTEM et administrateurs ; lecture et exécution seules pour les autres.
/// Audit de #101, S101-01 : le nom est public, un compte standard a pu créer la tâche avant nous
const DROITS_TACHE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)";
/// Droits du fichier de définition : SYSTEM et administrateurs seuls, posés dès la création
const DROITS_DEFINITION: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// `schtasks` peut poser une question : pas d'entrée, et 60 s au plus. L'action du MSI est synchrone, le service attend
/// (audit de #101, S101-08)
const DUREE_MAX_SCHTASKS: Duration = Duration::from_secs(60);

fn echappe_xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// Définition de la tâche (pure, testée) : à l'ouverture de session et toutes les 5 min, chez chaque membre d'Utilisateurs,
/// sans élévation, sans limite de durée (l'interface reste ouverte), plusieurs instances permises (une par session : celle
/// de trop sort aussitôt)
pub fn definition_tache(interface: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>deR4Tizer</Author>
    <Description>Relance l'interface de deR4Tizer si elle ne tourne plus dans la session.</Description>
    <URI>\{nom}</URI>
    <SecurityDescriptor>{droits}</SecurityDescriptor>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Utilisateurs"><GroupId>{groupe}</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>false</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Utilisateurs">
    <Exec><Command>{interface}</Command><Arguments>--cache --relance</Arguments></Exec>
  </Actions>
</Task>
"#,
        nom = echappe_xml(NOM_TACHE),
        groupe = GROUPE_UTILISATEURS,
        droits = DROITS_TACHE,
        interface = echappe_xml(interface),
    )
}

fn lancer_schtasks(arguments: &[&str]) -> Result<Output, String> {
    let exe = format!(r"{}\schtasks.exe", crate::natif::dossier_systeme());
    let mut enfant = Command::new(exe).args(arguments).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .creation_flags(0x0800_0000).spawn().map_err(|e| e.to_string())?;
    let fin = Instant::now() + DUREE_MAX_SCHTASKS;
    while enfant.try_wait().map_err(|e| e.to_string())?.is_none() {
        if Instant::now() >= fin {
            let _ = enfant.kill();
            let _ = enfant.wait();
            return Err(format!("schtasks sans réponse après {} s", DUREE_MAX_SCHTASKS.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    enfant.wait_with_output().map_err(|e| e.to_string())
}

fn schtasks(arguments: &[&str]) -> Result<(), String> {
    let sortie = lancer_schtasks(arguments)?;
    // Erreur de schtasks masquée avant d'être coupée (revue de #324, A324-3)
    if sortie.status.success() { Ok(()) } else { Err(crate::commun::sortie_publiee(&sortie.stderr, 300)) }
}

/// Tâche relue conforme à ce qui a été posé (pur, testé) : commande, arguments, groupe, jamais élevée. `relue` est la sortie
/// de `schtasks /Query /XML` : Windows y omet les valeurs par défaut, dont `<RunLevel>LeastPrivilege` (constaté en VM le
/// 2026-10-31), et y échappe le chemin de la même façon. Une seule action, un seul compte, et aucun élément que
/// `definition_tache` ne pose pas parmi les actions, les déclencheurs et les données libres (D-4, suite) ; les autres éléments ne sont pas comparés
pub fn definition_conforme(relue: &str, interface: &str) -> bool {
    let Some(r) = sans_commentaires(&relue.to_lowercase()) else { return false };
    let noms = elements(&r);
    let nombre = |n: &str| noms.iter().filter(|e| **e == n).count();
    ["actions", "exec", "command", "arguments", "principal", "groupid"].iter().all(|n| nombre(n) == 1)
        && ["comhandler", "sendemail", "showmessage", "data", "userid"].iter().all(|n| nombre(n) == 0)
        && noms.iter().all(|e| !e.ends_with("trigger") || (["logontrigger", "timetrigger"].contains(e) && nombre(e) == 1))
        && r.contains(&format!("<command>{}</command>", echappe_xml(interface).to_lowercase()))
        && r.contains("<arguments>--cache --relance</arguments>")
        && r.contains(&format!("<groupid>{}</groupid>", GROUPE_UTILISATEURS.to_lowercase()))
        && !r.contains("highestavailable")
        && !r.contains("<userid>")
}

/// Texte sans commentaires ni CDATA, dont le contenu n'est pas du balisage ; None si l'un d'eux n'est jamais fermé (pur)
fn sans_commentaires(x: &str) -> Option<String> {
    let mut sortie = String::with_capacity(x.len());
    let mut reste = x;
    while let Some(p) = reste.find("<!") {
        let (ouverture, fin) = if reste[p..].starts_with("<!--") { ("<!--", "-->") } else if reste[p..].starts_with("<![cdata[") { ("<![cdata[", "]]>") } else { return None };
        sortie.push_str(&reste[..p]);
        let apres = &reste[p + ouverture.len()..];
        reste = &apres[apres.find(fin)? + fin.len()..];
    }
    sortie.push_str(reste);
    Some(sortie)
}

/// Noms des éléments ouverts, sans préfixe d'espace de noms (pur) ; `x` est en minuscules et sans commentaires
fn elements(x: &str) -> Vec<&str> {
    x.split('<').skip(1).filter(|b| !b.starts_with(['/', '?']))
        .map(|b| b.split(|c: char| c.is_whitespace() || c == '>' || c == '/').next().unwrap_or(""))
        .map(|n| n.rsplit(':').next().unwrap_or(n)).collect()
}

/// Fichier de définition, dans le profil de SYSTEM : hors du dossier d'installation, qui peut être choisi ailleurs que dans
/// Program Files. Service en 64 bits, comme le `schtasks.exe` de System32 : même chemin pour les deux
pub fn fichier_definition() -> PathBuf {
    Path::new(&crate::natif::dossier_systeme()).join("config").join("systemprofile").join("deR4Tizer-relance-tache.xml")
}

/// Écrit la définition dans un fichier neuf (droits dès la création), le passe à `lancer`, puis le retire dans tous les cas.
/// Un reste d'un arrêt brutal est retiré d'abord ; un lien de ce nom l'est sans être suivi, un dossier fait échouer
pub fn avec_definition(fichier: &Path, octets: &[u8], droits: &str, lancer: impl FnOnce(&Path) -> Result<(), String>) -> Result<(), String> {
    struct Retrait<'a>(&'a Path);
    impl Drop for Retrait<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0);
        }
    }
    let _retrait = Retrait(fichier);
    match std::fs::remove_file(fichier) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{} : {e}", fichier.display())),
        _ => {}
    }
    crate::natif::ecrire_fichier_protege(fichier, octets, droits).map_err(|e| format!("{} : {e}", fichier.display()))?;
    lancer(fichier)
}

/// Pose la tâche : action du MSI, en SYSTEM. Toute tâche de ce nom est d'abord supprimée (S101-01 : `/F` pourrait garder les
/// droits d'une tâche créée par un compte standard), puis la création se fait sans `/F` : si quelqu'un l'a recréée
/// entre-temps, elle échoue, et SAN-010 finira par le signaler. Relecture ensuite : commande et droits ; écart, tâche retirée.
/// La définition passe par un fichier neuf du profil de SYSTEM, jamais par le dossier d'installation (D-4, suite), retiré ensuite
pub fn poser() -> Result<(), String> {
    retirer()?;
    // À échéance : l'action du MSI attend ici, service arrêté, et un compte standard peut bloquer cette suppression (S103-01)
    let precree = Path::new(&crate::natif::dossier_systeme()).join("Tasks").join(NOM_TACHE);
    crate::commun::avec_echeance(std::time::Duration::from_secs(60), move || ecarter_precree(&precree))
        .unwrap_or_else(|| Err("élément précréé : pas de suppression en 60 s".into()))?;
    let service = std::env::current_exe().map_err(|e| e.to_string())?;
    let dossier = service.parent().ok_or("dossier du service introuvable")?;
    let interface = dossier.join("deR4Tizer.exe");
    let octets: Vec<u8> = "\u{feff}".encode_utf16().chain(definition_tache(&interface.to_string_lossy()).encode_utf16()).flat_map(u16::to_le_bytes).collect();
    avec_definition(&fichier_definition(), &octets, DROITS_DEFINITION,
        |fichier| schtasks(&["/Create", "/TN", NOM_TACHE, "/XML", &fichier.to_string_lossy()]))?;
    if let Err(e) = verifier(&interface.to_string_lossy()) {
        let _ = retirer();
        return Err(format!("tâche retirée : {e}"));
    }
    Ok(())
}

/// Élément de ce nom dans le dossier des tâches sans tâche enregistrée : les comptes authentifiés peuvent y créer un fichier ou
/// un dossier, ce qui fait échouer la création (constaté en VM le 2026-10-31, S101-16) et priverait le poste de relance. Retiré
/// sans suivre de lien : la jonction seule, jamais ce qu'elle désigne
pub fn ecarter_precree(chemin: &Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let m = match std::fs::symlink_metadata(chemin) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{} : {e}", chemin.display())),
    };
    // Les attributs, pas is_dir : une jonction n'est pas un dossier pour lui, et remove_file la refuse
    let dossier = m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0;
    let lien = m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let resultat = match (dossier, lien) {
        (false, _) => std::fs::remove_file(chemin),
        (true, true) => std::fs::remove_dir(chemin),
        (true, false) => std::fs::remove_dir_all(chemin),
    };
    resultat.map_err(|e| format!("élément précréé {} : {e}", chemin.display()))
}

/// Décision pure (testée) d'après la lecture de la valeur Run : absente, le choix de `LANCEMENT_SESSION=0` ; toute autre
/// erreur n'est pas un refus de lancement (relecture de #101, D7 : échec fermé)
pub fn decision_lancement(lecture: std::io::Result<String>) -> Result<bool, String> {
    match lecture {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("lancement à l'ouverture de session illisible : {e}")),
    }
}

/// Lancement de l'interface posé à l'installation : valeur Run de la machine (la tâche n'existe qu'avec elle). Sans elle, une
/// session sans interface n'a rien d'anormal
pub fn lancement_pose() -> Result<bool, String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    decision_lancement(winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>("deR4Tizer")))
}

/// Au démarrage du service, après la protection du dossier : un échec de pose n'a pas d'autre trace (S101-11)
pub fn signaler_etat() {
    match lancement_pose() {
        Ok(true) => {}
        // LANCEMENT_SESSION=0 alors qu'une tâche est restée : la relance continuerait contre ce choix (audit de #102, S102-07)
        Ok(false) => {
            if existe() == Ok(true) {
                crate::commun::journal("tâche de relance de l'interface présente alors que le lancement à l'ouverture de session est refusé : à retirer");
            }
            return;
        }
        Err(_) => return,
    }
    let interface = crate::sante::chemin_interface().unwrap_or_default();
    match verifier(&interface) {
        Ok(()) => {}
        Err(e) => crate::commun::journal(&format!("tâche de relance de l'interface absente, non conforme, ou Planificateur pas encore prêt : {e} ; l'interface peut ne pas être relancée")),
    }
}

fn verifier(interface: &str) -> Result<(), String> {
    let sortie = lancer_schtasks(&["/Query", "/TN", NOM_TACHE, "/XML"])?;
    if !definition_conforme(&String::from_utf8_lossy(&sortie.stdout), interface) {
        return Err("définition relue différente".into());
    }
    let fichier = Path::new(&crate::natif::dossier_systeme()).join("Tasks").join(NOM_TACHE);
    let s = crate::natif::lire_securite(&fichier).ok_or("droits de la tâche illisibles")?;
    crate::protection::sans_ecriture_de_tiers(&s, &[crate::protection::SID_SYSTEME, crate::protection::SID_ADMINISTRATEURS])
}

/// `/Query` en échec vaut absence : son code ne distingue pas l'absence d'une panne, et son texte dépend de la langue. D'où
/// la suppression toujours tentée dans `retirer`
fn existe() -> Result<bool, String> {
    lancer_schtasks(&["/Query", "/TN", NOM_TACHE]).map(|s| s.status.success())
}

/// Retire la tâche (désinstallation, ou LANCEMENT_SESSION=0) ; erreur si elle existe encore ensuite
pub fn retirer() -> Result<(), String> {
    // Toujours tentée : un `/Query` en panne ne doit pas laisser une tâche orpheline (audit de #102, S102-04). Une tâche
    // absente la fait échouer, sans effet
    let resultat = schtasks(&["/Delete", "/F", "/TN", NOM_TACHE]);
    if existe()? { Err(resultat.err().unwrap_or_else(|| "tâche toujours présente".into())) } else { Ok(()) }
}

/// Option de la ligne de commande : le résultat sur la sortie seulement. Action du MSI, avant la protection du dossier de
/// données : rien n'y est écrit (relecture et audit de #101, S101-02), et le MSI ignore le code de retour
pub fn compte_rendu(quoi: &str, resultat: Result<(), String>) {
    match resultat {
        Ok(()) => println!("tâche de relance de l'interface : {quoi}"),
        Err(e) => println!("tâche de relance de l'interface : {quoi} impossible : {e}"),
    }
}
