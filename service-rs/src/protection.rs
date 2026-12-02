//! Protection des données : le dossier de deR4Tizer (événements du SIEM, sessions DPI, trafic, appareils
//! du réseau, alertes avec lignes de commande…) n'est lisible que par SYSTEM, les administrateurs et les
//! comptes autorisés (lecteurs.json), plus par tous les utilisateurs du PC. Par défaut, le compte connecté
//! à la console au premier démarrage ; d'autres comptes s'ajoutent depuis l'interface (avec l'UAC).
//! Les droits sont reposés au démarrage puis toutes les heures.
//!
//! Au démarrage du service, AVANT toute lecture (securiser) : le service ne garde que la racine qu'il a créée lui-même,
//! avec ses droits dès la création. La preuve est hors du dossier : identité (volume et FILE_ID) dans la clé
//! HKLM\SOFTWARE\deR4Tizer, que seuls SYSTEM et les administrateurs écrivent. La racine est ouverte sans suivre de lien,
//! chemin final vérifié, et identité, propriétaire et droits sont lus sur ce handle ; si l'un ne convient pas, un dossier
//! neuf est créé protégé sous un autre nom, l'ancien est renommé deR4Tizer.ecarte-… et le neuf mis à sa place, sans jamais
//! remplacer ce qui se trouverait là (prendre_racine_avec). Dossier d'une version sans cette preuve, aux droits conformes
//! tels qu'elle les a laissés (le paquet MSI n'en pose plus) : ses fichiers sont repris par copie, un par un (recopier).
//! De même pour un dossier aux droits conformes que la preuve ne reconnaît plus (restauré par fichiers, déplacé : autre
//! identifiant ; relecture de la 4.5, R-1), s'il avait déjà été pris en charge.
//! Rien n'est décidé sur une lecture manquée (droits, identité, marqueur illisibles) : nouvel essai.
//! Puis les droits sont posés et relus sur le handle de la racine (audit du 2026-11-23, C-1) ; tant que tout cela n'a pas
//! abouti (lien ou fichier tenu ouvert par un autre compte), rien n'est écrit dessous, l'échec est dit au journal
//! d'événements de Windows et dans %SystemRoot%\Temp, et le service réessaie (delai_essai) avant de démarrer la
//! surveillance. Dans le dossier, les liens (jonctions, liens symboliques) sont supprimés et les fichiers d'un autre
//! propriétaire ou à plusieurs liens physiques mis de côté dans « ecartes » (C-2). Puis propriétaire et droits sont imposés
//! à tout le contenu. Le paquet MSI refuse de s'installer quand le dossier est un lien (installeur\deR4Tizer.wxs) ; la
//! désinstallation garde la racine, vide et protégée (vider_racine), et sa preuve.

use crate::commun;
use serde::{Deserialize, Serialize};
use std::os::windows::process::CommandExt;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// SYSTEM et administrateurs, propriétaire Administrateurs, sans héritage du dossier ProgramData
const SDDL_DOSSIER: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

pub const SID_SYSTEME: &str = "S-1-5-18";
pub const SID_ADMINISTRATEURS: &str = "S-1-5-32-544";

/// Lecture et parcours accordés aux comptes lecteurs (0x1200a9)
const LECTURE: u32 = 0x0012_00a9;

/// Droits qui permettent d'écrire, de supprimer ou de changer les droits (fichiers et dossiers)
const DROITS_ECRITURE: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 // données, ajout, attributs étendus, suppression d'enfants, attributs
    | 0x1_0000 | 0x4_0000 | 0x8_0000 // DELETE, WRITE_DAC, WRITE_OWNER
    | 0x0200_0000 | 0x1000_0000 | 0x4000_0000; // MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE

/// Décision pure : un fichier du dossier de données n'est cru que s'il appartient à SYSTEM ou aux
/// administrateurs (tout autre compte pourrait en réécrire le contenu ou les droits)
pub fn proprietaire_acceptable(sid: &str) -> bool {
    sid == SID_SYSTEME || sid == SID_ADMINISTRATEURS
}

/// Décision pure sur des droits relus : propriétaire acceptable, héritage coupé, contrôle total pour les
/// seuls comptes de `complets`, lecture seule pour les `lecteurs`, rien pour les autres
pub fn droits_conformes(s: &crate::natif::Securite, complets: &[&str], lecteurs: &[&str]) -> Result<(), String> {
    droits_conformes_pour(s, &proprietaire_acceptable, complets, lecteurs)
}

/// `droits_conformes`, avec la règle d'acceptation du propriétaire fournie (tests hors service)
pub fn droits_conformes_pour(s: &crate::natif::Securite, proprietaire_ok: &dyn Fn(&str) -> bool, complets: &[&str], lecteurs: &[&str]) -> Result<(), String> {
    if !proprietaire_ok(&s.proprietaire) {
        return Err(format!("propriétaire {} (ni SYSTEM ni Administrateurs)", if s.proprietaire.is_empty() { "illisible" } else { &s.proprietaire }));
    }
    if !s.protege {
        return Err("droits hérités du dossier parent".into());
    }
    if s.ace_inconnue {
        return Err("entrée de droits d'un type inattendu".into());
    }
    for a in s.aces.iter().filter(|a| a.autorise) {
        let ok = complets.contains(&a.sid.as_str()) || (lecteurs.contains(&a.sid.as_str()) && a.masque & DROITS_ECRITURE == 0);
        if !ok {
            return Err(format!("droits accordés à {} (masque {:#x})", a.sid, a.masque));
        }
    }
    Ok(())
}

/// Personne d'autre que `complets` ne peut écrire, supprimer ni changer les droits, et le propriétaire est acceptable (pur,
/// testé) : tâche planifiée, que tout le monde peut lire
pub fn sans_ecriture_de_tiers(s: &crate::natif::Securite, complets: &[&str]) -> Result<(), String> {
    if !proprietaire_acceptable(&s.proprietaire) {
        return Err(format!("propriétaire {}", s.proprietaire));
    }
    if s.ace_inconnue {
        return Err("entrée de droits d'un type inattendu".into());
    }
    match s.aces.iter().find(|a| a.autorise && a.masque & DROITS_ECRITURE != 0 && !complets.contains(&a.sid.as_str())) {
        Some(a) => Err(format!("écriture accordée à {} (masque {:#x})", a.sid, a.masque)),
        None => Ok(()),
    }
}

/// NT SERVICE\TrustedInstaller : contrôle total hérité de Program Files sur une installation d'avant le droit posé par le MSI
pub const SID_TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Décision pure (audit du 2026-11-23, A-4-1) : dossier de l'exécutable du service, ou l'un de ses programmes, que seuls
/// SYSTEM, les administrateurs et TrustedInstaller peuvent modifier, l'un d'eux en étant propriétaire. L'entrée CREATOR
/// OWNER (S-1-3-0) ne donne aucun droit sur l'objet lui-même. Un dossier d'installation redirigé (INSTALLFOLDER est une
/// propriété publique du MSI) dans un dossier qu'un compte standard peut écrire y ferait charger une DLL ou remplacer un
/// programme exécuté en SYSTEM
pub fn installation_conforme(s: &crate::natif::Securite) -> Result<(), String> {
    let complets = [SID_SYSTEME, SID_ADMINISTRATEURS, SID_TRUSTED_INSTALLER];
    if !complets.contains(&s.proprietaire.as_str()) {
        return Err(format!("propriétaire {}", if s.proprietaire.is_empty() { "illisible" } else { &s.proprietaire }));
    }
    if s.ace_inconnue {
        return Err("entrée de droits d'un type inattendu".into());
    }
    match s.aces.iter().find(|a| a.autorise && a.masque & DROITS_ECRITURE != 0 && !complets.contains(&a.sid.as_str()) && a.sid != "S-1-3-0") {
        Some(a) => Err(format!("écriture accordée à {} (masque {:#x})", a.sid, a.masque)),
        None => Ok(()),
    }
}

/// FILE_ADD_SUBDIRECTORY (AppendData d'un dossier) : création de dossiers, que Windows donne aux Utilisateurs authentifiés
/// sur la racine du volume ; ne permet ni de renommer ni de supprimer un dossier existant
const AJOUT_DE_DOSSIER: u32 = 0x4;

/// Décision pure (audit de #277, S277-01) : un dossier PARENT du dossier d'installation, jusqu'à la racine du volume.
/// Renommer ou supprimer le dossier d'installation demande « supprimer un enfant » (FILE_DELETE_CHILD) sur son parent,
/// ou DELETE sur lui-même : un compte qui l'obtient y pose un autre dossier avec un service piégé, exécuté en SYSTEM au
/// redémarrage. Seuls SYSTEM, les administrateurs et TrustedInstaller peuvent écrire, supprimer un enfant, changer les
/// droits ou le propriétaire, l'un d'eux en étant propriétaire (le propriétaire peut toujours réécrire les droits). Les
/// entrées qui ne valent que pour les enfants (INHERIT_ONLY_ACE) et CREATOR OWNER ne donnent rien sur le dossier lui-même ;
/// sur la racine, la création de dossiers est tolérée, jamais la suppression d'un enfant
pub fn parent_installation_conforme(s: &crate::natif::Securite, racine: bool) -> Result<(), String> {
    let complets = [SID_SYSTEME, SID_ADMINISTRATEURS, SID_TRUSTED_INSTALLER];
    if !complets.contains(&s.proprietaire.as_str()) {
        return Err(format!("propriétaire {}", if s.proprietaire.is_empty() { "illisible" } else { &s.proprietaire }));
    }
    if s.ace_inconnue {
        return Err("entrée de droits d'un type inattendu".into());
    }
    let interdits = if racine { DROITS_ECRITURE & !AJOUT_DE_DOSSIER } else { DROITS_ECRITURE };
    match s.aces.iter().find(|a| a.autorise && !a.heritage_seul && a.masque & interdits != 0 && !complets.contains(&a.sid.as_str()) && a.sid != "S-1-3-0") {
        Some(a) => Err(format!("écriture, suppression d'un enfant ou changement de droits accordé à {} (masque {:#x})", a.sid, a.masque)),
        None => Ok(()),
    }
}

/// Propriétaire et droits lus par le handle de l'élément ouvert sans suivre de lien (READ_CONTROL) ; un lien ou une
/// lecture refusée : Err (échec fermé)
fn securite_par_handle(p: &Path, dossier: bool) -> Result<crate::natif::Securite, String> {
    let f = crate::natif::ouvrir_sans_lien(p, 0x0002_0000, 0x7, dossier).map_err(|e| format!("{} non ouvert sans lien ({e:?})", p.display()))?;
    crate::natif::lire_securite_handle(&f).ok_or_else(|| format!("droits de {} illisibles", p.display()))
}

/// Fichiers que le paquet pose dans le dossier d'installation (installeur\deR4Tizer.wxs)
const FICHIERS_DU_PAQUET: [&str; 2] = ["deR4TizerSvc.exe", "deR4Tizer.exe"];

/// Dossier de travail de la mise à jour, créé par le service à côté des exécutables (maj::dossier_travail)
const DOSSIER_DE_MISE_A_JOUR: &str = "maj";

/// Contenu du dossier d'installation (audit du 2026-11-29, D-4) : le paquet pose les droits du dossier, mais ne retire
/// que ses propres fichiers. Constat après coup, sur le propriétaire et les droits : un handle pris avant l'installation
/// n'est pas vu. Seuls y sont admis les fichiers du paquet et le dossier de mise à jour, chacun avec un propriétaire et des
/// droits conformes ; tout autre élément, une énumération ou une lecture refusée : Err (échec fermé). Un lien n'est jamais
/// un dossier pour `file_type`, et `lire` (par handle dans le service, fournie par les tests) n'en suit pas. Le contenu du
/// dossier de mise à jour n'est pas relu ici : maj.rs le contrôle avant tout usage
pub fn verifier_contenu(dossier: &Path, lire: &dyn Fn(&Path, bool) -> Result<crate::natif::Securite, String>) -> Result<(), String> {
    let illisible = |e: std::io::Error| format!("contenu de {} illisible ({e})", dossier.display());
    for element in fs::read_dir(dossier).map_err(illisible)? {
        let element = element.map_err(illisible)?;
        let est_dossier = element.file_type().map_err(illisible)?.is_dir();
        let nom = element.file_name();
        let admis: &[&str] = if est_dossier { &[DOSSIER_DE_MISE_A_JOUR] } else { &FICHIERS_DU_PAQUET };
        if !admis.iter().any(|a| nom.eq_ignore_ascii_case(a)) {
            return Err(format!("{} : élément hors du paquet de deR4Tizer ({nom:?})", dossier.display()));
        }
        let p = element.path();
        installation_conforme(&lire(&p, est_dossier)?).map_err(|e| format!("{} : {e}", p.display()))?;
    }
    Ok(())
}

/// Relit propriétaire et droits du dossier de l'exécutable du service, de son contenu (verifier_contenu) et de chaque dossier
/// parent jusqu'à la racine du volume ; Err au premier écart ou droit illisible (échec fermé : la mise à jour
/// automatique est alors refusée)
pub fn verifier_installation() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("exécutable du service introuvable ({e})"))?;
    let dossier = exe.parent().ok_or("dossier de l'exécutable introuvable")?.to_path_buf();
    let s = securite_par_handle(&dossier, true)?;
    installation_conforme(&s).map_err(|e| format!("{} : {e}", dossier.display()))?;
    let s = securite_par_handle(&exe, false)?;
    installation_conforme(&s).map_err(|e| format!("{} : {e}", exe.display()))?;
    verifier_contenu(&dossier, &securite_par_handle)?;
    let mut parent = dossier.parent();
    while let Some(p) = parent {
        let racine = p.parent().is_none();
        let s = securite_par_handle(p, true)?;
        parent_installation_conforme(&s, racine).map_err(|e| format!("{} (dossier parent) : {e}", p.display()))?;
        parent = p.parent();
    }
    Ok(())
}

/// INT-003 : dossier d'installation modifiable par un autre compte (A-4-1) ou contenu non conforme (D-4), alerte critique
/// locale au démarrage
pub fn alerte_installation(raison: &str) -> commun::Alerte {
    commun::Alerte {
        regle: crate::regles::INT_003.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        score: 10,
        processus: "deR4Tizer".into(),
        chemin: std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.display().to_string())).unwrap_or_default(),
        destination: "dossier d'installation".into(),
        raisons: format!("DOSSIER D'INSTALLATION DE DER4TIZER NON CONFORME (modifiable par un autre compte, ou contenu inattendu) : {raison}. \
            Un programme ou une DLL posé là pourrait être exécuté en SYSTEM ou avec les droits d'un administrateur ; la mise à jour \
            automatique est refusée. Que faire : désinstaller deR4Tizer, examiner puis retirer ce qui reste dans ce dossier, et \
            réinstaller dans le dossier par défaut (Program Files), dont le paquet pose les droits."),
        ..Default::default()
    }
}

/// Relit les droits d'un chemin et les compare à l'attendu
pub fn verifier(chemin: &Path, complets: &[&str], lecteurs: &[&str]) -> Result<(), String> {
    let s = crate::natif::lire_securite(chemin).ok_or_else(|| format!("droits de {} illisibles", chemin.display()))?;
    droits_conformes(&s, complets, lecteurs).map_err(|e| format!("{} : {e}", chemin.display()))
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct Lecteur {
    pub sid: String,
    pub nom: String,
}

fn powershell(script: &str) -> String {
    crate::mesure::powershell("protection");
    Command::new(crate::natif::powershell_exe())
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x0800_0000)
        .output()
        .map(|s| String::from_utf8_lossy(&s.stdout).trim().to_string())
        .unwrap_or_default()
}

/// SID d'un compte utilisateur local ou de domaine : S-1-5-21-…
fn sid_valide(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") && sid.len() < 80 && sid[2..].chars().all(|c| c.is_ascii_digit() || c == '-')
}

/// Compte connecté à la console (session interactive) : (SID, nom)
fn utilisateur_console() -> Option<Lecteur> {
    let sortie = powershell("$u = (Get-CimInstance Win32_ComputerSystem).UserName; if ($u) { \
        (New-Object Security.Principal.NTAccount($u)).Translate([Security.Principal.SecurityIdentifier]).Value + '|' + $u }");
    let (sid, nom) = sortie.split_once('|')?;
    sid_valide(sid).then(|| Lecteur { sid: sid.into(), nom: nom.into() })
}

fn nom_de(sid: &str) -> String {
    powershell(&format!("try {{ (New-Object Security.Principal.SecurityIdentifier '{sid}').Translate([Security.Principal.NTAccount]).Value }} catch {{ }}"))
}

const LECTEURS: &str = "lecteurs.json";

/// Comptes autorisés lus. Un fichier non chargé n'est jamais réécrit (audit du 2026-11-29, D-8 ; avant, illisible valait
/// vide et la liste de l'administrateur était perdue)
enum Lecteurs {
    /// Chargés (fichier absent : liste vide)
    Lus(Vec<Lecteur>),
    /// Présents, lecture refusée ou impossible (verrou) : liste inconnue, droits en place gardés (un compte lecteur peut
    /// tenir le fichier ouvert : il ne doit pas pouvoir retirer la lecture aux autres)
    NonLus,
    /// Présents, lus, contenu mal formé (écrit par un administrateur, ou abîmé) : échec fermé, aucun lecteur, SAN-014
    /// (décision du mainteneur du 2026-11-30)
    MalFormes,
}

impl Lecteurs {
    /// Comptes à qui donner la lecture ; None : inconnus, les droits en place sont gardés
    fn a_servir(&self) -> Option<&[Lecteur]> {
        match self {
            Lecteurs::Lus(l) => Some(l),
            Lecteurs::NonLus => None,
            Lecteurs::MalFormes => Some(&[]),
        }
    }
}

/// Comptes autorisés. Lus avec le seul contrôle du propriétaire (pas le verrou d'échec de la protection), pour que la
/// reprise après un échec retrouve les lecteurs
fn lecteurs() -> Lecteurs {
    lecteurs_de(LECTEURS, &commun::dossier().join(LECTEURS), true)
}

/// `lecteurs` du fichier `chemin`, suivi sous le nom `nom` (tests : dossier de travail) ; `confirmer` : mal formé seulement
/// après une seconde lecture (A-8)
fn lecteurs_de(nom: &str, chemin: &Path, confirmer: bool) -> Lecteurs {
    match commun::lire_etat_proprietaire_de(nom, chemin, confirmer) {
        commun::Lu::Valeur(l) => Lecteurs::Lus(l),
        commun::Lu::Absent => Lecteurs::Lus(Vec::new()),
        commun::Lu::NonCharge(raison) if commun::raison_mal_forme(&raison) => Lecteurs::MalFormes,
        commun::Lu::NonCharge(_) => Lecteurs::NonLus,
    }
}

fn sids_lecteurs(l: &[Lecteur]) -> Vec<&str> {
    l.iter().filter(|x| sid_valide(&x.sid)).map(|x| x.sid.as_str()).collect()
}

/// Règle d'acceptation de droits relus
pub type Conforme = Box<dyn Fn(&crate::natif::Securite) -> Result<(), String>>;

/// Droits d'un sous-dossier de données que l'interface lit (chronologies, PR 4.3) : ceux du dossier de données, et la
/// règle des droits relus
pub fn droits_lecture() -> (String, Conforme) {
    droits_lecture_de(lecteurs().a_servir())
}

/// Décision pure de `droits_lecture`. Comptes pas lus (None) : les droits en place sont gardés tant que personne
/// d'autre que SYSTEM et les administrateurs ne peut écrire (D-8) ; un dossier créé ou à reprendre l'est sans lecteur
pub fn droits_lecture_de(lecteurs: Option<&[Lecteur]>) -> (String, Conforme) {
    let Some(l) = lecteurs else { return (sddl_racine(&[]), Box::new(racine_conforme)) };
    let sids: Vec<String> = sids_lecteurs(l).into_iter().map(String::from).collect();
    (sddl_racine(l), Box::new(move |s| {
        droits_conformes(s, &[SID_SYSTEME, SID_ADMINISTRATEURS], &sids.iter().map(String::as_str).collect::<Vec<_>>())?;
        // Lecteur autorisé sans sa lecture : reposée (R-3, sinon un dossier fermé par retirer_lecteurs le reste)
        let lu = |sid: &str| s.aces.iter().any(|a| a.autorise && !a.heritage_seul && a.sid == sid && a.masque & LECTURE == LECTURE);
        match sids.iter().find(|x| !lu(x.as_str())) {
            Some(x) => Err(format!("lecture absente pour {x}")),
            None => Ok(()),
        }
    }))
}

/// Comptes non chargés (pas lus, ou mal formés) au démarrage (audit du lot A2, S-01) : un sous-dossier à droits propres est
/// ramené, comme la racine, à SYSTEM et aux administrateurs ; sinon un compte retiré de la liste y gardait la lecture après
/// le redémarrage. En marche, une liste mal formée le ferme aussi (droits_lecture, chaque minute). Les lecteurs
/// y reviennent une fois la liste lue : leur absence rend les droits non conformes (droits_lecture_de, R-3), et
/// incidents.rs les repose chaque minute
fn retirer_lecteurs(racine: &Path, id: &str) -> Result<(), String> {
    let (sddl, conforme) = droits_lecture_de(Some(&[]));
    retirer_lecteurs_avec(racine, id, &sddl, &conforme)
}

/// `retirer_lecteurs` avec les droits à poser et leur contrôle (tests) : sans suivre de lien, relus par le même handle ;
/// dossier absent : rien n'est créé
pub fn retirer_lecteurs_avec(base: &Path, id: &str, sddl: &str, conforme: &dyn Fn(&crate::natif::Securite) -> Result<(), String>) -> Result<(), String> {
    if fs::symlink_metadata(base.join(id)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(());
    }
    crate::reponse::preparer_dossier_repli(base, id, sddl, false, conforme).map(|_| ())
}

/// Accès du handle de la racine : READ_CONTROL, WRITE_DAC, WRITE_OWNER, FILE_READ_ATTRIBUTES
const ACCES_RACINE: u32 = 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x80;

/// Ouvre la racine du dossier de données sans suivre de lien, chemin final vérifié (audit du 2026-11-23, C-1) : toute
/// lecture ou pose de ses droits passe par ce handle. Avant, poser_droits (par le chemin) agissait sur la jonction posée
/// à la racine, pas sur un dossier à nous
fn ouvrir_racine() -> Result<fs::File, String> {
    crate::natif::ouvrir_verifie(commun::dossier(), ACCES_RACINE, 0x7, true)
        .map_err(|e| format!("racine du dossier de données non ouverte sans lien ({e})"))
}

/// Décision pure (C-1) : racine ouverte par handle (sans lien, chemin final vérifié) dont les droits relus la gardent à
/// SYSTEM et aux administrateurs : propriétaire acceptable, héritage coupé, aucune écriture d'un autre compte. Sert aux
/// actions du MSI lancées en SYSTEM, qui ne posent pas de droits (verifier_racine)
pub fn racine_conforme(s: &crate::natif::Securite) -> Result<(), String> {
    if !s.protege {
        return Err("droits hérités du dossier parent".into());
    }
    sans_ecriture_de_tiers(s, &[SID_SYSTEME, SID_ADMINISTRATEURS])
}

/// Actions lancées en SYSTEM hors du service (MSI : nettoyage, baseline, relance, suppression des données) : la racine
/// n'est écrite (journal compris) qu'une fois ouverte sans lien, reconnue (preuve de création) et ses droits relus
/// conformes (C-1) ; sinon leurs lignes vont au journal d'événements de Windows (cas de la pose de la relance pendant une
/// mise à niveau, avant le premier démarrage du service qui crée la preuve)
pub fn verifier_racine() -> Result<(), String> {
    let r = ouvrir_racine().and_then(|f| {
        let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| "droits de la racine illisibles".to_string())?;
        racine_conforme(&s)?;
        if racine_reconnue(&CleMachine.lire()?, identite_racine(&f)) { Ok(()) } else { Err("racine non créée par le service".into()) }
    });
    commun::definir_racine_verifiee(r.is_ok());
    r
}

/// Droits de la racine relus par son handle (racine_conforme), sans rien poser ; même objet que celui pris au démarrage, comme
/// pour une pose (appliquer) : sans ce contrôle, la liste des comptes tenue illisible ferait accepter un dossier mis à sa place
fn relire_racine() -> Result<(), String> {
    let f = ouvrir_racine()?;
    controler_racine_prise(&f, *RACINE_PRISE.lock().unwrap_or_else(|e| e.into_inner()))?;
    let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| "droits de la racine illisibles".to_string())?;
    racine_conforme(&s)
}

/// Le dossier ouvert est celui pris au démarrage (`prise` ; None hors du service) ; identité illisible : Err
pub fn controler_racine_prise(f: &fs::File, prise: Option<IdentiteRacine>) -> Result<(), String> {
    match prise {
        Some(p) if identite_racine(f) != Some(p) => Err("la racine du dossier de données n'est plus celle prise au démarrage".into()),
        _ => Ok(()),
    }
}

/// SDDL de la racine : SYSTEM et administrateurs en contrôle total, lecteurs en lecture et parcours
fn sddl_racine(lecteurs: &[Lecteur]) -> String {
    let mut sddl = SDDL_DOSSIER.to_string();
    for l in lecteurs.iter().filter(|l| sid_valide(&l.sid)) {
        sddl.push_str(&format!("(A;OICI;0x1200a9;;;{})", l.sid)); // lecture et parcours
    }
    sddl
}

/// Pose les droits de la racine PAR SON HANDLE (ouverte sans suivre de lien, chemin final vérifié ; C-1), puis les relit
/// sur ce même handle : SYSTEM et administrateurs en contrôle total, lecteurs en lecture, rien d'autre. La DACL est
/// remplacée en entier (une entrée posée par quelqu'un d'autre ne survit pas)
fn appliquer(lecteurs: &[Lecteur]) -> Result<(), String> {
    let f = ouvrir_racine()?;
    // Même objet que celui pris au démarrage (contrôle horaire compris) : un dossier mis à sa place n'est jamais adopté
    if let Some(prise) = *RACINE_PRISE.lock().unwrap_or_else(|e| e.into_inner()) {
        if identite_racine(&f) != Some(prise) {
            return Err("la racine du dossier de données n'est plus celle prise au démarrage".into());
        }
    }
    crate::natif::poser_droits_handle(&f, &sddl_racine(lecteurs)).map_err(|e| format!("pose du propriétaire ou des droits du dossier refusée ({e})"))?;
    let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| format!("droits de {} illisibles", commun::dossier().display()))?;
    droits_conformes(&s, &[SID_SYSTEME, SID_ADMINISTRATEURS], &sids_lecteurs(lecteurs)).map_err(|e| format!("{} : {e}", commun::dossier().display()))
}

/// Droits de la racine pour les comptes autorisés (mal formés : aucun) ; pas lus (None, D-8) : rien n'est posé, les droits
/// en place sont relus (C-1 : la racine reste vérifiée à chaque passage)
fn poser_lecteurs(lecteurs: Option<&[Lecteur]>) -> Result<(), String> {
    let pose = match lecteurs {
        Some(l) => appliquer(l),
        None => relire_racine(),
    };
    let comptes = lecteurs.map_or(0, |l| sids_lecteurs(l).len());
    if let Some(d) = lecture_rendue(&FERMEE_DEPUIS, comptes, pose.is_ok()) {
        commun::journal(&format!("protection des données : lecture rendue à {comptes} compte(s) autorisé(s) {} ms après le début de la pose des droits au démarrage", d.as_millis()));
    }
    pose
}

/// Racine fermée aux comptes autorisés depuis cet instant (prendre_racine), None une fois leur lecture rendue : mesure
/// seulement, écrite au journal, aucun effet sur les droits
static FERMEE_DEPUIS: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Durée sans lecture à dire, une fois par démarrage : droits posés pour au moins un compte (testé)
pub fn lecture_rendue(fermee: &std::sync::Mutex<Option<std::time::Instant>>, comptes: usize, posee: bool) -> Option<Duration> {
    if comptes == 0 || !posee {
        return None;
    }
    fermee.lock().unwrap_or_else(|e| e.into_inner()).take().map(|d| d.elapsed())
}

/// icacls : avec /C (continuer sur erreur), le code de retour vaut 0 même quand un élément a échoué ;
/// ne jamais s'en servir comme preuve, relire les droits
pub fn icacls(args: &[&str]) -> bool {
    Command::new(crate::natif::systeme32("icacls.exe")).args(args).creation_flags(0x0800_0000).output().map(|s| s.status.success()).unwrap_or(false)
}

fn est_lien(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
}

fn supprimer_lien(p: &Path) {
    // Un lien vers un dossier se supprime comme un dossier vide, sans toucher à sa cible
    let _ = fs::remove_dir(p).or_else(|_| fs::remove_file(p));
}

/// Sort d'un élément du dossier de données au démarrage
#[derive(Debug, PartialEq)]
pub enum Tri {
    Garder,
    SupprimerLien,
    Ecarter,
}

/// Décision pure : seul un élément dont le propriétaire est LU et acceptable est gardé. Un propriétaire
/// illisible (None) ne vaut pas confiance : un compte standard peut le rendre illisible pour SYSTEM (DACL
/// vide), alors que la prise de possession qui suit le rendrait ensuite « propre ».
pub fn trier_element(lien: bool, proprietaire_ok: Option<bool>) -> Tri {
    trier_element_liens(lien, proprietaire_ok, Some(1))
}

/// `trier_element` avec le nombre de liens physiques du fichier (Some(1) pour un dossier) : un fichier à plusieurs liens
/// physiques, ou dont le nombre de liens ne se lit pas, est écarté quel que soit son propriétaire (audit du 2026-11-23,
/// C-2) : un lien dur posé vers un fichier de SYSTEM pris ailleurs porte le propriétaire de ce fichier, et les droits
/// imposés ensuite (icacls /reset) changeraient ceux du fichier d'origine
pub fn trier_element_liens(lien: bool, proprietaire_ok: Option<bool>, liens: Option<u32>) -> Tri {
    if lien {
        Tri::SupprimerLien
    } else if proprietaire_ok == Some(true) && liens == Some(1) {
        Tri::Garder
    } else {
        Tri::Ecarter
    }
}

/// Marqueur de prise en charge de la racine (C-2), écrit par le service après le tri. Il ne prouve plus rien sur la racine
/// (la preuve est dans la clé HKLM) : gardé pour un retour à une version précédente, qui le lit, et pour refuser de
/// reprendre un dossier dont une version précédente n'avait pas fini la prise en charge
pub const MARQUEUR: &str = "prise-en-charge.json";

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub struct PriseEnCharge {
    pub faite: bool,
    pub version: String,
    pub date: String,
}

/// Décision pure (C-2) : dossier sans preuve de création jamais pris en charge par une version précédente (rien n'en est
/// repris) ? `marqueur` : None s'il est absent ou pas de confiance, sinon « faite ». Sans marqueur, un etat.json de
/// confiance (SYSTEM ou Administrateurs, un seul lien physique) désigne le dossier d'une version précédente. Condition
/// nécessaire, jamais suffisante : les droits de la racine, lus avant toute pose, doivent aussi être conformes
/// (decider_prise)
pub fn premiere_prise_en_charge(marqueur: Option<bool>, etat_ancien: bool) -> bool {
    match marqueur {
        Some(faite) => !faite,
        None => !etat_ancien,
    }
}

/// Décision pure : le marqueur est-il laissé en place par le tri ? Seulement un fichier ordinaire, dont le propriétaire est lu
/// et de confiance, à un seul lien physique ; tout autre élément de ce nom (dossier, lien dur, autre propriétaire)
/// empêcherait de l'écrire, et il est mis de côté
pub fn marqueur_epargne(lien: bool, fichier: bool, proprietaire_ok: Option<bool>, liens: Option<u32>) -> bool {
    !lien && fichier && proprietaire_ok == Some(true) && liens == Some(1)
}

/// Nom du dossier de données écarté (pur, testé) : date et identifiant unique, pour qu'un compte standard ne puisse pas
/// poser ce nom d'avance (audit du 2026-11-23)
pub fn nom_ecarte(date: &str, id: &str) -> String {
    format!("deR4Tizer.ecarte-{}-{id}", date.replace([':', ' '], "-"))
}

/// Crée le dossier « ecartes » s'il n'existe pas : avec ses droits dès la création en service, simplement
/// hors service (tests, console, où le propriétaire est l'utilisateur)
fn creer_ecartes(q: &Path) -> Result<(), String> {
    if fs::symlink_metadata(q).is_ok() {
        return Ok(());
    }
    let ok = if crate::natif::est_systeme() { crate::natif::creer_dossier_protege(q, SDDL_DOSSIER) } else { commun::creer_dossier(q).is_ok() };
    if ok { Ok(()) } else { Err(format!("création de {} impossible", q.display())) }
}

/// Déplace un élément sans jamais le supprimer ni en changer le propriétaire : déplacement simple, puis par
/// handle avec le privilège de restauration (droits verrouillés par leur propriétaire). Erreurs détaillées.
fn deplacer_sans_perte(p: &Path, dest: &Path) -> Result<(), String> {
    let mut erreurs = Vec::new();
    match fs::rename(p, dest) {
        Ok(()) => return Ok(()),
        Err(e) => erreurs.push(format!("déplacement : {e}")),
    }
    // Privilège actif sur ce fil et pour ce seul appel. JAMAIS de prise de possession : un élément resté sur
    // place aurait alors un propriétaire de confiance et serait chargé au démarrage suivant.
    match crate::natif::avec_privilege_restauration(|| crate::natif::renommer_par_handle(p, dest)) {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(e)) => erreurs.push(format!("déplacement avec privilège : {e}")),
        Err(e) => erreurs.push(format!("privilège de restauration : {e}")),
    }
    Err(erreurs.join(" ; "))
}

/// Parcourt le contenu sans suivre les liens : liens supprimés, éléments au propriétaire non vérifié (lu par
/// `de_confiance` : natif::proprietaire_de_confiance en service, fourni par les tests) ou à plusieurs liens physiques mis de côté dans `quarantaine`. Jamais de suppression : un élément qui
/// ne peut pas être déplacé reste intact (propriétaire non vérifié, donc jamais lu) et le démarrage passe en échec
/// fermé. Renvoie les chemins écartés (relatifs), avec « IMPOSSIBLE À ÉCARTER » pour les échecs.
pub fn trier_avec(dossier: &Path, racine: &Path, quarantaine: &Path, ecartes: &mut Vec<String>, de_confiance: &dyn Fn(&Path) -> Option<bool>) {
    let relatif = |p: &Path| p.strip_prefix(racine).unwrap_or(p).display().to_string();
    // Ce qu'on ne peut pas examiner n'est pas gardé en silence : échec fermé
    let lecture = match fs::read_dir(dossier) {
        Ok(l) => l,
        Err(e) => return ecartes.push(format!("{} (IMPOSSIBLE À ÉCARTER : contenu illisible : {e})", relatif(dossier))),
    };
    for e in lecture {
        let e = match e {
            Ok(e) => e,
            Err(err) => {
                ecartes.push(format!("{} (IMPOSSIBLE À ÉCARTER : élément illisible : {err})", relatif(dossier)));
                continue;
            }
        };
        let p = e.path();
        if p == quarantaine {
            continue;
        }
        let m = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(err) => {
                ecartes.push(format!("{} (IMPOSSIBLE À ÉCARTER : non inspectable : {err})", relatif(&p)));
                continue;
            }
        };
        let liens = if m.is_dir() { Some(1) } else { crate::natif::nombre_de_liens_chemin(&p) };
        let confiance = de_confiance(&p);
        let mut tri = trier_element_liens(est_lien(&m), confiance, liens);
        // Nom du marqueur à la racine (NTFS ne distingue pas la casse)
        if tri == Tri::Garder && dossier == racine && e.file_name().to_string_lossy().eq_ignore_ascii_case(MARQUEUR)
            && !marqueur_epargne(est_lien(&m), m.is_file(), confiance, liens) {
            tri = Tri::Ecarter;
        }
        match tri {
            Tri::SupprimerLien => {
                supprimer_lien(&p);
                let ok = fs::symlink_metadata(&p).is_err();
                ecartes.push(format!("{} (lien supprimé){}", relatif(&p), if ok { "" } else { " (IMPOSSIBLE À ÉCARTER)" }));
            }
            Tri::Ecarter => {
                let dest = quarantaine.join(format!("{}-{}", commun::nouvel_id(), relatif(&p).replace(['\\', '/'], "_")));
                let r = creer_ecartes(quarantaine).and_then(|_| deplacer_sans_perte(&p, &dest));
                // Échec : l'élément reste tel quel, jamais supprimé ; démarrage en échec fermé
                ecartes.push(match r {
                    Ok(()) => relatif(&p),
                    Err(e) => format!("{} (IMPOSSIBLE À ÉCARTER : {e})", relatif(&p)),
                });
            }
            Tri::Garder if m.is_dir() => trier_avec(&p, racine, quarantaine, ecartes, de_confiance),
            Tri::Garder => {}
        }
    }
}

/// Décision pure (A-4) : élément écarté par le tri du démarrage (texte de trier_avec, relatif à la racine) qui est un fichier
/// d'historique, alertes ou suivi des incidents, déjà mis de côté compris : texte pour SAN-013. Un élément impossible à
/// écarter n'a pas bougé : INT-001 le dit
pub fn historique_ecarte(element: &str) -> Option<String> {
    const LIEN: &str = " (lien supprimé)";
    let nom = element.strip_suffix(LIEN).unwrap_or(element).to_lowercase();
    if nom.contains(['\\', '/']) || !nom.ends_with(".json") {
        return None;
    }
    let historique = ["alertes", "suivi-incidents"].iter().any(|h| nom.strip_prefix(h).is_some_and(|r| r == ".json" || r.starts_with('-')));
    historique.then(|| if element.ends_with(LIEN) { element.to_string() } else { format!("{element} (écarté au démarrage dans ecartes)") })
}

/// Dossier « ecartes » : lui-même soumis à la règle (un compte standard pourrait l'avoir créé d'avance, ou en
/// avoir fait un lien). S'il n'est pas sûr, il est mis de côté sous un autre nom, jamais supprimé ; s'il ne
/// peut pas l'être, échec fermé. Il est ensuite (re)créé avec ses droits au premier élément à écarter.
pub fn preparer_quarantaine_avec(q: &Path, de_confiance: &dyn Fn(&Path) -> Option<bool>) -> Result<(), String> {
    let Ok(m) = fs::symlink_metadata(q) else { return Ok(()) };
    match trier_element(est_lien(&m), de_confiance(q)) {
        Tri::Garder => Ok(()),
        Tri::SupprimerLien => {
            supprimer_lien(q);
            if fs::symlink_metadata(q).is_ok() { Err("le dossier ecartes est un lien impossible à supprimer".into()) } else { Ok(()) }
        }
        Tri::Ecarter => {
            let suspect = q.with_file_name(format!("ecartes-suspect-{}", commun::nouvel_id()));
            deplacer_sans_perte(q, &suspect).map_err(|e| format!("dossier ecartes au propriétaire non vérifié, impossible à mettre de côté ({e})"))
        }
    }
}

/// Échec constaté au démarrage (dossier impossible à écarter…) : la vérification horaire ne peut pas le lever,
/// seul un redémarrage réussi du service le fait
static ECHEC_DEMARRAGE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Décision pure : un élément dont la DACL est protégée (héritage coupé), dont le propriétaire est de
/// confiance et sur lequel aucun autre compte n'a de droit d'écriture a reçu ses propres droits à la
/// création ; il ne doit pas être réinitialisé (ni son contenu). `de_confiance` : SYSTEM et Administrateurs
/// en service. Une entrée de type inconnu empêche de le garder.
pub fn a_garder_tel_quel(s: &crate::natif::Securite, de_confiance: &dyn Fn(&str) -> bool) -> bool {
    s.protege
        && de_confiance(&s.proprietaire)
        && !s.ace_inconnue
        && s.aces.iter().filter(|a| a.autorise).all(|a| de_confiance(&a.sid) || a.masque & DROITS_ECRITURE == 0)
}

/// Réinitialise aux droits hérités le contenu de `dossier`, élément par élément, sans suivre de lien, en
/// laissant intacts (avec leur contenu) les éléments à garder tels quels
pub fn reinitialiser_contenu(dossier: &Path, de_confiance: &dyn Fn(&str) -> bool) {
    let Ok(lecture) = fs::read_dir(dossier) else { return };
    for e in lecture.flatten() {
        let p = e.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if est_lien(&m) || crate::natif::lire_securite(&p).is_some_and(|s| a_garder_tel_quel(&s, de_confiance)) {
            continue;
        }
        icacls(&[&p.to_string_lossy(), "/reset", "/C", "/Q"]);
        if m.is_dir() {
            reinitialiser_contenu(&p, de_confiance);
        }
    }
}

/// Racine non sûre (C-1) : dit au journal d'événements de Windows et dans un compte rendu de %SystemRoot%\Temp (nom
/// unique, créé sans suivre de lien), une fois par raison (le service réessaie : delai_essai)
fn signaler_racine_non_sure(raison: &str) {
    static DERNIERE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let mut d = DERNIERE.lock().unwrap_or_else(|e| e.into_inner());
    if d.as_deref() == Some(raison) {
        return;
    }
    *d = Some(raison.to_string());
    let texte = format!("deR4Tizer : protection des données : ÉCHEC ({raison}). Rien n'est écrit dans {} ni dessous tant que sa racine \
        n'a pas été vérifiée ; la surveillance ne démarre pas ; nouvel essai toutes les 2 s pendant une minute, puis chaque minute. \
        Que faire : fermer le programme qui tient ce dossier ou un fichier dedans (ou redémarrer le poste) ; un lien posé par un autre \
        compte peut aussi être supprimé en administrateur.", commun::dossier().display());
    crate::natif::journal_evenements(&texte, true);
    crate::natif::compte_rendu_systeme("deR4Tizer-protection", &texte);
}

// ------------------------------------------------------------ prise de la racine

/// Clé de la preuve de création de la racine, hors du dossier de données : SYSTEM et administrateurs en contrôle total,
/// Utilisateurs en lecture, héritage coupé
const CLE_PREUVE: &str = r"SOFTWARE\deR4Tizer";
const SDDL_CLE: &str = "O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)";
const VALEUR_RACINE: &str = "Racine";
const VALEUR_ATTENTE: &str = "RacineEnAttente";
const VALEUR_PREPARATION: &str = "RacineEnPreparation";
/// Indicateur : racine écartée alors que sa sauvegarde de la baseline n'est pas reprise (Ecartee). Seul un administrateur le
/// retire (reg delete), une fois les réglages remis à la main : ni le service ni la désinstallation par le paquet ne le font ;
/// desinstaller.ps1 sans -GarderDonnees supprime toute la clé, indicateur compris
const VALEUR_ECARTEE: &str = "RacineEcartee";
/// Annulation de la baseline refusée par la désinstallation en cours (S-05) : la suppression des données, action suivante du
/// paquet dans un autre processus, est alors refusée aussi
const VALEUR_REFUS: &str = "DesinstallationRefusee";
/// Sauvegarde du retour arrière de la baseline (baseline.rs)
const SAUVEGARDE_BASELINE: &str = "baseline-sauvegarde.json";

/// Droits d'une clé qui permettent d'en changer les valeurs, les sous-clés ou les droits
const DROITS_ECRITURE_CLE: u32 = 0x2 | 0x4 | 0x20 // valeur, sous-clé, lien
    | 0x1_0000 | 0x4_0000 | 0x8_0000 // DELETE, WRITE_DAC, WRITE_OWNER
    | 0x0200_0000 | 0x1000_0000 | 0x4000_0000; // MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE

/// Décision pure : la clé de la preuve n'est crue que si SYSTEM ou Administrateurs en est propriétaire et qu'aucun autre
/// compte ne peut l'écrire
pub fn cle_conforme(s: &crate::natif::Securite) -> Result<(), String> {
    if !proprietaire_acceptable(&s.proprietaire) {
        return Err(format!("propriétaire {}", if s.proprietaire.is_empty() { "illisible" } else { &s.proprietaire }));
    }
    if s.ace_inconnue {
        return Err("entrée de droits d'un type inattendu".into());
    }
    match s.aces.iter().find(|a| a.autorise && !a.heritage_seul && a.masque & DROITS_ECRITURE_CLE != 0 && !proprietaire_acceptable(&a.sid)) {
        Some(a) => Err(format!("écriture accordée à {} (masque {:#x})", a.sid, a.masque)),
        None => Ok(()),
    }
}

/// Identité d'un dossier : volume et FILE_ID, gardés d'un renommage à l'autre ; un autre dossier n'a pas la même
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentiteRacine {
    pub volume: u64,
    pub id: [u8; 16],
}

impl IdentiteRacine {
    pub fn texte(&self) -> String {
        format!("{:016x}:{:032x}", self.volume, u128::from_be_bytes(self.id))
    }

    /// Lecture stricte (longueurs comprises) ; None pour tout autre texte, ou un FILE_ID nul ou invalide
    pub fn lire(t: &str) -> Option<IdentiteRacine> {
        let (v, i) = t.split_once(':')?;
        let hexa = |s: &str, n: usize| s.len() == n && s.bytes().all(|o| o.is_ascii_hexdigit());
        if !hexa(v, 16) || !hexa(i, 32) {
            return None;
        }
        IdentiteRacine { volume: u64::from_str_radix(v, 16).ok()?, id: u128::from_str_radix(i, 16).ok()?.to_be_bytes() }.valide()
    }

    fn valide(self) -> Option<IdentiteRacine> {
        (self.id != [0; 16] && self.id != [0xff; 16]).then_some(self)
    }
}

/// Identité lue sur le handle du dossier ; None si le système de fichiers n'en donne pas
pub fn identite_racine(f: &fs::File) -> Option<IdentiteRacine> {
    crate::natif::volume_et_id(f).and_then(|(volume, id)| IdentiteRacine { volume, id }.valide())
}

/// Dossier neuf prêt, copie finie, pas encore à la place de la racine. `ancien` : nom sous lequel l'ancien dossier sera
/// écarté et son identité, notés avant de l'écarter ; un voisin de ce nom et de cette identité l'a donc été par le service
#[derive(Debug, Clone, PartialEq)]
pub struct Attente {
    pub nom: String,
    pub id: IdentiteRacine,
    pub ancien: Option<(String, IdentiteRacine)>,
}

/// Preuve de création lue dans la clé. `enregistree` : une racine a été mise en place par le service (même si sa valeur
/// est devenue illisible : elle ne désigne alors aucun dossier) ; `preparation` : dossier neuf dont la copie n'est pas
/// finie, jamais mis en place
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Preuve {
    pub enregistree: bool,
    pub identite: Option<IdentiteRacine>,
    pub attente: Option<Attente>,
    pub preparation: Option<(String, IdentiteRacine)>,
    pub ecartee: Option<Ecartee>,
    /// Annulation de la baseline refusée à la désinstallation (VALEUR_REFUS)
    pub refus: bool,
}

/// Racine écartée dont la sauvegarde de la baseline n'est pas reprise : nom du dossier écarté et son identité, notés avant de
/// l'écarter. `id` None : valeur présente mais illisible, tenue pour un indicateur (échec fermé) et jamais réécrite
#[derive(Debug, Clone, PartialEq)]
pub struct Ecartee {
    pub nom: String,
    pub id: Option<IdentiteRacine>,
}

/// Indicateur lu dans la clé (pur) : une valeur présente en est toujours un
pub fn lire_ecartee(t: &str) -> Ecartee {
    match lire_nom_et_identite(t, PREFIXE_ECARTE) {
        Some((nom, id)) => Ecartee { nom, id: Some(id) },
        None => Ecartee { nom: format!("{PREFIXE_ECARTE}* (nom illisible)"), id: None },
    }
}

/// Indicateur à noter (pur) : le premier écart reste, c'est lui qui a les origines
pub fn ecartee_a_noter(deja: &Option<Ecartee>, perdue: bool, a_ecarter: &Option<(String, IdentiteRacine)>) -> Option<Ecartee> {
    match (deja, a_ecarter) {
        (Some(_), _) => deja.clone(),
        (None, Some((nom, id))) if perdue => Some(Ecartee { nom: nom.clone(), id: Some(*id) }),
        _ => None,
    }
}

/// Nom du dossier écarté dont la sauvegarde de la baseline n'a pas été reprise ; Err : clé illisible ou non conforme
pub fn racine_ecartee() -> Result<Option<String>, String> {
    Ok(CleMachine.lire()?.ecartee.map(|e| e.nom))
}

/// Où la preuve est lue et écrite (clé HKLM en service, mémoire dans les tests)
pub trait RegistrePreuve {
    /// Clé absente : preuve vide ; clé illisible ou aux droits non conformes : Err (échec fermé)
    fn lire(&self) -> Result<Preuve, String>;
    fn ecrire(&self, p: &Preuve) -> Result<(), String>;
}

/// Préfixe du dossier neuf, créé à côté de la racine
const PREFIXE_NEUF: &str = "deR4Tizer.neuf-";

/// Préfixe du dossier écarté (nom_ecarte)
const PREFIXE_ECARTE: &str = "deR4Tizer.ecarte-";

/// « nom|identité » lu dans la clé (pur) : nom simple au préfixe attendu
pub fn lire_nom_et_identite(t: &str, prefixe: &str) -> Option<(String, IdentiteRacine)> {
    let (nom, id) = t.split_once('|')?;
    let simple = nom.strip_prefix(prefixe).is_some_and(|r| !r.is_empty() && r.bytes().all(|o| o.is_ascii_alphanumeric() || o == b'-'));
    if simple { Some((nom.to_string(), IdentiteRacine::lire(id)?)) } else { None }
}

/// Dossier en attente lu dans la clé (pur) : « nom|identité », suivi ou non de « |nom écarté|identité de l'ancien »
pub fn lire_attente(t: &str) -> Option<Attente> {
    let champs: Vec<&str> = t.split('|').collect();
    let (neuf, ancien) = match champs.as_slice() {
        [n, i] => (format!("{n}|{i}"), None),
        [n, i, e, a] => (format!("{n}|{i}"), Some(lire_nom_et_identite(&format!("{e}|{a}"), PREFIXE_ECARTE)?)),
        _ => return None,
    };
    let (nom, id) = lire_nom_et_identite(&neuf, PREFIXE_NEUF)?;
    Some(Attente { nom, id, ancien })
}

impl Attente {
    pub fn texte(&self) -> String {
        let ancien = self.ancien.as_ref().map(|(n, i)| format!("|{n}|{}", i.texte())).unwrap_or_default();
        format!("{}|{}{ancien}", self.nom, self.id.texte())
    }
}

struct CleMachine;

impl RegistrePreuve for CleMachine {
    fn lire(&self) -> Result<Preuve, String> {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
        let k = match winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(CLE_PREUVE, KEY_READ | KEY_WOW64_64KEY) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Preuve::default()),
            Err(e) => return Err(format!("preuve de création de la racine illisible ({e})")),
        };
        let s = crate::natif::lire_securite_cle(&k).ok_or_else(|| format!("droits de HKLM\\{CLE_PREUVE} illisibles"))?;
        cle_conforme(&s).map_err(|e| format!("HKLM\\{CLE_PREUVE} : {e}"))?;
        let valeur = |nom: &str| match k.get_value::<String, _>(nom) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(String::new()), // autre type : présente, ne désigne rien
        };
        let racine = valeur(VALEUR_RACINE);
        Ok(Preuve {
            enregistree: racine.is_some(),
            identite: racine.and_then(|v| IdentiteRacine::lire(&v)),
            attente: valeur(VALEUR_ATTENTE).and_then(|v| lire_attente(&v)),
            preparation: valeur(VALEUR_PREPARATION).and_then(|v| lire_nom_et_identite(&v, PREFIXE_NEUF)),
            ecartee: valeur(VALEUR_ECARTEE).map(|v| lire_ecartee(&v)),
            refus: valeur(VALEUR_REFUS).is_some(),
        })
    }

    fn ecrire(&self, p: &Preuve) -> Result<(), String> {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_WOW64_64KEY};
        let erreur = |e: &dyn std::fmt::Display| format!("preuve de création de la racine non écrite ({e})");
        let (k, _) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(CLE_PREUVE, KEY_ALL_ACCESS | KEY_WOW64_64KEY).map_err(|e| erreur(&e))?;
        crate::natif::poser_droits_cle(&k, SDDL_CLE).map_err(|e| erreur(&e))?;
        let s = crate::natif::lire_securite_cle(&k).ok_or_else(|| erreur(&"droits illisibles"))?;
        cle_conforme(&s).map_err(|e| erreur(&e))?;
        if let Some(id) = p.identite {
            k.set_value(VALEUR_RACINE, &id.texte()).map_err(|e| erreur(&e))?;
        }
        let textes = [(VALEUR_ATTENTE, p.attente.as_ref().map(Attente::texte)),
            (VALEUR_PREPARATION, p.preparation.as_ref().map(|(n, i)| format!("{n}|{}", i.texte())))];
        for (nom, texte) in textes {
            match texte {
                Some(v) => k.set_value(nom, &v).map_err(|e| erreur(&e))?,
                None => match k.delete_value(nom) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(erreur(&e)),
                    _ => {}
                },
            }
        }
        match &p.ecartee {
            Some(Ecartee { nom, id: Some(id) }) => k.set_value(VALEUR_ECARTEE, &format!("{nom}|{}", id.texte())).map_err(|e| erreur(&e))?,
            Some(_) => {}
            None => match k.delete_value(VALEUR_ECARTEE) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(erreur(&e)),
                _ => {}
            },
        }
        if p.refus {
            k.set_value(VALEUR_REFUS, &"1").map_err(|e| erreur(&e))?;
        } else {
            match k.delete_value(VALEUR_REFUS) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(erreur(&e)),
                _ => {}
            }
        }
        // Relu : une écriture sans effet ne vaut pas preuve
        let relue = self.lire()?;
        if relue.attente != p.attente || relue.preparation != p.preparation || relue.ecartee != p.ecartee || relue.refus != p.refus || (p.identite.is_some() && relue.identite != p.identite) {
            return Err(erreur(&"relecture différente"));
        }
        Ok(())
    }
}

/// Décision pure : ce dossier est-il celui que le service a créé (mis en place, ou en attente de l'être) ?
pub fn racine_reconnue(p: &Preuve, identite: Option<IdentiteRacine>) -> bool {
    identite.is_some() && (identite == p.identite || identite == p.attente.as_ref().map(|a| a.id))
}

/// Ce qui se trouve à la place de la racine, lu sur un handle qui ne suit pas de lien. `conforme` : propriétaire et droits,
/// lus avant toute pose
#[derive(Debug, Clone, PartialEq)]
pub enum EtatRacine {
    Absente,
    Lien,
    /// Fichier
    Autre,
    Dossier { conforme: bool, identite: IdentiteRacine, proprietaire_ok: bool },
}

/// Décision sur la racine
#[derive(Debug, Clone, PartialEq)]
pub enum Prise {
    Garder,
    /// Dossier neuf mis à la place ; `reprise` : les fichiers de l'ancien y sont recopiés ; `attente` : le dossier neuf d'un
    /// essai précédent est déjà prêt
    Remplacer { reprise: bool, attente: bool },
}

/// Décision pure. Gardée : seulement un dossier aux droits conformes ET reconnu par la preuve. Reprise : seulement avec des
/// droits conformes lus avant toute pose, un dossier déjà pris en charge (`ancienne_version`), et sans aucune racine
/// enregistrée (version d'avant la preuve) ou une racine enregistrée lisible qui n'est pas ce dossier (restauration par
/// fichiers, déplacement : autre identifiant, R-1). Une valeur enregistrée illisible ne désigne rien : jamais de reprise.
/// Propriétaire SYSTEM ou Administrateurs exigé par « conforme » : un compte standard ne peut pas le donner à un dossier
/// qu'il crée, un dossier précréé par lui reste écarté sans reprise tant que ses droits restent les siens (un outil de
/// restauration qui les réécrit le rend conforme : le contenu n'est pas jugé, S-R1-1). Dossier en attente (`attente_valide` : identité et droits
/// vérifiés) : mis en place s'il vient de ce processus et de la même décision (`decision_prete` : avec reprise ou non), ou
/// si la racine est absente et que l'ancienne a été écartée par le service (`ancien_ecarte` : arrêt entre les deux
/// renommages) ; sinon refait, l'ancien dossier ayant pu changer depuis (retour à la version précédente)
pub fn decider_prise(etat: &EtatRacine, preuve: &Preuve, attente_valide: bool, ancien_ecarte: bool, decision_prete: Option<bool>, ancienne_version: bool) -> Prise {
    let conforme = match etat {
        EtatRacine::Dossier { conforme, identite, .. } => {
            if *conforme && racine_reconnue(preuve, Some(*identite)) {
                return Prise::Garder;
            }
            *conforme
        }
        _ => false,
    };
    // Ici, un dossier conforme n'est pas reconnu : une identité enregistrée lisible en désigne donc un autre (R-1)
    let reprise = conforme && ancienne_version && (!preuve.enregistree || preuve.identite.is_some());
    let attente = attente_valide && (decision_prete == Some(reprise) || (*etat == EtatRacine::Absente && ancien_ecarte));
    Prise::Remplacer { reprise: reprise && !attente, attente }
}

/// Dossier sans preuve déjà pris en charge par une version précédente ? Lecture qui distingue absent et illisible : seul un
/// fichier absent vaut absent ; refusé par le contrôle (propriétaire, liens), il n'est pas de confiance ; illisible, trop
/// grand ou mal formé : Err (nouvel essai, rien n'est créé ni écarté sur une lecture manquée). `lire` : lecture contrôlée
pub fn deja_prise_en_charge(racine: &Path, lire: &dyn Fn(&Path) -> commun::Lecture) -> Result<bool, String> {
    fn json<T: serde::de::DeserializeOwned>(p: &Path, l: commun::Lecture) -> Result<Option<T>, String> {
        use commun::Lecture;
        match l {
            Lecture::Absent | Lecture::Refusee(_) => Ok(None),
            Lecture::Erreur(e) => Err(format!("{} illisible ({e})", p.display())),
            Lecture::TropGrand => Err(format!("{} trop grand", p.display())),
            Lecture::Octets(o) => std::str::from_utf8(&o).map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).map_err(|e| e.to_string()))
                .map(Some).map_err(|e| format!("{} mal formé ({e})", p.display())),
        }
    }
    let m = racine.join(MARQUEUR);
    let marqueur = json::<PriseEnCharge>(&m, lire(&m))?.map(|p| p.faite);
    let e = racine.join("etat.json");
    let etat = marqueur.is_none() && json::<serde_json::Value>(&e, lire(&e))?.is_some();
    Ok(!premiere_prise_en_charge(marqueur, etat))
}

/// Décision pure : un élément de l'ancien dossier est-il repris ? Propriétaire et droits lus sur son handle : propriétaire de
/// confiance, aucune entrée de type inconnu, aucun droit d'écriture pour un autre compte, un seul lien physique (fichier).
/// Err : laissé dans l'ancien dossier, avec la raison
pub fn decider_reprise(s: Option<&crate::natif::Securite>, dossier: bool, liens: Option<u32>, proprietaire_ok: &dyn Fn(&str) -> bool) -> Result<(), &'static str> {
    let Some(s) = s else { return Err("droits illisibles") };
    if !proprietaire_ok(&s.proprietaire) {
        return Err("propriétaire");
    }
    if s.ace_inconnue {
        return Err("entrée de droits inconnue");
    }
    if s.aces.iter().any(|a| a.autorise && !a.heritage_seul && a.masque & DROITS_ECRITURE != 0 && !proprietaire_ok(&a.sid)) {
        return Err("écriture accordée à un autre compte");
    }
    if !dossier && liens != Some(1) {
        return Err("plusieurs liens physiques, ou nombre illisible");
    }
    Ok(())
}

/// Dossier neuf prêt dans ce processus : avec reprise ou non, ce qu'il faudra dire une fois en place, et les accès en lecture
/// d'autres comptes à rendre alors (chemin relatif, DACL)
#[derive(Debug, Clone)]
pub struct Prete {
    id: IdentiteRacine,
    reprise: bool,
    a_dire: Option<String>,
    droits: Vec<(std::path::PathBuf, String)>,
    /// La sauvegarde de la baseline de l'ancien dossier n'est pas dans le neuf
    perdue: bool,
}

pub type AttentePrete = std::sync::Mutex<Option<Prete>>;

/// Dépendances de la prise de la racine (service, ou tests)
pub struct OutilsPrise<'a> {
    pub registre: &'a dyn RegistrePreuve,
    /// Droits du dossier neuf, dès sa création
    pub sddl: &'a str,
    pub conforme: &'a dyn Fn(&crate::natif::Securite) -> Result<(), String>,
    pub proprietaire_ok: &'a dyn Fn(&str) -> bool,
    /// deja_prise_en_charge ; Err : nouvel essai
    pub ancienne_version: &'a dyn Fn(&Path) -> Result<bool, String>,
    pub prete: &'a AttentePrete,
    /// Appelé entre la mise à l'écart de l'ancien dossier et la mise en place du neuf (tests)
    pub avant_mise_en_place: &'a dyn Fn(),
    /// Arrêt du service demandé : la copie s'interrompt
    pub arret: &'a dyn Fn() -> bool,
    /// Octets libres sur le volume
    pub libre: &'a dyn Fn(&Path) -> Option<u64>,
    /// Dit hors du dossier (journal d'événements), sans attendre la fin
    pub dire: &'a dyn Fn(&str),
    /// Échecs de copie à la suite : espacent les essais (delai_avant_essai)
    pub echecs_copie: &'a std::sync::atomic::AtomicU32,
    /// Chemin de la racine repris entre la mise à l'écart et la mise en place : nouvel essai immédiat (prendre_racine_essais)
    pub collision: &'a std::sync::atomic::AtomicBool,
}

/// Marge laissée libre sur le volume en plus de ce qui est recopié
pub const MARGE_REPRISE: u64 = 200 * 1024 * 1024;

/// Décision pure : assez de place pour recopier `total` octets ?
pub fn espace_suffisant(total: u64, libre: u64) -> bool {
    libre >= total.saturating_add(MARGE_REPRISE)
}

/// Err : droits, identité ou attributs illisibles ; ce qu'on ne peut pas examiner n'est ni gardé ni écarté (nouvel essai)
fn examiner_racine(racine: &Path, o: &OutilsPrise) -> Result<EtatRacine, String> {
    use crate::natif::ErreurOuverture;
    match fs::symlink_metadata(racine) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(EtatRacine::Absente),
        Err(e) => return Err(format!("le dossier de données n'a pas pu être examiné ({e})")),
        Ok(m) if est_lien(&m) => return Ok(EtatRacine::Lien),
        Ok(m) if !m.is_dir() => return Ok(EtatRacine::Autre),
        Ok(_) => {}
    }
    // Lecture des droits seulement : rien n'est posé ici
    match crate::natif::ouvrir_droits(racine) {
        Ok(f) => {
            let s = crate::natif::lire_securite_handle(&f).ok_or("droits du dossier de données illisibles")?;
            let identite = identite_racine(&f).ok_or("identité du dossier de données illisible")?;
            Ok(EtatRacine::Dossier { conforme: (o.conforme)(&s).is_ok(), identite, proprietaire_ok: (o.proprietaire_ok)(&s.proprietaire) })
        }
        Err(ErreurOuverture::Absent) => Ok(EtatRacine::Absente),
        Err(ErreurOuverture::Lien) => Ok(EtatRacine::Lien),
        Err(e) => Err(format!("le dossier de données n'a pas pu être examiné ({e})")),
    }
}

/// Dossier neuf ouvert, aux droits conformes et de l'identité attendue ?
fn neuf_valide(neuf: &Path, id: IdentiteRacine, o: &OutilsPrise) -> bool {
    crate::natif::ouvrir_verifie(neuf, 0x0002_0080, 0x7, true).is_ok_and(|f| {
        identite_racine(&f) == Some(id) && crate::natif::lire_securite_handle(&f).is_some_and(|s| (o.conforme)(&s).is_ok())
    })
}

/// Sauvegarde de la baseline dans l'ancien dossier : présente, ou impossible à examiner. `de_confiance` : propriétaire de la
/// racine lu sur son handle (examiner_racine), de confiance, ou racine reconnue ou aux droits conformes ; sinon, dossier d'un
/// tiers, rien n'y est examiné. Le fichier lui-même n'est jamais ouvert pour ses droits ni son contenu : tenu par un autre
/// programme, il bloquerait la prise de la racine sans échéance (I-01)
fn sauvegarde_presente(racine: &Path, de_confiance: bool) -> bool {
    de_confiance && !fs::symlink_metadata(racine.join(SAUVEGARDE_BASELINE)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Supprime un dossier neuf devenu inutile, s'il est bien celui de cette identité (les liens ne sont pas suivis). Absent, ou
/// autre dossier de ce nom : rien à faire. Err : il reste, avec ce qui y a été copié
fn supprimer_neuf(neuf: &Path, id: IdentiteRacine) -> Result<(), String> {
    match crate::natif::ouvrir_verifie(neuf, 0x80, 0x7, true) {
        Ok(f) if identite_racine(&f) == Some(id) => {}
        Ok(_) | Err(crate::natif::ErreurOuverture::Absent) => return Ok(()),
        Err(e) => return Err(format!("{} non supprimé ({e})", neuf.display())),
    }
    fs::remove_dir_all(neuf).map_err(|e| format!("{} non supprimé ({e}) : à supprimer en administrateur, il contient une copie des données", neuf.display()))
}

/// `supprimer_neuf`, échec dit
fn retirer_neuf(neuf: &Path, id: IdentiteRacine, o: &OutilsPrise) -> bool {
    match supprimer_neuf(neuf, id) {
        Ok(()) => true,
        Err(e) => {
            (o.dire)(&e);
            false
        }
    }
}

/// Crée le dossier neuf, protégé dès sa création, et lit son identité ; un nom déjà pris est une erreur. Sur une erreur, le
/// dossier créé, encore vide, est retiré
fn creer_neuf(racine: &Path, o: &OutilsPrise) -> Result<(std::path::PathBuf, IdentiteRacine), String> {
    let neuf = racine.with_file_name(format!("{PREFIXE_NEUF}{}", commun::nouvel_id()));
    if !crate::natif::creer_dossier_protege(&neuf, o.sddl) {
        return Err(format!("impossible de créer {} avec ses droits", neuf.display()));
    }
    let lire = || -> Result<IdentiteRacine, String> {
        let f = crate::natif::ouvrir_verifie(&neuf, 0x0002_0080, 0x7, true).map_err(|e| format!("{} non ouvert sans lien ({e})", neuf.display()))?;
        let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| format!("droits de {} illisibles", neuf.display()))?;
        (o.conforme)(&s).map_err(|e| format!("{} : {e}", neuf.display()))?;
        identite_racine(&f).ok_or_else(|| format!("identité de {} illisible", neuf.display()))
    };
    match lire() {
        Ok(id) => Ok((neuf, id)),
        Err(e) => match fs::remove_dir(&neuf) {
            Ok(()) => Err(e),
            Err(x) => Err(format!("{e} ; {} non supprimé ({x})", neuf.display())),
        },
    }
}

/// Met à l'écart ce qui se trouve à la place de la racine, par son handle (jamais supprimé, propriétaire inchangé)
fn ecarter_racine(racine: &Path, nom: &str) -> Result<std::path::PathBuf, String> {
    let dest = racine.with_file_name(nom);
    // DELETE, FILE_READ_ATTRIBUTES ; avec le privilège de restauration si ses droits le refusent
    let r = match crate::natif::ouvrir_sans_lien(racine, 0x0001_0080, 0x7, true) {
        Ok(f) => crate::natif::renommer_handle(&f, &dest),
        Err(e) => match crate::natif::avec_privilege_restauration(|| crate::natif::renommer_par_handle(racine, &dest)) {
            Ok(r) => r.map_err(|e2| format!("{e} ; avec privilège : {e2}")),
            Err(e2) => Err(format!("{e} ; privilège de restauration : {e2}")),
        },
    };
    r.map(|()| dest).map_err(|e| format!("le dossier de données en place n'est pas celui du service et n'a pas pu être écarté ({e})"))
}

/// Dossier neuf ouvert pour être renommé (DELETE), chemin final, identité et droits vérifiés : avant toute mise à l'écart,
/// pour que rien d'autre que les deux renommages ne sépare l'ancien dossier du neuf
fn ouvrir_neuf(neuf: &Path, id: IdentiteRacine, o: &OutilsPrise) -> Result<fs::File, String> {
    let f = crate::natif::ouvrir_verifie(neuf, 0x0003_0080, 0x7, true).map_err(|e| format!("{} non ouvert ({e})", neuf.display()))?;
    if identite_racine(&f) != Some(id) {
        return Err(format!("{} n'est plus le dossier créé par le service", neuf.display()));
    }
    let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| format!("droits de {} illisibles", neuf.display()))?;
    (o.conforme)(&s).map_err(|e| format!("{} : {e}", neuf.display()))?;
    Ok(f)
}

/// Met le dossier neuf (ouvrir_neuf) à la place de la racine, sans jamais rien remplacer, puis relit où il est : un chemin
/// réapparu entre-temps est un échec (la racine n'est ni adoptée ni créée à moitié), noté comme collision
fn mettre_en_place(f: fs::File, id: IdentiteRacine, racine: &Path, o: &OutilsPrise) -> Result<(), String> {
    if let Err(e) = crate::natif::renommer_handle(&f, racine) {
        o.collision.store(fs::symlink_metadata(racine).is_ok(), std::sync::atomic::Ordering::SeqCst);
        return Err(format!("{} non mis en place ({e})", racine.display()));
    }
    drop(f);
    let f = crate::natif::ouvrir_verifie(racine, 0x80, 0x7, true).map_err(|e| format!("{} non ouvert sans lien ({e})", racine.display()))?;
    if identite_racine(&f) == Some(id) { Ok(()) } else { Err(format!("{} n'est pas le dossier créé par le service", racine.display())) }
}

/// Essais à la suite quand le chemin de la racine est repris juste avant la mise en place
pub const ESSAIS_IMMEDIATS: u32 = 5;

/// `prendre_racine_avec`, rejouée aussitôt sur une collision (au plus ESSAIS_IMMEDIATS essais) : chaque essai refait tout
/// l'examen ; ce qui a pris la place est écarté par les mêmes règles, jamais adopté. Toute autre erreur est rendue
pub fn prendre_racine_essais(racine: &Path, o: &OutilsPrise, messages: &mut Vec<String>) -> Result<IdentiteRacine, String> {
    use std::sync::atomic::Ordering;
    let mut essai = 1;
    loop {
        o.collision.store(false, Ordering::SeqCst);
        match prendre_racine_avec(racine, o, messages) {
            Err(_) if essai < ESSAIS_IMMEDIATS && o.collision.load(Ordering::SeqCst) => essai += 1,
            r => return r,
        }
    }
}

/// Bilan d'une reprise par copie
#[derive(Debug, Default)]
pub struct BilanReprise {
    pub fichiers: usize,
    /// Éléments laissés dans l'ancien dossier, avec la raison
    pub laisses: Vec<String>,
    /// Accès en lecture d'autres comptes (lecteurs) à rendre une fois le dossier en place : chemin relatif, DACL
    pub droits: Vec<(std::path::PathBuf, String)>,
}

/// Échec de la copie d'un fichier
enum EchecCopie {
    /// Contenu illisible : le fichier est laissé dans l'ancien dossier
    Laisse(String),
    /// La reprise s'arrête (écriture impossible, arrêt du service, fichier tenu par un autre programme)
    Arret(String),
}

/// DACL (« D:… ») d'un SDDL qui commence par un propriétaire
fn dacl_de(sddl: &str) -> Option<&str> {
    sddl.find("D:").and_then(|i| sddl.get(i..))
}

/// Octets des fichiers que la reprise recopiera au plus (liens non suivis, « ecartes » non compris) ; ce qui ne se lit pas
/// n'est pas compté, la copie le dira
fn octets_a_recopier(dossier: &Path, racine: &Path, profondeur: usize) -> u64 {
    let Ok(lecture) = fs::read_dir(dossier) else { return 0 };
    let mut total = 0u64;
    for e in lecture.flatten() {
        if dossier == racine && nom_ecartes(&e.file_name()) {
            continue;
        }
        let Ok(m) = fs::symlink_metadata(e.path()) else { continue };
        if est_lien(&m) {
            continue;
        }
        let n = if !m.is_dir() { m.len() } else if profondeur < PROFONDEUR_REPRISE { octets_a_recopier(&e.path(), racine, profondeur + 1) } else { 0 };
        total = total.saturating_add(n);
    }
    total
}

/// Dossier « ecartes », ou « ecartes-suspect-… » : jamais repris
fn nom_ecartes(nom: &std::ffi::OsStr) -> bool {
    nom.to_string_lossy().to_lowercase().starts_with("ecartes")
}

/// Lecture interrompue par l'arrêt du service
struct LectureInterruptible<'a> {
    f: &'a fs::File,
    arret: &'a dyn Fn() -> bool,
    /// Erreur de lecture de l'original (pas de l'écriture de la copie) : message, passagère
    erreur: Option<(String, bool)>,
}

impl std::io::Read for LectureInterruptible<'_> {
    fn read(&mut self, tampon: &mut [u8]) -> std::io::Result<usize> {
        if (self.arret)() {
            return Err(std::io::Error::other("arrêt du service demandé"));
        }
        let mut f = self.f;
        f.read(tampon).inspect_err(|e| self.erreur = Some((e.to_string(), crate::natif::erreur_passagere(e.raw_os_error()))))
    }
}

/// Profondeur au-delà de laquelle un sous-dossier n'est pas repris
const PROFONDEUR_REPRISE: usize = 32;

/// Recopie `source` (racine de l'ancien dossier ou l'un de ses sous-dossiers) dans `destination`, sans rien déplacer ni
/// modifier : chaque élément est ouvert pour lire ses droits, sans suivre de lien, chemin final vérifié, jugé sur ce handle
/// (decider_reprise), puis son contenu lu sur le même objet, rouvert par handle et sans privilège. Les droits sont ceux du
/// dossier neuf, sauf pour un élément qui a reçu les siens à sa création (a_garder_tel_quel : jeton, secrets, quarantaine),
/// recréé avec eux ; les accès en lecture d'un autre compte ne sont rendus qu'une fois le dossier en place (un lecteur
/// pourrait sinon y tenir un fichier ouvert et empêcher de le renommer). Ce qui n'est pas de confiance ou ne se lit pas, et
/// les dossiers « ecartes », restent dans l'ancien dossier et sont dits. Err : racine illisible, écriture impossible, arrêt du
/// service, ou élément de confiance tenu ouvert sans partage (passager)
fn recopier(source: &Path, racine: &Path, destination: &Path, o: &OutilsPrise, profondeur: usize, bilan: &mut BilanReprise) -> Result<(), String> {
    let relatif = |p: &Path| p.strip_prefix(racine).unwrap_or(p).to_path_buf();
    let lecture = match fs::read_dir(source) {
        Ok(l) => l,
        Err(e) if source == racine || crate::natif::erreur_passagere(e.raw_os_error()) => return Err(format!("reprise : {} illisible ({e})", source.display())),
        Err(e) => {
            bilan.laisses.push(format!("contenu de {} ({e})", relatif(source).display()));
            return Ok(());
        }
    };
    for e in lecture {
        if (o.arret)() {
            return Err("reprise interrompue : arrêt du service demandé".into());
        }
        let e = match e {
            Ok(e) => e,
            Err(e) => {
                bilan.laisses.push(format!("suite de {} ({e})", source.display()));
                continue;
            }
        };
        let (p, dest) = (e.path(), destination.join(e.file_name()));
        let rel = relatif(&p);
        if source == racine && nom_ecartes(&e.file_name()) {
            continue;
        }
        let m = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => {
                bilan.laisses.push(format!("{} ({e})", rel.display()));
                continue;
            }
        };
        if est_lien(&m) {
            bilan.laisses.push(format!("{} (lien)", rel.display()));
            continue;
        }
        let dossier = m.is_dir();
        let f = match crate::natif::ouvrir_droits(&p) {
            Ok(f) => f,
            Err(e) => {
                bilan.laisses.push(format!("{} ({e})", rel.display()));
                continue;
            }
        };
        let s = crate::natif::lire_securite_handle(&f);
        let liens = if dossier { Some(1) } else { crate::natif::nombre_de_liens(&f) };
        let s = match (decider_reprise(s.as_ref(), dossier, liens, o.proprietaire_ok), s) {
            (Ok(()), Some(s)) => s,
            (r, _) => {
                bilan.laisses.push(format!("{} ({})", rel.display(), r.err().unwrap_or("droits illisibles")));
                continue;
            }
        };
        // Droits propres : SDDL de création, et DACL entière à rendre plus tard si d'autres comptes y lisent
        let (mut propres, mut plus_tard) = (None, None);
        if a_garder_tel_quel(&s, o.proprietaire_ok) {
            let Some(sddl) = crate::natif::sddl_par_handle(&f) else {
                bilan.laisses.push(format!("{} (droits illisibles)", rel.display()));
                continue;
            };
            if s.aces.iter().any(|a| a.autorise && !(o.proprietaire_ok)(&a.sid)) {
                plus_tard = dacl_de(&sddl).map(|d| (rel.clone(), d.to_string()));
                let dacl = if dossier { DACL_GARDE_DOSSIER } else { DACL_GARDE_FICHIER };
                // Le propriétaire (lu de confiance) garde l'accès, en plus de SYSTEM et des administrateurs
                let sien = format!("(A;{};FA;;;{})", if dossier { "OICI" } else { "" }, s.proprietaire);
                propres = Some(format!("O:{}{dacl}{sien}", s.proprietaire));
            } else {
                propres = Some(sddl);
            }
        }
        if dossier {
            if profondeur >= PROFONDEUR_REPRISE {
                bilan.laisses.push(format!("{} (trop profond)", rel.display()));
                continue;
            }
            let cree = match &propres {
                Some(sddl) => crate::natif::creer_dossier_protege(&dest, sddl),
                None => commun::creer_dossier(&dest).is_ok(),
            };
            if !cree {
                return Err(format!("reprise : {} non créé", dest.display()));
            }
            bilan.droits.extend(plus_tard);
            recopier(&p, racine, &dest, o, profondeur + 1, bilan)?;
            continue;
        }
        let copie = match crate::natif::rouvrir_contenu(&f) {
            Ok(c) => recopier_fichier(&c, &dest, propres.as_deref(), o.arret),
            Err(crate::natif::ErreurContenu::Tenu(e)) => Err(EchecCopie::Arret(e)),
            Err(crate::natif::ErreurContenu::Autre(e)) => Err(EchecCopie::Laisse(e)),
        };
        match copie {
            Ok(()) => {
                bilan.droits.extend(plus_tard);
                bilan.fichiers += 1;
            }
            Err(EchecCopie::Arret(e)) if !journal_de_mise_a_jour(&rel.to_string_lossy()) => return Err(format!("reprise : {} : {e}", p.display())),
            Err(EchecCopie::Arret(e)) | Err(EchecCopie::Laisse(e)) => {
                if dest.exists() {
                    fs::remove_file(&dest).map_err(|x| format!("reprise : copie partielle de {} non retirée ({x})", p.display()))?;
                }
                bilan.laisses.push(format!("{} ({e})", rel.display()));
            }
        }
    }
    Ok(())
}

/// Journal de Windows Installer (maj\*.log) : tenu ouvert par la mise à jour en cours, son absence est sans effet
fn journal_de_mise_a_jour(relatif: &str) -> bool {
    let r = relatif.to_lowercase();
    r.starts_with("maj\\") && r.ends_with(".log")
}

fn recopier_fichier(f: &fs::File, dest: &Path, droits: Option<&str>, arret: &dyn Fn() -> bool) -> Result<(), EchecCopie> {
    let mut lecture = LectureInterruptible { f, arret, erreur: None };
    let r = if let Some(sddl) = droits {
        crate::natif::copier_protege_depuis(&mut lecture, dest, sddl, &[], &mut |_, _| {}).map(|_| ())
    } else {
        (|| -> std::io::Result<()> {
            let mut sortie = commun::ouvrir_pour_ecrire(fs::OpenOptions::new().write(true).create_new(true), dest)?;
            std::io::copy(&mut lecture, &mut sortie)?;
            // Date d'origine : l'âge de certains fichiers (listes téléchargées) décide de leur renouvellement
            if let Ok(d) = f.metadata().and_then(|m| m.modified()) {
                let _ = sortie.set_modified(d);
            }
            sortie.sync_all()
        })().map_err(|e| e.to_string())
    };
    r.map_err(|e| match lecture.erreur {
        Some((l, false)) => EchecCopie::Laisse(l),
        Some((l, true)) => EchecCopie::Arret(l),
        None => EchecCopie::Arret(e),
    })
}

/// Ancien dossier écarté par le service : le voisin noté avant de l'écarter existe, avec l'identité notée
fn ancien_ecarte(racine: &Path, a: &Attente) -> bool {
    a.ancien.as_ref().is_some_and(|(nom, id)| {
        crate::natif::ouvrir_droits(&racine.with_file_name(nom)).is_ok_and(|f| identite_racine(&f) == Some(*id))
    })
}

/// Prise de la racine : rend l'identité du dossier en place, créé par le service (gardé ou neuf). Err : rien n'est adopté,
/// rien ne doit être écrit dessous ; un nouvel essai reprend où celui-ci s'est arrêté
pub fn prendre_racine_avec(racine: &Path, o: &OutilsPrise, messages: &mut Vec<String>) -> Result<IdentiteRacine, String> {
    use std::sync::atomic::Ordering;
    let mut preuve = o.registre.lire()?;
    // Copie interrompue d'un essai ou d'un démarrage précédent : jamais mise en place, retirée
    if let Some((nom, id)) = preuve.preparation.clone() {
        if retirer_neuf(&racine.with_file_name(nom), id, o) {
            preuve.preparation = None;
            o.registre.ecrire(&preuve)?;
        }
    }
    let mut etat = examiner_racine(racine, o)?;
    if etat == EtatRacine::Lien {
        supprimer_lien(racine);
        if fs::symlink_metadata(racine).is_ok() {
            return Err("le dossier de données est un lien impossible à supprimer".into());
        }
        messages.push("le dossier de données était un lien : supprimé".to_string());
        etat = EtatRacine::Absente;
    }
    // Écart noté mais jamais fait (la même racine est encore là, sa sauvegarde dedans) : rejugé plus bas
    if let EtatRacine::Dossier { identite, .. } = &etat {
        if preuve.ecartee.as_ref().is_some_and(|x| x.id == Some(*identite)) {
            preuve.ecartee = None;
            o.registre.ecrire(&preuve)?;
        }
    }
    let attente = preuve.attente.clone().filter(|a| neuf_valide(&racine.with_file_name(&a.nom), a.id, o));
    let ecarte = attente.as_ref().is_some_and(|a| ancien_ecarte(racine, a));
    // Chemin repris par un autre compte après la mise à l'écart de l'ancien dossier : écarté d'abord, la racine est alors
    // absente et la décision se prend comme telle
    let intrus = match &etat {
        EtatRacine::Autre => true,
        EtatRacine::Dossier { conforme, identite, .. } => !conforme && !racine_reconnue(&preuve, Some(*identite)),
        _ => false,
    };
    let mut neuf_ouvert = None;
    if ecarte && intrus {
        if let Some(a) = &attente {
            neuf_ouvert = Some(ouvrir_neuf(&racine.with_file_name(&a.nom), a.id, o)?);
        }
        let vers = ecarter_racine(racine, &nom_ecarte(&commun::maintenant(), &commun::nouvel_id()))?;
        messages.push(format!("un dossier non créé par le service avait pris la place de la racine : écarté vers {}", vers.display()));
        etat = EtatRacine::Absente;
    }
    let prete = o.prete.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|p| attente.as_ref().is_some_and(|a| a.id == p.id));
    let ancienne = match &etat {
        EtatRacine::Dossier { conforme: true, identite, .. } if (!preuve.enregistree || preuve.identite.is_some()) && !racine_reconnue(&preuve, Some(*identite)) => (o.ancienne_version)(racine)?,
        _ => false,
    };
    // Ancien dossier à écarter : son nom d'écart et son identité sont notés avant
    let a_ecarter = match &etat {
        EtatRacine::Dossier { identite, .. } => Some((nom_ecarte(&commun::maintenant(), &commun::nouvel_id()), *identite)),
        _ => None,
    };
    let (attendue, a_dire, droits) = match decider_prise(&etat, &preuve, attente.is_some(), ecarte, prete.as_ref().map(|p| p.reprise), ancienne) {
        Prise::Garder => {
            let EtatRacine::Dossier { identite: id, .. } = etat else { return Err("racine non examinée".into()) };
            let mut voulue = Preuve { enregistree: true, identite: Some(id), attente: None, preparation: preuve.preparation.clone(), ecartee: preuve.ecartee.clone(), refus: false };
            if let Some(a) = attente.filter(|a| a.id != id) {
                if !retirer_neuf(&racine.with_file_name(&a.nom), a.id, o) {
                    voulue.attente = Some(a); // nouvel essai de suppression au prochain démarrage, jamais mise en place
                }
            }
            if preuve != voulue {
                o.registre.ecrire(&voulue)?;
            }
            return Ok(id);
        }
        Prise::Remplacer { attente: true, .. } => {
            let Some(mut a) = attente else { return Err("dossier en attente disparu".into()) };
            if !ecarte && a_ecarter.is_some() {
                a.ancien = a_ecarter.clone();
                preuve.ecartee = ecartee_a_noter(&preuve.ecartee, prete.as_ref().is_some_and(|p| p.perdue), &a_ecarter);
                o.registre.ecrire(&Preuve { attente: Some(a.clone()), ..preuve.clone() })?;
            }
            match prete {
                Some(p) => (a, p.a_dire, p.droits),
                None => (a, Some("mise en place interrompue, finie à ce démarrage (accès en lecture d'autres comptes à reposer par le service)".to_string()), Vec::new()),
            }
        }
        Prise::Remplacer { reprise, attente: false } => {
            if let Some(a) = attente {
                retirer_neuf(&racine.with_file_name(&a.nom), a.id, o);
            }
            if reprise {
                (o.dire)(&format!("reprise par copie du {} : début ; la surveillance démarre à la fin", origine_reprise(preuve.enregistree)));
                let total = octets_a_recopier(racine, racine, 0);
                let libre = racine.parent().and_then(|p| (o.libre)(p));
                if !libre.is_some_and(|l| espace_suffisant(total, l)) {
                    o.echecs_copie.fetch_add(1, Ordering::SeqCst);
                    return Err(format!("reprise : place insuffisante ou illisible sur le volume ({} Mo à recopier, {} Mo libres)", total >> 20,
                        libre.map_or("?".to_string(), |l| (l >> 20).to_string())));
                }
            }
            // Jugé avant d'écarter : droits lus avant toute pose
            let de_confiance = match &etat {
                EtatRacine::Dossier { conforme, identite, proprietaire_ok } => *conforme || *proprietaire_ok || racine_reconnue(&preuve, Some(*identite)),
                _ => false,
            };
            let presente = a_ecarter.is_some() && sauvegarde_presente(racine, de_confiance);
            let (p, id) = creer_neuf(racine, o)?;
            let nom = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // Noté avant la copie (en préparation : jamais mis en place), puis en attente avant de toucher à l'ancien dossier
            let mut bilan = BilanReprise::default();
            let attendue = Attente { nom: nom.clone(), id, ancien: a_ecarter.clone() };
            let pret = o.registre.ecrire(&Preuve { attente: None, preparation: Some((nom, id)), ..preuve.clone() })
                .and_then(|()| {
                    let copie = if reprise { recopier(racine, racine, &p, o, 0, &mut bilan) } else { Ok(()) };
                    o.echecs_copie.store(if copie.is_ok() { 0 } else { o.echecs_copie.load(Ordering::SeqCst).saturating_add(1) }, Ordering::SeqCst);
                    copie
                })
                .and_then(|()| {
                    // Reprise ou non : perdue si elle n'est pas dans le neuf
                    let perdue = presente && fs::symlink_metadata(p.join(SAUVEGARDE_BASELINE)).is_err();
                    let ecartee = ecartee_a_noter(&preuve.ecartee, perdue, &a_ecarter);
                    o.registre.ecrire(&Preuve { attente: Some(attendue.clone()), preparation: None, ecartee: ecartee.clone(), ..preuve.clone() })
                        .map(|()| (perdue, ecartee))
                });
            let perdue = match pret {
                Ok((perdue, ecartee)) => {
                    preuve.ecartee = ecartee;
                    perdue
                }
                Err(e) => {
                    if retirer_neuf(&p, id, o) {
                        // Au mieux : sinon retiré du registre au prochain essai (dossier absent)
                        let _ = o.registre.ecrire(&Preuve { attente: None, preparation: None, ..preuve.clone() });
                    }
                    return Err(e);
                }
            };
            let a_dire = reprise.then(|| texte_reprise(&bilan, preuve.enregistree));
            *o.prete.lock().unwrap_or_else(|e| e.into_inner()) = Some(Prete { id, reprise, a_dire: a_dire.clone(), droits: bilan.droits.clone(), perdue });
            (attendue, a_dire, bilan.droits)
        }
    };
    // Ouvert et vérifié avant la mise à l'écart : seuls les deux renommages suivent
    let neuf = match neuf_ouvert {
        Some(f) => f,
        None => ouvrir_neuf(&racine.with_file_name(&attendue.nom), attendue.id, o)?,
    };
    let ecart = if etat != EtatRacine::Absente {
        let nom = a_ecarter.map(|(n, _)| n).unwrap_or_else(|| nom_ecarte(&commun::maintenant(), &commun::nouvel_id()));
        Some(ecarter_racine(racine, &nom)?)
    } else {
        None
    };
    (o.avant_mise_en_place)();
    let place = mettre_en_place(neuf, attendue.id, racine, o);
    // L'écart est dit même si la mise en place a échoué
    match (&ecart, &a_dire) {
        (Some(vers), Some(d)) => messages.push(format!("dossier de données remplacé par un dossier créé par le service : {d} ; ancien dossier gardé dans {}", vers.display())),
        (Some(vers), None) => messages.push(format!("le dossier de données en place n'avait pas été créé par le service (ou ses droits avaient changé) : écarté vers {}, \
            rien n'en est repris : configuration, secrets et historique à refaire ; quarantaine (quarantaine.json et ses copies), sauvegarde de la \
            baseline (baseline-sauvegarde.json), réglages d'origine des cartes réseau (filtrage-origine.json) et réponses en cours \
            (reponses.json) restés dans ce dossier s'ils y étaient, jamais relus : ce qu'ils permettaient de remettre est à remettre à la main", vers.display())),
        (None, Some(d)) => messages.push(format!("dossier de données créé par le service : {d}")),
        (None, None) => {}
    }
    if let Some(e) = preuve.ecartee.as_ref().filter(|_| ecart.is_some()) {
        messages.push(format!("sauvegarde de la baseline non reprise (dossier {}) : application et annulation de la baseline refusées tant qu'un administrateur \
            n'a pas remis les réglages à la main et retiré la valeur {VALEUR_ECARTEE} de HKLM\\{CLE_PREUVE}", e.nom));
    }
    place?;
    o.registre.ecrire(&Preuve { enregistree: true, identite: Some(attendue.id), attente: None, preparation: None, ecartee: preuve.ecartee.clone(), refus: false })?;
    *o.prete.lock().unwrap_or_else(|e| e.into_inner()) = None;
    // Accès en lecture d'autres comptes sur les éléments aux droits propres : seulement maintenant, par le handle
    for (rel, dacl) in &droits {
        let r = crate::natif::ouvrir_verifie(&racine.join(rel), ACCES_RACINE, 0x7, true).map_err(|e| e.to_string())
            .and_then(|f| crate::natif::poser_droits_handle(&f, dacl));
        if let Err(e) = r {
            messages.push(format!("accès en lecture d'autres comptes non rendu sur {} ({e})", rel.display()));
        }
    }
    Ok(attendue.id)
}

/// Ce qui est repris : dossier d'une version d'avant la preuve, ou dossier que la preuve ne reconnaît plus (R-1)
fn origine_reprise(enregistree: bool) -> &'static str {
    if enregistree {
        "dossier reconnu par ses droits mais pas par son identifiant (restauration, déplacement, mise à niveau de Windows ?)"
    } else {
        "dossier de données d'une version précédente"
    }
}

fn texte_reprise(b: &BilanReprise, enregistree: bool) -> String {
    let laisses = if b.laisses.is_empty() {
        "aucun élément laissé".to_string()
    } else {
        format!("{} élément(s) non repris : {}", b.laisses.len(), b.laisses.iter().take(20).cloned().collect::<Vec<_>>().join(", "))
    };
    if enregistree {
        format!("{} : fichiers repris, {} fichier(s) recopié(s), {laisses}", origine_reprise(true), b.fichiers)
    } else {
        format!("{} fichier(s) d'une version précédente recopié(s), {laisses}", b.fichiers)
    }
}

/// Racine prise par ce processus (None : pas encore, ou hors service)
static RACINE_PRISE: std::sync::Mutex<Option<IdentiteRacine>> = std::sync::Mutex::new(None);
static ATTENTE_PRETE: AttentePrete = std::sync::Mutex::new(None);
static ARRET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Arrêt du service demandé (gestionnaire de services) : une reprise par copie en cours s'interrompt, sans perte
pub fn demander_arret() {
    ARRET.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Échecs de copie à la suite (service)
static ECHECS_COPIE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Dernier essai arrêté par un chemin de racine repris entre-temps (service)
static COLLISION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Décision pure : délai après `n` échecs de copie à la suite (chaque essai relit et recopie tout) ; None : aucun échec
pub fn delai_apres_copie(n: u32) -> Option<Duration> {
    match n {
        0 => None,
        1 => Some(Duration::from_secs(10)),
        2 => Some(Duration::from_secs(30)),
        3 => Some(Duration::from_secs(60)),
        _ => Some(Duration::from_secs(300)),
    }
}

/// Délai avant le prochain essai de prise de la racine
pub fn delai_avant_essai(essais: u32) -> Duration {
    delai_apres_copie(ECHECS_COPIE.load(std::sync::atomic::Ordering::SeqCst)).unwrap_or_else(|| delai_essai(essais))
}

/// Décision pure : délai avant le prochain essai de prise de la racine, hors échec de copie. Court la première minute (pendant une mise à jour,
/// Windows Installer tient son journal ouvert dans l'ancien dossier quelques secondes), puis chaque minute
pub fn delai_essai(essais: u32) -> Duration {
    Duration::from_secs(if essais < 30 { 2 } else { 60 })
}

/// Décision pure : reprise par copie possible à ce démarrage ? Dossier présent, et aucune racine enregistrée ou une identité
/// enregistrée lisible qui n'est pas la sienne (R-1, même condition que decider_prise ; ses droits ne sont pas lus ici :
/// s'annoncer en marche plus tôt est sans risque). Identité du dossier illisible : annoncée
pub fn reprise_possible(preuve: &Preuve, present: bool, identite: Option<IdentiteRacine>) -> bool {
    present && (!preuve.enregistree || (preuve.identite.is_some() && !racine_reconnue(preuve, identite)))
}

/// Reprise par copie possible à ce démarrage (reprise_possible) : elle peut durer. Identité lue par un handle qui ne suit
/// pas de lien et ne pose rien
pub fn reprise_a_prevoir() -> bool {
    crate::natif::est_systeme() && fs::symlink_metadata(commun::dossier()).is_ok() && CleMachine.lire().is_ok_and(|p| {
        reprise_possible(&p, true, crate::natif::ouvrir_droits(commun::dossier()).ok().and_then(|f| identite_racine(&f)))
    })
}

/// Taille lue au plus de etat.json et du marqueur d'une version précédente
const TAILLE_PREUVE_ANCIENNE: u64 = 64 * 1024 * 1024;

/// Prise de la racine en service, puis droits posés et relus par son handle : plus personne d'autre ne peut y créer quoi
/// que ce soit. Err : racine non sûre, rien ne doit être écrit dessous
fn prendre_racine(racine: &Path, messages: &mut Vec<String>) -> Result<(), String> {
    let outils = OutilsPrise {
        registre: &CleMachine,
        sddl: SDDL_DOSSIER,
        conforme: &racine_conforme,
        proprietaire_ok: &proprietaire_acceptable,
        ancienne_version: &|r| deja_prise_en_charge(r, &|p| commun::lire_controle_avec(p, true, false, false, TAILLE_PREUVE_ANCIENNE, &proprietaire_acceptable)),
        prete: &ATTENTE_PRETE,
        avant_mise_en_place: &|| {},
        arret: &|| ARRET.load(std::sync::atomic::Ordering::SeqCst),
        libre: &crate::natif::espace_libre,
        dire: &|m| crate::natif::journal_evenements(&format!("deR4Tizer : protection des données : {m}"), false),
        echecs_copie: &ECHECS_COPIE,
        collision: &COLLISION,
    };
    let id = prendre_racine_essais(racine, &outils, messages)?;
    *RACINE_PRISE.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
    // Par le handle : propriétaire puis droits, plus personne d'autre ne peut y créer quoi que ce soit
    *FERMEE_DEPUIS.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
    appliquer(&[])
}

/// Délai au-delà duquel une prise de la racine qui ne rend pas la main est dite (J-02)
pub const DELAI_PRISE: Duration = Duration::from_secs(60);

/// Délai laissé à la prise pour s'interrompre d'elle-même quand l'arrêt du service est demandé (Windows Installer attend 30 s)
pub const DELAI_ARRET_PRISE: Duration = Duration::from_secs(15);

/// Garde d'une prise de la racine en cours ; relâchée (Drop), ses actions ne peuvent plus avoir lieu
pub struct GardePrise(std::sync::Arc<std::sync::Mutex<bool>>);

impl Drop for GardePrise {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }
}

/// Fil de garde d'une prise de la racine (J-02, A1-04) : une ouverture ou un renommage peut attendre un autre programme sans
/// échéance. Au-delà de `delai`, `dire` une fois ; arrêt demandé et prise encore en cours après `grace`, `arreter`. Les deux
/// ne touchent pas au dossier, et n'ont jamais lieu une fois la garde relâchée. La prise elle-même n'est ni interrompue ni
/// tenue pour faite : échec fermé
pub fn garder_prise(delai: Duration, grace: Duration, arret: impl Fn() -> bool + Send + 'static, dire: impl Fn() + Send + 'static,
                    arreter: impl Fn() + Send + 'static) -> GardePrise {
    let finie = std::sync::Arc::new(std::sync::Mutex::new(false));
    let garde = GardePrise(finie.clone());
    let pas = delai.min(grace).min(Duration::from_secs(1)) / 4;
    let lance = std::thread::Builder::new().name("garde-prise".into()).spawn(move || {
        let debut = std::time::Instant::now();
        let mut dit = false;
        let mut demande: Option<std::time::Instant> = None;
        loop {
            std::thread::sleep(pas);
            // Tenu pendant l'action : la garde ne se relâche pas au milieu
            let f = finie.lock().unwrap_or_else(|e| e.into_inner());
            if *f {
                return;
            }
            if !dit && debut.elapsed() >= delai {
                dit = true;
                dire();
            }
            if arret() && demande.get_or_insert_with(std::time::Instant::now).elapsed() >= grace {
                arreter();
                return;
            }
        }
    });
    if let Err(e) = lance {
        crate::natif::journal_evenements(&format!("deR4Tizer : protection des données : prise du dossier non surveillée ({e})"), true);
    }
    garde
}

/// Prise qui ne rend pas la main (garder_prise) : dite au journal d'événements et dans %SystemRoot%\Temp, une fois par démarrage,
/// sans toucher au dossier de données
pub fn signaler_prise_longue() {
    static DITE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if DITE.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let texte = format!("deR4Tizer : protection des données : la prise du dossier {} n'est pas finie après {} s (copie d'une version précédente encore en \
        cours, ou dossier ou fichier tenu par un autre programme). La surveillance ne démarre pas tant qu'elle dure. Que faire : attendre si \
        une copie est en cours ; sinon fermer le programme qui tient ce dossier ou un fichier dedans, ou redémarrer le poste.", commun::dossier().display(), DELAI_PRISE.as_secs());
    crate::natif::journal_evenements(&texte, true);
    crate::natif::compte_rendu_systeme("deR4Tizer-protection", &texte);
}

/// Arrêt du service demandé pendant la prise de la racine
pub fn arret_demande() -> bool {
    ARRET.load(std::sync::atomic::Ordering::SeqCst)
}

/// Démarrage du service, avant toute lecture du dossier de données. Faux si la racine n'est pas sûre (C-1) : rien n'a été
/// écrit dessous, le service réessaie (delai_essai) avant de démarrer la surveillance (main.rs)
pub fn securiser() -> bool {
    if !crate::natif::est_systeme() {
        let _ = crate::commun::creer_dossiers(commun::dossier());
        return true;
    }
    // Chaque essai est un démarrage : un échec d'un essai précédent ne survit pas à un essai réussi
    *ECHEC_DEMARRAGE.lock().unwrap() = None;
    commun::definir_racine_verifiee(false);
    *RACINE_PRISE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let racine = commun::dossier().clone();
    let mut messages = Vec::new();
    if let Err(e) = prendre_racine(&racine, &mut messages) {
        // Racine non sûre : ni journal, ni état, ni droits par le chemin ; l'échec est dit hors du dossier
        commun::definir_echec_protection(Some(e.clone()));
        // Ce qui a déjà été fait (ancien dossier écarté) est dit même si la suite a échoué
        for m in &messages {
            crate::natif::journal_evenements(&format!("deR4Tizer : protection des données : {m}"), false);
        }
        signaler_racine_non_sure(&e);
        return false;
    }
    // Racine remplacée ou lien supprimé : dit aussi hors du dossier
    for m in &messages {
        crate::natif::journal_evenements(&format!("deR4Tizer : protection des données : {m}"), false);
    }
    commun::definir_racine_verifiee(true);
    let resultat = imposer(&racine, &mut messages);
    // Tout échec du démarrage reste acquis jusqu'au prochain démarrage : la vérification horaire, qui ne revoit
    // que la racine, ne doit pas le lever (le contenu, lui, n'a pas été traité)
    if let Err(e) = &resultat {
        *ECHEC_DEMARRAGE.lock().unwrap() = Some(e.clone());
    }
    for m in messages {
        commun::journal(&format!("protection des données : {m}"));
    }
    let _ = publier(resultat);
    true
}

/// Échec fermé : tant que la protection n'est pas vérifiée, aucun fichier de configuration ou de secret n'est
/// chargé (commun::lire_fichier), et l'échec est affiché dans l'interface (etat.json)
/// Décision pure : un échec du démarrage l'emporte sur le résultat d'une vérification ultérieure
pub fn combiner(echec_demarrage: Option<String>, resultat: Result<(), String>) -> Result<(), String> {
    match echec_demarrage {
        Some(e) => Err(e),
        None => resultat,
    }
}

fn publier(resultat: Result<(), String>) -> Option<String> {
    match combiner(ECHEC_DEMARRAGE.lock().unwrap().clone(), resultat) {
        Ok(()) => {
            commun::definir_echec_protection(None);
            None
        }
        Err(e) => {
            commun::journal(&format!("protection des données : ÉCHEC ({e}) : configuration et secrets ignorés, valeurs par défaut"));
            commun::definir_echec_protection(Some(e.clone()));
            Some(e)
        }
    }
}

/// Alerte critique locale à l'entrée en échec. Elle reste sur le poste : les secrets de remontée sont
/// ignorés en échec fermé (limite connue)
pub fn alerte_echec(raison: &str) -> commun::Alerte {
    commun::Alerte {
        regle: crate::regles::INT_001.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        score: 10,
        processus: "deR4Tizer".into(),
        chemin: commun::dossier().display().to_string(),
        destination: "protection du dossier de données".into(),
        raisons: format!("PROTECTION DU DOSSIER DE DONNÉES EN ÉCHEC : {raison}. Configuration, apprentissage, blocages, \
            quarantaine et secrets sont ignorés (valeurs par défaut) ; la détection continue. Cette alerte n'est pas remontée \
            au prestataire. Que faire : regarder le journal (éléments écartés ou impossibles à écarter), fermer le programme \
            qui tient le fichier, puis redémarrer le service deR4Tizer."),
        ..Default::default()
    }
}

/// Marqueur de prise en charge lu (C-2) : Some(faite) s'il est de confiance (lecture contrôlée : propriétaire, un seul lien
/// physique) et lisible, None sinon
fn lire_marqueur(racine: &Path) -> Option<bool> {
    commun::lire_fichier_proprietaire(&racine.join(MARQUEUR))
        .and_then(|t| serde_json::from_str::<PriseEnCharge>(t.trim_start_matches('\u{feff}')).ok())
        .map(|p| p.faite)
}

fn ecrire_marqueur(faite: bool) -> Result<(), String> {
    commun::ecrire(MARQUEUR, &PriseEnCharge { faite, version: commun::VERSION.into(), date: commun::maintenant() })
}

/// Contenu de la racine, une fois la racine prise et ses droits posés par handle (prendre_racine) : elle a été créée par le
/// service, son contenu est jugé élément par élément
fn imposer(racine: &Path, messages: &mut Vec<String>) -> Result<(), String> {
    let quarantaine = racine.join("ecartes");
    preparer_quarantaine_avec(&quarantaine, &crate::natif::proprietaire_de_confiance)?;
    // Quarantaine : reprise des transactions interrompues, puis copies d'avant la 4.3 (propriétaire de
    // l'utilisateur) recopiées avec leurs droits avant le tri, qui sinon les écarterait (restauration impossible)
    messages.extend(crate::reponse::reprendre_et_migrer_quarantaine_service());
    let mut ecartes = Vec::new();
    trier_avec(racine, racine, &quarantaine, &mut ecartes, &crate::natif::proprietaire_de_confiance);
    if !ecartes.is_empty() {
        messages.push(format!("{} élément(s) d'un autre propriétaire, à plusieurs liens physiques ou lien(s) écarté(s) vers ecartes : {}", ecartes.len(),
            ecartes.iter().take(20).cloned().collect::<Vec<_>>().join(", ")));
    }
    ecartes.iter().filter_map(|e| historique_ecarte(e)).for_each(commun::noter_historique_mis_de_cote);
    if ecartes.iter().any(|e| e.contains("IMPOSSIBLE")) {
        return Err("un élément d'un autre propriétaire n'a pas pu être écarté".into());
    }
    // Dossier « maj » : le script de mise à jour y écrit son compte rendu d'échec, même si la racine vient d'être créée
    if let Err(e) = commun::creer_dossiers(racine.join("maj")) {
        messages.push(format!("dossier maj non créé ({e})"));
    }
    // Après le tri : plus rien à sa place n'empêche de l'écrire
    if lire_marqueur(racine) != Some(true) {
        ecrire_marqueur(true).map_err(|e| format!("marqueur de prise en charge non écrit ({e})"))?;
    }
    // Tout ce qui reste appartient à SYSTEM ou aux administrateurs (vérifié par trier). Contenu : droits
    // hérités du dossier, sauf ce qui a reçu ses propres droits à la création (DACL protégée et propriétaire
    // de confiance : jeton, secrets, copies de quarantaine, dossiers de repli). Avec /C, icacls rend 0 même en
    // cas d'échec : son code n'est pas une preuve, seules les relectures de droits en sont une
    reinitialiser_contenu(racine, &proprietaire_acceptable);
    crate::notifications::preparer_dossier()?;
    crate::api::proteger_jeton()?;
    let lecteurs = lecteurs();
    if !matches!(lecteurs, Lecteurs::Lus(_)) {
        retirer_lecteurs(racine, crate::incidents::DOSSIER_CHRONOLOGIES)?;
    }
    poser_lecteurs(lecteurs.a_servir())
}

/// Désinstallation sans GARDER_DONNEES (lot A, point 4 accordé le 2026-11-23) : le contenu du dossier de données est
/// supprimé, mais la racine est GARDÉE, vide, à SYSTEM et aux administrateurs (propriétaire Administrateurs, héritage
/// coupé, sans les comptes lecteurs) : un compte standard ne peut ni la supprimer ni y poser une jonction entre la
/// désinstallation et une réinstallation (essai en VM du 2026-11-23 : après une désinstallation qui l'effaçait, une
/// jonction posée à sa place recevait les écritures du service réinstallé). Une racine qui est un lien est supprimée
/// (le lien seul, jamais sa cible) puis recréée vide et protégée ; une racine d'un autre propriétaire n'est pas
/// touchée (le service la mettra de côté). Rien n'est suivi : chaque élément est supprimé sans traverser de lien.
/// Une racine qui n'est pas celle de la preuve de création est laissée telle quelle, et c'est dit (sans preuve du tout,
/// version précédente ou service jamais démarré : son propriétaire décide). La preuve est gardée avec la racine : une
/// réinstallation la reconnaît. Plusieurs essais (un fichier peut rester ouvert quelques instants après l'arrêt du service). Exception (audit du
/// 2026-11-23, A-4-3) : une quarantaine non vide est gardée, réservée à SYSTEM et aux administrateurs
/// (garder_la_quarantaine). Ok : compte rendu (texte_desinstallation) et vrai s'il doit être écrit hors de la sortie
/// (quarantaine gardée, ou supprimée faute de droits vérifiés)
pub fn vider_racine() -> Result<(String, bool), String> {
    let racine = commun::dossier();
    let preuve = CleMachine.lire()?;
    // Sans preuve de création (S-05) : refus, ou racine tenue jusqu'à la fin
    // Lien (K-01) : relu, retiré, et la racine doit alors être absente. Sinon, un lien apparu depuis le contrôle n'est pas retiré
    let (tenue, lien_retire) = match controler_vidage(racine, &CleMachine, &preuve, &|f| controler_racine_44(f, racine))? {
        Vidage::Suite(t) => (t, false),
        Vidage::Lien => {
            retirer_lien_racine(racine)?;
            (None, true)
        }
    };
    let absente = fs::symlink_metadata(racine).is_err();
    if absente && !crate::natif::creer_dossier_protege(racine, SDDL_DOSSIER) {
        return Err(format!("{} : racine vide et protégée impossible à créer", racine.display()));
    }
    // Racine tenue : le handle même qui a été contrôlé, jamais rouvert par son chemin
    let (f, tenue) = match tenue {
        Some(t) => (t.try_clone().map_err(|e| format!("racine tenue non dupliquée ({e})"))?, Some(t)),
        None => (ouvrir_racine()?, None),
    };
    let identite = identite_racine(&f);
    // Non tenue : absente, ou reconnue ; un dossier apparu depuis le contrôle n'est jamais jugé sur son seul propriétaire (K-01)
    if !absente && tenue.is_none() && !racine_reconnue(&preuve, identite) {
        return Err(format!("{} n'a pas été créé par le service : contenu laissé, sauvegarde de la baseline comprise (le service le mettra de côté)", racine.display()));
    }
    let s = crate::natif::lire_securite_handle(&f).ok_or_else(|| format!("droits de {} illisibles", racine.display()))?;
    if !proprietaire_acceptable(&s.proprietaire) {
        return Err(format!("{} appartient à {} : contenu laissé, sauvegarde de la baseline comprise (le service le mettra de côté)", racine.display(), s.proprietaire));
    }
    // Dossiers neufs d'une mise à niveau interrompue : ils contiennent une copie des données, ils partent avec elles
    let neufs = preuve.attente.iter().map(|a| (&a.nom, a.id)).chain(preuve.preparation.iter().map(|(n, i)| (n, *i)));
    let neufs_restes: Vec<String> = neufs.filter(|(_, id)| Some(*id) != identite)
        .filter_map(|(nom, id)| supprimer_neuf(&racine.with_file_name(nom), id).err()).collect();
    if let Some(p) = preuve_apres_vidage(&preuve, identite, absente, !neufs_restes.is_empty()) {
        CleMachine.ecrire(&p)?;
    }
    // Droits de la racine gardée, par le handle : SYSTEM et administrateurs seulement
    crate::natif::poser_droits_handle(&f, SDDL_DOSSIER).map_err(|e| format!("droits de la racine gardée refusés ({e})"))?;
    drop(f);
    // Quarantaine (audit du 2026-11-23, A-4-3) : gardée si elle contient au moins une copie et que tout ce qui est gardé
    // est vérifié réservé à SYSTEM et aux administrateurs ; sinon supprimée avec le reste (échec fermé)
    let garde = garder_la_quarantaine(racine);
    let gardee = matches!(garde, Ok(g) if g.copies > 0);
    let mut restes = Vec::new();
    for essai in 0..10 {
        restes = vider_contenu(racine, &|nom| garde_a_la_racine(nom, gardee));
        if restes.is_empty() {
            break;
        }
        if essai < 9 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    drop(tenue);
    if !restes.is_empty() {
        return Err(format!("suppression du contenu de {} incomplète : {}", racine.display(), restes.into_iter().take(10).collect::<Vec<_>>().join(" ; ")));
    }
    // Sans preuve, l'annulation a été refusée à cause du lien : rien d'autre n'a été fait
    let lien_sans_preuve = lien_retire && !preuve.enregistree;
    let mut texte = if lien_sans_preuve {
        format!("lien retiré à la place de la racine (sa cible n'a pas été touchée) ; baseline non annulée, aucune donnée supprimée ; racine {} recréée, \
            vide, réservée à SYSTEM et aux administrateurs", racine.display())
    } else {
        texte_desinstallation(&racine.display().to_string(), &garde)
    };
    for n in &neufs_restes {
        texte.push_str(&format!(" ; ATTENTION : {n}"));
    }
    let a_cote = texte_ecartes(racine);
    texte.push_str(&a_cote);
    Ok((texte, garde != Ok(QuarantaineGardee::default()) || !neufs_restes.is_empty() || !a_cote.is_empty() || lien_sans_preuve))
}

/// Accès de la racine tenue pendant une désinstallation : ceux d'ACCES_RACINE, et FILE_LIST_DIRECTORY (sans lui, le partage
/// refusé ne s'appliquerait pas)
const ACCES_TENUE: u32 = ACCES_RACINE | 0x1;

/// Racine à la désinstallation (S-05, option C du mainteneur). Ok(None) : absente, ou reconnue par la preuve de création, rien
/// ne change. Ok(Some) : sans preuve, mais `controle` réussi sur ce handle, gardé ouvert sans partage de suppression pendant
/// toute l'action : le dossier ne peut être ni renommé ni remplacé. Err : lien, illisible, autre dossier que celui de la
/// preuve, tout écart : rien n'est annulé ni vidé
pub fn tenir_racine(racine: &Path, preuve: &Preuve, controle: &dyn Fn(&fs::File) -> Result<(), String>) -> Result<Option<fs::File>, String> {
    let refus = |e: String| format!("{} n'a pas été pris en charge par le service ({e}) : baseline non annulée, contenu laissé", racine.display());
    match fs::symlink_metadata(racine) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refus(e.to_string())),
        // Lien à la place d'une racine enregistrée : comme avant (retiré, jamais traversé)
        Ok(m) if est_lien(&m) && preuve.enregistree => return Ok(None),
        Ok(m) if est_lien(&m) => return Err(refus("lien".into())),
        Ok(_) => {}
    }
    let f = crate::natif::ouvrir_droits(racine).map_err(|e| refus(e.to_string()))?;
    if racine_reconnue(preuve, identite_racine(&f)) {
        return Ok(None);
    }
    drop(f);
    if preuve.enregistree {
        return Err(refus("autre dossier que celui créé par le service".into()));
    }
    let f = crate::natif::ouvrir_verifie(racine, ACCES_TENUE, 0x3, true).map_err(|e| refus(e.to_string()))?;
    controle(&f).map_err(refus)?;
    Ok(Some(f))
}

/// Note ou retire le refus d'annuler, pour la suppression des données qui suit
pub fn noter_refus(registre: &dyn RegistrePreuve, preuve: &Preuve, refus: bool) -> Result<(), String> {
    if preuve.refus == refus { Ok(()) } else { registre.ecrire(&Preuve { refus, ..preuve.clone() }) }
}

/// Annulation de la baseline à la désinstallation : `annuler` n'est appelé que si `tenir_racine` le permet, et la racine reste
/// tenue jusqu'à sa fin ; un refus est noté dans la clé. Sans preuve de création (J-01) : `drapeau` (racine vérifiée pour ce
/// processus, sinon la sauvegarde ne s'écrit pas) vrai seulement tant qu'elle est tenue ; refus noté avant de commencer et
/// retiré seulement si l'annulation est complète, pour que rien ne soit vidé après une annulation incomplète ou interrompue
pub fn annuler_sous_tenue(racine: &Path, registre: &dyn RegistrePreuve, controle: &dyn Fn(&fs::File) -> Result<(), String>,
                          drapeau: &dyn Fn(bool), annuler: &dyn Fn() -> Result<(String, bool), String>) -> Result<(String, bool), String> {
    let preuve = registre.lire()?;
    let tenue = match tenir_racine(racine, &preuve, controle) {
        Ok(f) => noter_refus(registre, &preuve, f.is_some()).map(|()| f)?,
        Err(e) => return Err(match noter_refus(registre, &preuve, true) {
            Ok(()) => e,
            Err(x) => format!("{e} ; refus non noté ({x})"),
        }),
    };
    if tenue.is_none() {
        return annuler();
    }
    drapeau(true);
    let r = annuler();
    drapeau(false);
    let r = match r {
        Ok((texte, true)) => Ok(match noter_refus(registre, &Preuve { refus: true, ..preuve }, false) {
            Ok(()) => (texte, true),
            Err(x) => (format!("{texte} ; suppression des données refusée ensuite ({x})"), false),
        }),
        r => r,
    };
    drop(tenue);
    r
}

/// `annuler_sous_tenue` du service : clé de la machine, droits exacts d'une 4.4
pub fn annuler_a_la_desinstallation(annuler: &dyn Fn() -> Result<(String, bool), String>) -> Result<(String, bool), String> {
    let racine = commun::dossier();
    annuler_sous_tenue(racine, &CleMachine, &|f| controler_racine_44(f, racine), &commun::definir_racine_verifiee, annuler)
}

/// Supprime un fichier du dossier de données par son handle (N-01) : ouvert sans suivre de lien, chemin final vérifié (donc
/// jamais à travers une racine remplacée par un lien), un seul lien physique, propriétaire de confiance en service. Absent : Ok
pub fn supprimer_verifie(chemin: &Path) -> Result<(), String> {
    let erreur = |e: &dyn std::fmt::Display| format!("{} non supprimé ({e})", chemin.display());
    // DELETE, READ_CONTROL, FILE_READ_ATTRIBUTES
    let f = match crate::natif::ouvrir_verifie(chemin, 0x0003_0080, 0x7, false) {
        Ok(f) => f,
        Err(crate::natif::ErreurOuverture::Absent) => return Ok(()),
        Err(e) => return Err(erreur(&e)),
    };
    if crate::natif::nombre_de_liens(&f) != Some(1) {
        return Err(erreur(&"plusieurs liens physiques, ou nombre illisible"));
    }
    if crate::natif::est_systeme() && !crate::natif::proprietaire_par_handle(&f).is_some_and(|s| proprietaire_acceptable(&s)) {
        return Err(erreur(&"propriétaire"));
    }
    crate::natif::supprimer_nom_par_handle(&f).map_err(|e| erreur(&e))
}

/// Fichier de marque du dossier de données, par la lecture contrôlée (propriétaire, un lien physique, lien jamais suivi) et à
/// son chemin final exact : absent (Ok(false)), présent et de confiance (Ok(true)), ou refusé ou illisible (Err)
pub fn marque_presente(chemin: &Path) -> Result<bool, String> {
    match crate::natif::ouvrir_verifie(chemin, 0x80, 0x7, false) {
        Ok(_) => {}
        Err(crate::natif::ErreurOuverture::Absent) => return Ok(false),
        Err(e) => return Err(e.to_string()),
    }
    match commun::lire_controle_avec(chemin, crate::natif::est_systeme(), false, false, 4096, &proprietaire_acceptable) {
        commun::Lecture::Octets(_) => Ok(true),
        commun::Lecture::Absent => Ok(false),
        commun::Lecture::Refusee(e) => Err(e.into()),
        commun::Lecture::Erreur(e) => Err(e),
        commun::Lecture::TropGrand => Err("trop grand".into()),
    }
}

/// Racine tenue pour le nettoyage de la désinstallation, jusqu'à ce que cette valeur soit relâchée ; le drapeau est remis à
/// faux avant (les champs sont relâchés après `drop`)
pub struct RacineTenue<'a> {
    _f: fs::File,
    drapeau: Option<&'a dyn Fn(bool)>,
}

impl Drop for RacineTenue<'_> {
    fn drop(&mut self) {
        if let Some(d) = self.drapeau {
            d(false);
        }
    }
}

/// Racine lisible et modifiable par le nettoyage de la désinstallation (N-01), avec la règle de S-05 (`tenir_racine`) : Ok(None)
/// absente ; Err : lien (même avec une preuve), refus ou illisible, rien n'y est lu ni supprimé. Sans preuve mais acceptée :
/// `drapeau` (racine vérifiée pour ce processus, N-02) vrai tant qu'elle est tenue. Prouvée : rouverte sans lien et reconnue,
/// tenue si personne n'en empêche
pub fn tenir_pour_nettoyer<'a>(racine: &Path, registre: &dyn RegistrePreuve, controle: &dyn Fn(&fs::File) -> Result<(), String>,
                               drapeau: &'a dyn Fn(bool)) -> Result<Option<RacineTenue<'a>>, String> {
    match fs::symlink_metadata(racine) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{} : {e}", racine.display())),
        Ok(m) if est_lien(&m) => return Err(format!("{} est un lien", racine.display())),
        Ok(_) => {}
    }
    let preuve = registre.lire()?;
    if let Some(f) = tenir_racine(racine, &preuve, controle)? {
        drapeau(true);
        return Ok(Some(RacineTenue { _f: f, drapeau: Some(drapeau) }));
    }
    let f = crate::natif::ouvrir_verifie(racine, ACCES_TENUE, 0x3, true).or_else(|_| crate::natif::ouvrir_verifie(racine, 0x0002_0080, 0x7, true))
        .map_err(|e| format!("{} : {e}", racine.display()))?;
    if !racine_reconnue(&preuve, identite_racine(&f)) {
        return Err(format!("{} n'est plus le dossier créé par le service", racine.display()));
    }
    Ok(Some(RacineTenue { _f: f, drapeau: None }))
}

/// `tenir_pour_nettoyer` du service : clé de la machine, droits exacts d'une 4.4
pub fn tenir_racine_nettoyage() -> Result<Option<RacineTenue<'static>>, String> {
    let racine = commun::dossier();
    tenir_pour_nettoyer(racine, &CleMachine, &|f| controler_racine_44(f, racine), &commun::definir_racine_verifiee)
}

/// Ce que la désinstallation fait de la racine : `Suite` (tenue, ou reconnue ou absente), ou lien à retirer
pub enum Vidage {
    Suite(Option<fs::File>),
    Lien,
}

/// Retire le lien vu à la place de la racine, jamais sa cible (K-01) : plus un lien à la relecture, ou racine encore présente
/// après le retrait : Err, rien d'autre n'est fait
pub fn retirer_lien_racine(racine: &Path) -> Result<(), String> {
    match fs::symlink_metadata(racine) {
        Ok(m) if est_lien(&m) => {}
        _ => return Err(format!("{} était un lien et ne l'est plus : rien n'est supprimé", racine.display())),
    }
    supprimer_lien(racine);
    match fs::symlink_metadata(racine) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(format!("{} est un lien impossible à supprimer, ou remplacé aussitôt : rien n'est supprimé sous lui", racine.display())),
    }
}

/// Preuve à écrire après un vidage (pur) : la racine gardée, et l'attente et la préparation oubliées dès que leurs dossiers sont
/// absents ; racine non reconnue (4.4 tenue) : oubliées aussi, sans preuve de création pour autant. None : rien à écrire
pub fn preuve_apres_vidage(preuve: &Preuve, identite: Option<IdentiteRacine>, absente: bool, restes: bool) -> Option<Preuve> {
    if restes || !(absente || preuve.attente.is_some() || preuve.preparation.is_some()) {
        return None;
    }
    Some(if absente || racine_reconnue(preuve, identite) {
        Preuve { enregistree: true, identite, ecartee: preuve.ecartee.clone(), ..Preuve::default() }
    } else {
        Preuve { attente: None, preparation: None, ..preuve.clone() }
    })
}

/// Contrôle de la racine avant de la vider à la désinstallation (S-05) : refus, ou racine tenue à garder jusqu'à la fin. Lien :
/// il est retiré par l'appelant, jamais sa cible (J-06) ; un refus d'annuler vaut pour toute racine présente (J-03)
pub fn controler_vidage(racine: &Path, registre: &dyn RegistrePreuve, preuve: &Preuve, controle: &dyn Fn(&fs::File) -> Result<(), String>) -> Result<Vidage, String> {
    let m = fs::symlink_metadata(racine);
    if m.as_ref().is_ok_and(est_lien) {
        return Ok(Vidage::Lien);
    }
    let tenue = tenir_racine(racine, preuve, controle)?;
    let absente = m.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if preuve.refus && !absente {
        // Ne vaut que pour cette désinstallation
        noter_refus(registre, preuve, false)?;
        return Err(format!("{} : annulation de la baseline refusée juste avant, contenu laissé", racine.display()));
    }
    Ok(Vidage::Suite(tenue))
}

/// Racine ouverte telle qu'une 4.4 la laisse : propriétaire et DACL lus sur ce handle ; lecteurs.json n'est lu que si la DACL a
/// des lecteurs, dans ce dossier tenu, par la lecture contrôlée (propriétaire de confiance, un lien, pas de lien suivi)
fn controler_racine_44(f: &fs::File, racine: &Path) -> Result<(), String> {
    let s = crate::natif::lire_securite_handle(f).ok_or("droits illisibles")?;
    let sddl = crate::natif::sddl_par_handle(f).ok_or("droits illisibles")?;
    racine_laissee_par_44(&s, &sddl, &|| {
        match commun::lire_controle_avec(&racine.join(LECTEURS), true, false, false, TAILLE_LECTEURS, &proprietaire_acceptable) {
            commun::Lecture::Octets(o) => serde_json::from_slice::<Vec<Lecteur>>(o.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&o)).map_err(|e| format!("{LECTEURS} mal formé ({e})")),
            _ => Err(format!("{LECTEURS} absent ou non lu")),
        }
    })
}

/// Taille lue au plus de lecteurs.json à la désinstallation
const TAILLE_LECTEURS: u64 = 1024 * 1024;

/// Décision pure : propriétaire et droits exacts qu'une 4.4 pose sur la racine. Contrôle existant d'abord (racine_conforme),
/// puis : propriétaire Administrateurs, héritage coupé, contrôle total de SYSTEM et des administrateurs, une entrée chacun,
/// toutes les entrées héritées par le contenu (OICI). Lecteurs : aucun, ou exactement ceux de lecteurs.json (`liste`), masque
/// de lecture exact. Entrée de refus, doublon, compte non listé, liste non lue : Err
pub fn racine_laissee_par_44(s: &crate::natif::Securite, sddl: &str, liste: &dyn Fn() -> Result<Vec<Lecteur>, String>) -> Result<(), String> {
    racine_conforme(s)?;
    if s.proprietaire != SID_ADMINISTRATEURS {
        return Err(format!("propriétaire {}", s.proprietaire));
    }
    let dacl = dacl_de(sddl).ok_or("droits illisibles")?;
    let mut parties = dacl.split('(');
    if !matches!(parties.next(), Some("D:P") | Some("D:PAI")) {
        return Err("droits hérités ou forme inattendue".into());
    }
    let entrees: Vec<Vec<&str>> = parties.map(|e| e.trim_end_matches(')').split(';').collect()).collect();
    if entrees.len() != s.aces.len() || entrees.iter().any(|e| e.len() != 6 || e.first() != Some(&"A") || e.get(1) != Some(&"OICI")) {
        return Err("entrée de droits inattendue".into());
    }
    if s.aces.iter().any(|a| !a.autorise || a.heritage_seul) {
        return Err("entrée de droits inattendue".into());
    }
    for sid in [SID_SYSTEME, SID_ADMINISTRATEURS] {
        let mut a = s.aces.iter().filter(|a| a.sid == sid);
        if a.next().map(|a| a.masque) != Some(0x1f_01ff) || a.next().is_some() {
            return Err(format!("droits de {sid} inattendus"));
        }
    }
    let mut lecteurs: Vec<&str> = Vec::new();
    for a in s.aces.iter().filter(|a| a.sid != SID_SYSTEME && a.sid != SID_ADMINISTRATEURS) {
        if a.masque != LECTURE || !sid_valide(&a.sid) || lecteurs.contains(&a.sid.as_str()) {
            return Err(format!("droits accordés à {} (masque {:#x})", a.sid, a.masque));
        }
        lecteurs.push(&a.sid);
    }
    if lecteurs.is_empty() {
        return Ok(());
    }
    let l = liste()?;
    let mut attendus = sids_lecteurs(&l);
    lecteurs.sort_unstable();
    attendus.sort_unstable();
    if lecteurs == attendus { Ok(()) } else { Err("comptes lecteurs autres que ceux de la liste".into()) }
}

/// Dossiers écartés et dossiers neufs restés à côté de la racine, pour un compte rendu : vide s'il n'y en a pas
pub fn texte_ecartes(racine: &Path) -> String {
    let Some(parent) = racine.parent() else { return String::new() };
    let lecture = match fs::read_dir(parent) {
        Ok(l) => l,
        Err(e) => return format!(" ; dossiers {PREFIXE_ECARTE}* et {PREFIXE_NEUF}* non relevés ({e})"),
    };
    let tous: Vec<String> = lecture.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    // Nombre et dix premiers noms au plus
    let choisir = |prefixe: &str| {
        let mut noms: Vec<String> = tous.iter().filter(|n| n.get(..prefixe.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefixe))).cloned().collect();
        noms.sort();
        let n = noms.len();
        noms.truncate(10);
        (n, noms.iter().map(|n| commun::borner_texte(&commun::ligne_de_journal(n), 120)).collect::<Vec<_>>().join(", "))
    };
    let mut texte = String::new();
    let (n, noms) = choisir(PREFIXE_NEUF);
    if n > 0 {
        texte.push_str(&format!(" ; {n} dossier(s) {PREFIXE_NEUF}* laissé(s) dans {}, peut-être avec une copie des données, à supprimer en administrateur : {noms}", parent.display()));
    }
    let (n, noms) = choisir(PREFIXE_ECARTE);
    if n == 0 {
        return texte;
    }
    texte.push_str(&format!(" ; {n} ancien(s) dossier(s) de données laissé(s) dans {}, jamais supprimé(s) ni relu(s), peut-être avec secrets, quarantaine et \
        sauvegarde de la baseline : {noms}", parent.display()));
    texte
}

/// Décision pure (audit du 2026-11-23, A-4-3) : élément gardé à la désinstallation réservé à SYSTEM et aux
/// administrateurs ? Propriétaire acceptable, aucune entrée de type inconnu, aucune autorisation (même en lecture) pour
/// un autre compte ; une DACL absente (accès total pour tout le monde) ne passe pas
pub fn reserve_systeme_admins(s: &crate::natif::Securite) -> bool {
    proprietaire_acceptable(&s.proprietaire) && !s.ace_inconnue && s.aces.iter().filter(|a| a.autorise).all(|a| proprietaire_acceptable(&a.sid))
}

/// Décision pure (A-4-3) : un élément de quarantaine\ est-il une copie à garder ? Fichier ordinaire, pas un lien, un seul
/// lien physique (lu). Le reste (lien, dossier, fichier à plusieurs liens) n'a pas été écrit par le service : supprimé
/// sans rien traverser
pub fn copie_a_garder(lien: bool, fichier: bool, liens: Option<u32>) -> bool {
    !lien && fichier && liens == Some(1)
}

/// Décision pure (A-4-3) : nom de la racine épargné par la suppression ? Seulement quand la quarantaine est gardée : le
/// dossier quarantaine, son index, et le marqueur de prise en charge (sans lui, une réinstallation verrait une première
/// prise en charge et mettrait la quarantaine de côté dans ecartes, hors de la page Quarantaine)
pub fn garde_a_la_racine(nom: &str, quarantaine_gardee: bool) -> bool {
    quarantaine_gardee && ["quarantaine", "quarantaine.json", MARQUEUR].iter().any(|n| nom.eq_ignore_ascii_case(n))
}

/// Quarantaine gardée à la désinstallation (A-4-3) : nombre de copies, dont combien en clair (copies d'avant la 4.3
/// jamais migrées : pas d'en-tête d'encodage)
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct QuarantaineGardee {
    pub copies: usize,
    pub en_clair: usize,
}

/// Compte rendu de la suppression des données (pur, testé) : `garde` dit ce qui est gardé de la quarantaine, ou la raison
/// pour laquelle elle n'a pas pu l'être. « Encodé » n'est dit que si toutes les copies le sont (audit de #301, S301-05)
pub fn texte_desinstallation(racine: &str, garde: &Result<QuarantaineGardee, String>) -> String {
    match garde {
        Ok(QuarantaineGardee { copies: 0, .. }) => format!("Données supprimées ; racine {racine} gardée, vide, réservée à SYSTEM et aux administrateurs"),
        Ok(g) => {
            let contenu = if g.en_clair == 0 {
                "contenu encodé, jamais exécutable tel quel".to_string()
            } else {
                format!("ATTENTION : {} copie(s) d'avant la version 4.3, jamais migrée(s), en clair : un programme malveillant mis de côté peut s'y trouver tel quel ; ne pas l'ouvrir", g.en_clair)
            };
            format!("Données supprimées, SAUF la quarantaine : {} copie(s) gardée(s) dans {racine}\\quarantaine avec leur index \
                {racine}\\quarantaine.json, réservées à SYSTEM et aux administrateurs ({contenu}). Restaurer : \
                réinstaller deR4Tizer (page Quarantaine). Supprimer : dans une invite de commandes d'administrateur, rmdir /s /q \"{racine}\\quarantaine\" \
                puis del \"{racine}\\quarantaine.json\" \"{racine}\\{MARQUEUR}\". Racine {racine} gardée, réservée à SYSTEM et aux administrateurs", g.copies)
        }
        Err(e) => format!("Données supprimées, quarantaine COMPRISE : ses droits n'ont pas pu être vérifiés réservés à SYSTEM et aux \
            administrateurs ({e}) ; racine {racine} gardée, vide, réservée à SYSTEM et aux administrateurs"),
    }
}

/// DACL seules (sans propriétaire : jamais de prise de possession, audit de #301, S301-01) posées sur un élément gardé
const DACL_GARDE_DOSSIER: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const DACL_GARDE_FICHIER: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Décision pour un élément gardé à la désinstallation (A-4-3)
#[derive(Debug, PartialEq)]
pub enum Reservation {
    /// Déjà réservé à SYSTEM et aux administrateurs
    Faite,
    /// Propriétaire de confiance, droits trop larges : DACL seule à poser
    PoserDacl,
    /// À ne pas garder : la quarantaine part avec le reste
    Refus(&'static str),
}

/// Décision pure (audit de #301, S301-01, S301-03), sur ce qui est lu par le handle : droits illisibles, fichier à
/// plusieurs liens physiques (ou nombre illisible) ou propriétaire qui n'est ni SYSTEM ni les administrateurs : refus.
/// JAMAIS de prise de possession (comme deplacer_sans_perte) : un index au propriétaire « blanchi » serait cru à la
/// réinstallation, puisque le marqueur est gardé avec lui
pub fn decider_reservation(s: Option<&crate::natif::Securite>, fichier: bool, liens: Option<u32>) -> Reservation {
    let Some(s) = s else { return Reservation::Refus("droits illisibles") };
    if fichier && liens != Some(1) {
        return Reservation::Refus("plusieurs liens physiques, ou nombre illisible");
    }
    if !proprietaire_acceptable(&s.proprietaire) {
        return Reservation::Refus("propriétaire ni SYSTEM ni les administrateurs");
    }
    if reserve_systeme_admins(s) { Reservation::Faite } else { Reservation::PoserDacl }
}

/// Droits réservés à SYSTEM et aux administrateurs sur un élément gardé, par son handle (ouvert sans suivre de lien,
/// chemin final vérifié) : propriétaire, liens physiques et droits relus sur ce handle (decider_reservation), DACL seule
/// posée s'il le faut, puis relue. Err : à ne pas garder
fn reserver(p: &Path, dossier: bool) -> Result<(), String> {
    let f = crate::natif::ouvrir_verifie(p, ACCES_RACINE, 0x7, dossier).map_err(|e| format!("{} non ouvert sans lien ({e})", p.display()))?;
    let liens = if dossier { Some(1) } else { crate::natif::nombre_de_liens(&f) };
    match decider_reservation(crate::natif::lire_securite_handle(&f).as_ref(), !dossier, liens) {
        Reservation::Faite => return Ok(()),
        Reservation::Refus(r) => return Err(format!("{} : {r}", p.display())),
        Reservation::PoserDacl => {}
    }
    let dacl = if dossier { DACL_GARDE_DOSSIER } else { DACL_GARDE_FICHIER };
    crate::natif::poser_droits_handle(&f, dacl).map_err(|e| format!("{} : droits refusés ({e})", p.display()))?;
    match decider_reservation(crate::natif::lire_securite_handle(&f).as_ref(), !dossier, liens) {
        Reservation::Faite => Ok(()),
        _ => Err(format!("{} : droits relus non réservés à SYSTEM et aux administrateurs", p.display())),
    }
}

/// Fichier gardé à la racine (index, marqueur) : absent, ou fichier ordinaire réservé (liens relus sur le handle)
fn reserver_fichier_racine(p: &Path) -> Result<(), String> {
    let Ok(m) = fs::symlink_metadata(p) else { return Ok(()) };
    if est_lien(&m) || !m.is_file() {
        return Err(format!("{} n'est pas un fichier ordinaire", p.display()));
    }
    reserver(p, false)
}

/// Désinstallation (A-4-3) : prépare la quarantaine à garder (copies : 0, rien à garder). D'abord, sans rien suivre,
/// liens, dossiers et fichiers à plusieurs liens physiques de quarantaine\ supprimés, AVANT toute pose de droits (audit de
/// #301, S301-02 : la pose sur le dossier se propage à ses enfants) ; puis le dossier, chaque copie, l'index et le
/// marqueur réservés à SYSTEM et aux administrateurs (reserver). Err : quelque chose n'a pas pu l'être, la quarantaine
/// part avec le reste
fn garder_la_quarantaine(racine: &Path) -> Result<QuarantaineGardee, String> {
    let q = racine.join("quarantaine");
    let Ok(m) = fs::symlink_metadata(&q) else { return Ok(QuarantaineGardee::default()) };
    if est_lien(&m) || !m.is_dir() {
        return Ok(QuarantaineGardee::default());
    }
    let lecture = fs::read_dir(&q).map_err(|e| format!("contenu de {} illisible ({e})", q.display()))?;
    let mut candidates = Vec::new();
    for e in lecture {
        let p = e.map_err(|e| format!("élément de {} illisible ({e})", q.display()))?.path();
        let m = fs::symlink_metadata(&p).map_err(|e| format!("{} non inspectable ({e})", p.display()))?;
        let liens = if m.is_file() && !est_lien(&m) { crate::natif::nombre_de_liens_chemin(&p) } else { None };
        if copie_a_garder(est_lien(&m), m.is_file(), liens) {
            candidates.push(p);
        } else {
            let r = if est_lien(&m) { fs::remove_dir(&p).or_else(|_| fs::remove_file(&p)) } else if m.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
            r.map_err(|e| format!("{} : suppression impossible ({e})", p.display()))?;
        }
    }
    if candidates.is_empty() {
        return Ok(QuarantaineGardee::default());
    }
    reserver(&q, true)?;
    let mut g = QuarantaineGardee::default();
    for p in &candidates {
        reserver(p, false)?;
        g.copies += 1;
        if !crate::reponse::est_encodee(p) {
            g.en_clair += 1;
        }
    }
    reserver_fichier_racine(&racine.join("quarantaine.json"))?;
    reserver_fichier_racine(&racine.join(MARQUEUR))?;
    Ok(g)
}

/// Supprime chaque élément de `dossier` sans traverser de lien (un lien est supprimé seul ; remove_dir_all ne suit pas
/// les jonctions), sauf ceux dont le nom est épargné (`epargne`, quarantaine gardée : A-4-3) ; renvoie les éléments
/// restés, avec l'erreur
pub fn vider_contenu(dossier: &Path, epargne: &dyn Fn(&str) -> bool) -> Vec<String> {
    let lecture = match fs::read_dir(dossier) {
        Ok(l) => l,
        Err(e) => return vec![format!("contenu illisible ({e})")],
    };
    let mut restes = Vec::new();
    for e in lecture {
        let p = match e {
            Ok(e) => e.path(),
            Err(err) => {
                restes.push(format!("élément illisible ({err})"));
                continue;
            }
        };
        if p.file_name().is_some_and(|n| epargne(&n.to_string_lossy())) {
            continue;
        }
        let r = match fs::symlink_metadata(&p) {
            Ok(m) if est_lien(&m) => fs::remove_dir(&p).or_else(|_| fs::remove_file(&p)),
            Ok(m) if m.is_dir() => fs::remove_dir_all(&p),
            Ok(_) => fs::remove_file(&p),
            Err(e) => Err(e),
        };
        if let Err(err) = r {
            if err.kind() != std::io::ErrorKind::NotFound {
                restes.push(format!("{} ({err})", p.display()));
            }
        }
    }
    restes
}

/// Ajoute un compte autorisé (commande de l'interface) ; renvoie son nom
pub fn autoriser(sid: &str) -> Result<String, String> {
    if !sid_valide(sid) {
        return Err("identifiant de compte invalide".into());
    }
    autoriser_dans(LECTEURS, &commun::dossier().join(LECTEURS), sid, &nom_de, &poser_lecteurs)
}

/// `autoriser` dans le fichier `chemin`, suivi sous le nom `nom_fichier` : nom du compte et pose des droits fournis (tests :
/// dossier de travail)
pub fn autoriser_dans(nom_fichier: &str, chemin: &Path, sid: &str, nom_de: &dyn Fn(&str) -> String,
                      poser: &dyn Fn(Option<&[Lecteur]>) -> Result<(), String>) -> Result<String, String> {
    // Non chargée (D-8) : la compléter écraserait la liste posée par l'administrateur
    // Une seule lecture : la commande tient le verrou du moniteur
    let mut l = match lecteurs_de(nom_fichier, chemin, false) {
        Lecteurs::Lus(l) => l,
        Lecteurs::NonLus => return Err(format!("{nom_fichier} présent mais illisible : liste des comptes autorisés et droits inchangés (voir journal.txt)")),
        Lecteurs::MalFormes => return Err(format!("{nom_fichier} lu mal formé (une seule lecture) : liste et droits inchangés par cette commande ; si cela dure, \
            la lecture est retirée à tous les comptes : corriger ou supprimer ce fichier en administrateur (voir journal.txt)")),
    };
    let nom = nom_de(sid);
    if !l.iter().any(|x| x.sid == sid) {
        l.push(Lecteur { sid: sid.into(), nom: if nom.is_empty() { sid.into() } else { nom.clone() } });
        // Non enregistré (S-04) : les droits seraient retirés au passage suivant, rien n'est posé
        commun::ecrire_suivi(nom_fichier, chemin, &l).map_err(|e| format!("liste des comptes autorisés non enregistrée ({e}) : droits inchangés"))?;
    }
    poser(Some(&l)).map_err(|e| format!("pose des droits refusée par Windows ({e})"))?;
    commun::journal(&format!("protection des données : accès en lecture accordé à {}", if nom.is_empty() { sid } else { &nom }));
    Ok(if nom.is_empty() { sid.into() } else { nom })
}

/// Un passage de la boucle sur le fichier `chemin`, suivi sous le nom `nom` : comptes autorisés, le compte de la console
/// s'il n'y en a aucun, puis pose des droits ; console et pose fournies (tests : dossier de travail). Comptes non chargés
/// (D-8) : rien n'est réécrit, liste rendue vide (nouvel essai dans une minute) ; pas lus : rien n'est posé, mal formés :
/// droits posés sans lecteur
pub fn passage_lecteurs(nom: &str, chemin: &Path, console: &dyn Fn() -> Option<Lecteur>,
                        poser: &dyn Fn(Option<&[Lecteur]>) -> Result<(), String>) -> (Vec<Lecteur>, Result<(), String>) {
    let mut l = match lecteurs_de(nom, chemin, true) {
        Lecteurs::Lus(l) => l,
        non_charges => return (Vec::new(), poser(non_charges.a_servir())),
    };
    if l.is_empty() {
        if let Some(u) = console() {
            l.push(u);
            let _ = commun::ecrire_suivi(nom, chemin, &l);
        }
    }
    let resultat = poser(Some(&l));
    (l, resultat)
}

pub fn demarrer(alertes: std::sync::Arc<std::sync::Mutex<Vec<commun::Alerte>>>) {
    std::thread::Builder::new().name("protection".into()).spawn(move || {
        // Dossier d'installation (A-4-1) : relu une fois au démarrage, alerte critique locale s'il est modifiable par un autre compte ou
        // contient un élément étranger au paquet (D-4)
        if let Err(e) = verifier_installation() {
            commun::journal(&format!("dossier d'installation non conforme : {e} ; mise à jour automatique refusée"));
            alertes.lock().unwrap().push(alerte_installation(&e));
        }
        let mut annonce = false;
        let mut en_echec = false;
        loop {
            // Par le handle de la racine (C-1) ; une racine qui ne s'ouvre plus sans lien arrête toute écriture dessous
            let (l, resultat) = passage_lecteurs(LECTEURS, &commun::dossier().join(LECTEURS), &utilisateur_console, &poser_lecteurs);
            commun::definir_racine_verifiee(resultat.is_ok());
            if !l.is_empty() && !annonce && resultat.is_ok() {
                commun::journal(&format!("protection des données : lecture réservée à SYSTEM, aux administrateurs et à {}",
                    l.iter().map(|x| x.nom.as_str()).collect::<Vec<_>>().join(", ")));
                annonce = true;
            }
            let echec = publier(resultat);
            // Entrée en échec (au démarrage ou plus tard) : une alerte critique, pas une par heure
            if let (Some(e), false) = (&echec, en_echec) {
                alertes.lock().unwrap().push(alerte_echec(e));
            }
            en_echec = echec.is_some();
            // Personne n'est encore connecté (démarrage du PC), ou liste non chargée (D-8) : on réessaie bientôt. Liste lue
            // mal formée entre-temps (fil « chronologies ») : lecture retirée sans attendre l'heure
            for _ in 0..if l.is_empty() { 1 } else { 60 } {
                std::thread::sleep(Duration::from_secs(60));
                if commun::mal_forme(LECTEURS) {
                    break;
                }
            }
        }
    }).unwrap();
}
