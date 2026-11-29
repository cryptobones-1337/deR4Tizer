//! Mini-SIEM local : événements normalisés, stockés un fichier NDJSON par jour (siem\evenements-AAAAMMJJ.ndjson,
//! 30 jours, 1 Go au plus, 1 Go / 30 par jour), et corrélation de règles sur fenêtres de temps, qui produit des incidents
//! (incidents.json) et des alertes.
//!
//! Sources : alertes de deR4Tizer, nouvelles connexions sortantes, changements de règles du pare-feu,
//! journal Sécurité (sessions, comptes, groupes, processus, politique d'audit, effacement) et journal Système
//! (services installés, effacement).

use crate::commun::{self, Alerte};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const JOURS_CONSERVES: u64 = 30;
pub(crate) const TAILLE_MAX: u64 = 1024 * 1024 * 1024;
/// Plafond d'un jour (audit du 2026-11-23, A-6-3) : la part d'un jour dans 1 Go sur 30 jours (34 Mo environ). Au-delà, les
/// événements du jour ne sont plus écrits (comptés, SAN-013) : une inondation d'un jour ne chasse plus les jours précédents,
/// et 30 jours pleins tiennent dans 1 Go. Un jour ordinaire en écrit bien moins (à mesurer en VM)
pub(crate) const PLAFOND_JOUR: u64 = TAILLE_MAX / JOURS_CONSERVES;
const SID_ADMINISTRATEURS: &str = "S-1-5-32-544";

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Evenement {
    pub heure: String,
    /// alerte, connexion, parefeu, securite, processus, systeme
    pub source: String,
    /// type précis : ouverture-session, echec-session, compte-cree, processus-cree…
    #[serde(rename = "Type")]
    pub type_: String,
    /// Info, Alerte ou Critique
    pub niveau: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub utilisateur: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub processus: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub port: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub destination: String,
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre: String,
    /// Version du modèle d'événement (docs/detection/modele-evenement.md) : 0 pour une ligne d'avant la phase 3
    pub modele: u32,
    /// Règle de l'alerte d'origine (docs/detection/regles.md), vide pour un événement qui n'en vient pas
    #[serde(skip_serializing_if = "String::is_empty")]
    pub regle: String,
    /// Heure UTC et numéro d'ordre (phase 4, PR 4.1), comme sur `Alerte`
    #[serde(skip_serializing_if = "String::is_empty")]
    pub heure_utc: String,
    #[serde(skip_serializing_if = "est_nul")]
    pub seq: u64,
    /// SID du compte visé (4720 : TargetSid ; 4728, 4732, 4756 : MemberSid), pour la corrélation COR-R3 seulement :
    /// jamais écrit ni relu (audit du 2026-11-23, B-5-02)
    #[serde(skip)]
    pub sid: String,
    /// Texte non masqué d'un service installé, pour COR-R5 et COR-R10 seulement : jamais écrit, relu ni publié (audit de
    /// #337, S337-02). Ses champs sont privés : aucun autre module ne peut les lire
    #[serde(skip)]
    pub origine: Option<Box<TexteOrigine>>,
}

/// Message et destination d'un événement avant masquage ; sans `Serialize` ni `Debug`, pour qu'il ne puisse pas être écrit
/// par mégarde (S337-02)
#[derive(Clone)]
pub struct TexteOrigine {
    message: String,
    destination: String,
}

impl Evenement {
    fn message_pour_analyse(&self) -> &str {
        self.origine.as_ref().map_or(&self.message, |o| &o.message)
    }

    fn destination_pour_analyse(&self) -> &str {
        self.origine.as_ref().map_or(&self.destination, |o| &o.destination)
    }
}

fn est_nul(n: &u64) -> bool {
    *n == 0
}

fn is_zero(p: &u16) -> bool {
    *p == 0
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Incident {
    pub id: String,
    pub heure: String,
    pub regle: String,
    pub titre: String,
    pub niveau: String,
    pub mitre: String,
    pub resume: String,
    /// Événements à l'origine de l'incident (heure, source, message)
    pub evenements: Vec<String>,
    /// Entité du suivi des incidents (phase 4, PR 4.3), reprise dans `Alerte.Entite`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entite: String,
}

static FILE: OnceLock<Mutex<SyncSender<Evenement>>> = OnceLock::new();

pub fn dossier() -> PathBuf {
    commun::dossier().join("siem")
}

/// Événements perdus parce que la file était pleine, depuis le démarrage (phase 4, PR 4.1 : avant, perte silencieuse)
static PERTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Ajoute un événement (perdu si la file est pleine : la surveillance passe avant ; la perte est comptée). Point d'entrée
/// unique du SIEM : secrets des lignes de commande masqués dans le message et la destination (audit du 2026-11-23, A-6-1),
/// avant le stockage, la recherche et l'API ; COR-R5 et COR-R10 lisent le texte d'origine, jamais publié (S337-02)
pub fn enregistrer(e: Evenement) {
    let e = preparer(e);
    if let Some(f) = FILE.get() {
        deposer(&f.lock().unwrap(), e);
    }
}

/// Événement tel qu'il entre dans la file (testé) : masqué, daté, numéroté. Pour un service installé, le texte d'origine est
/// gardé en mémoire pour la corrélation si le masquage l'a changé (`TexteOrigine`)
pub(crate) fn preparer(mut e: Evenement) -> Evenement {
    let masque = (commun::masquer_secrets(&e.message), commun::masquer_secrets(&e.destination));
    let origine = TexteOrigine {
        message: std::mem::replace(&mut e.message, masque.0),
        destination: std::mem::replace(&mut e.destination, masque.1),
    };
    let change = origine.message != e.message || origine.destination != e.destination;
    e.origine = (e.type_ == "service-installe" && change).then(|| Box::new(origine));
    if e.modele == 0 {
        e.modele = commun::MODELE_ALERTE;
    }
    commun::horodater(&mut e.heure_utc, &mut e.seq);
    e
}

/// Dépose un événement dans la file sans attendre ; file pleine ou fermée : perte comptée, une ligne de journal à la
/// 1re, 10e, 100e… perte (testé)
pub(crate) fn deposer(file: &SyncSender<Evenement>, e: Evenement) {
    if file.try_send(e).is_err() {
        let n = PERTES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if puissance_de_dix(n) {
            commun::journal(&format!("mini-SIEM : file pleine, {n} événement(s) perdu(s) depuis le démarrage"));
        }
    }
}

/// 1, 10, 100… (relecture de #94, D2 : le test précédent acceptait aussi 11, 110…)
pub(crate) fn puissance_de_dix(mut n: u64) -> bool {
    while n >= 10 && n % 10 == 0 {
        n /= 10;
    }
    n == 1
}

/// Événements perdus depuis le démarrage (file pleine)
pub fn pertes() -> u64 {
    PERTES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Événements non écrits parce que le fichier du jour avait atteint `PLAFOND_JOUR`, et fichiers d'un jour précédent supprimés
/// parce que le total dépassait 1 Go, depuis le démarrage (audit du 2026-11-23, A-6-3)
static PLAFONNES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PURGES_TAILLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Événements non écrits parce que le fichier du jour ne s'ouvre ou ne s'écrit pas, ou que leur heure est illisible, depuis le
/// démarrage (audit du 2026-11-29, D-21)
static NON_ECRITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Compteurs d'un historique incomplet, lus par le fil « sante » (SAN-013)
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct CompteursSiem {
    pub pertes: u64,
    pub plafonnes: u64,
    pub purges_taille: u64,
    pub non_ecrits: u64,
}

pub fn compteurs() -> CompteursSiem {
    use std::sync::atomic::Ordering::Relaxed;
    CompteursSiem { pertes: pertes(), plafonnes: PLAFONNES.load(Relaxed), purges_taille: PURGES_TAILLE.load(Relaxed), non_ecrits: NON_ECRITS.load(Relaxed) }
}

/// Actions de réponse journalisées dans le SIEM (phase 4, PR 4.1) : les commandes qui agissent sur le poste
pub(crate) const ACTIONS_DE_REPONSE: &[&str] = &[
    "bloquer", "bloquerIp", "debloquer", "toutDebloquer", "tuer", "suspendre", "reprendre", "tuerChaine", "quarantaine",
    "restaurer", "restaurerRepli", "isolerProgramme", "panique",
];

/// Événement d'une action de réponse (pur, testé) : action, cible, résultat (réussi, ou refusé avec la raison) et
/// déclencheur (« commande d'administrateur », ou « automatique : <raison> »)
pub(crate) fn evenement_reponse(action: &str, cible: &str, ok: bool, message: &str, declencheur: &str) -> Evenement {
    // Audit de #94, S94-01 : la cible vient du canal, même quand la validation la refuse ; bornée et nettoyée partout.
    // Secrets masqués avant la coupe (prérelecture de #323, A-6-1) : `enregistrer` masque encore, trop tard pour une
    // adresse compte:motdepasse@hôte coupée avant le « @ »
    let borne = |s: &str| texte_sur(&commun::masquer_secrets(s), 300);
    let (cible, message, declencheur) = (borne(cible), borne(message), borne(declencheur));
    Evenement {
        heure: commun::maintenant(),
        source: "reponse".into(),
        type_: action.into(),
        niveau: if ok { "Info" } else { "Alerte" }.into(),
        destination: cible.clone(),
        message: format!("{action} {cible} : {} ({declencheur}) — {message}", if ok { "réussi" } else { "refusé ou en échec" }),
        ..Default::default()
    }
}

/// Texte borné à `max` caractères, sans caractère de contrôle ni de mise en forme (sens d'écriture, largeur nulle),
/// remplacés par « ? » : il est affiché tel quel par l'interface (pur, testé)
pub(crate) fn texte_sur(s: &str, max: usize) -> String {
    s.chars().take(max).map(|c| if c.is_control() || mise_en_forme(c) { '?' } else { c }).collect()
}

/// Caractère de mise en forme : sens d'écriture, largeur nulle (affichés tels quels, ils trompent la lecture)
pub(crate) fn mise_en_forme(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}')
}

/// Journalise une action de réponse dans le SIEM
pub fn reponse(action: &str, cible: &str, ok: bool, message: &str, declencheur: &str) {
    enregistrer(evenement_reponse(action, cible, ok, message, declencheur));
}

/// Lance l'écriture, la corrélation et l'abonnement aux journaux de Windows
pub fn demarrer(alertes: Arc<Mutex<Vec<Alerte>>>, journaux_windows: bool) {
    let premiere_fois = !dossier().exists();
    let _ = crate::commun::creer_dossiers(dossier());
    let (tx, rx) = sync_channel(20_000);
    if FILE.set(Mutex::new(tx)).is_err() {
        return;
    }
    std::thread::Builder::new().name("siem".into()).spawn(move || boucle(rx, alertes)).unwrap();
    if !journaux_windows {
        for c in [crate::collectes::Collecte::JournalSecurite, crate::collectes::Collecte::JournalSysteme] {
            crate::collectes::desactivee(c, "mode console : journaux Sécurité et Système non lus");
        }
        return;
    }
    // Journal Sécurité : sessions, comptes, groupes, politique d'audit, processus, effacement
    let securite = "*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4648 or EventID=4672 or EventID=4688 \
        or EventID=4697 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4725 or EventID=4726 \
        or EventID=4728 or EventID=4732 or EventID=4740 or EventID=4756 or EventID=4798 or EventID=1102)]]";
    let systeme = "*[System[(EventID=7045 or EventID=104 or EventID=7036)]]";
    if premiere_fois {
        // Premier démarrage : les dernières 24 h, pour que la chronologie ne parte pas de rien
        for (canal, requete) in [("Security", securite), ("System", systeme)] {
            let r = requete.replacen("*[System[(", "*[System[TimeCreated[timediff(@SystemTime) <= 86400000] and (", 1);
            crate::evenements::historique(canal, &r, &mut |xml| {
                if let Some(e) = traduire(&xml) {
                    enregistrer(e);
                }
            });
        }
    }
    for (canal, requete, collecte) in [("Security", securite, crate::collectes::Collecte::JournalSecurite), ("System", systeme, crate::collectes::Collecte::JournalSysteme)] {
        let ok = crate::evenements::abonner(canal, requete, collecte, |xml| {
            if let Some(e) = traduire(&xml) {
                enregistrer(e);
            }
        });
        commun::journal(&format!("mini-SIEM : suivi du journal {canal} {}", if ok { "lancé (lecture : état des collectes)" } else { "IMPOSSIBLE" }));
    }
}

// ------------------------------------------------------------ sources internes

pub fn depuis_alerte(a: &Alerte) {
    enregistrer(evenement_de_alerte(a));
}

/// Règle du registre d'une corrélation (décision pure, testée) : « R1 » → « COR-R1 », vide si le numéro n'y est pas
pub fn regle_correlation(r: &str) -> String {
    crate::regles::regle(&format!("COR-{r}")).map(|x| x.id.to_string()).unwrap_or_default()
}

/// Événement SIEM d'une alerte (décision pure, testée) : la règle de l'alerte est reprise (phase 3.2)
pub fn evenement_de_alerte(a: &Alerte) -> Evenement {
    let incident = a.destination.starts_with("incident : ");
    Evenement {
        heure: a.heure.clone(),
        source: "alerte".into(),
        type_: if incident { "incident".into() } else if a.mitre.is_empty() { "detection".into() } else { a.mitre.split_whitespace().next().unwrap_or("").into() },
        niveau: a.niveau.clone(),
        processus: a.processus.clone(),
        pid: a.pid,
        ip: a.ip.clone().unwrap_or_default(),
        port: a.port,
        destination: a.destination.clone(),
        message: a.raisons.clone(),
        mitre: a.mitre.clone(),
        regle: a.regle.clone(),
        // Même instant que l'alerte (son numéro d'ordre reste le sien : posé à l'enregistrement)
        heure_utc: a.heure_utc.clone(),
        ..Default::default()
    }
}

pub fn connexion(processus: &str, pid: u32, ip: &str, port: u16, nom: Option<&str>) {
    enregistrer(Evenement {
        heure: commun::maintenant(),
        source: "connexion".into(),
        type_: "nouvelle-destination".into(),
        niveau: "Info".into(),
        processus: processus.into(),
        pid: Some(pid),
        ip: ip.into(),
        port,
        destination: nom.unwrap_or(ip).into(),
        message: format!("{processus} se connecte pour la première fois à {}:{port}", nom.unwrap_or(ip)),
        ..Default::default()
    });
}

pub fn regle_parefeu(operation: &str, regle: &str, sens: &str, action: &str, auteur: &str) {
    let processus = std::path::Path::new(auteur).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    enregistrer(Evenement {
        heure: commun::maintenant(),
        source: "parefeu".into(),
        type_: format!("regle-{}", operation.replace(' ', "-")),
        niveau: "Info".into(),
        processus,
        message: format!("règle « {regle} » {operation} ({sens}, {action})"),
        ..Default::default()
    });
}

// ------------------------------------------------------------ journaux de Windows

/// Heure locale d'un événement (attribut SystemTime, en UTC)
fn heure_evenement(xml: &str) -> String {
    let Some(i) = xml.find("SystemTime='").or_else(|| xml.find("SystemTime=\"")) else { return commun::maintenant() };
    let t = &xml[i + 12..];
    let n = |a: usize, b: usize| t.get(a..b).and_then(|s| s.parse::<i64>().ok());
    let (Some(an), Some(mo), Some(j), Some(h), Some(mi), Some(s)) = (n(0, 4), n(5, 7), n(8, 10), n(11, 13), n(14, 16), n(17, 19)) else {
        return commun::maintenant();
    };
    // Date civile vers jours depuis 1970 (algorithme de Howard Hinnant)
    let a = if mo <= 2 { an - 1 } else { an };
    let ere = a.div_euclid(400);
    let ade = a - ere * 400;
    let jda = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + j - 1;
    let jde = ade * 365 + ade / 4 - ade / 100 + jda;
    let jours = ere * 146_097 + jde - 719_468;
    let secs = jours * 86_400 + h * 3600 + mi * 60 + s;
    commun::heure_filetime(((secs + 11_644_473_600) * 10_000_000) as u64)
}

fn type_session(t: &str) -> &'static str {
    match t {
        "2" => "locale",
        "3" => "réseau",
        "4" => "tâche planifiée",
        "5" => "service",
        "7" => "déverrouillage",
        "8" => "réseau (mot de passe en clair)",
        "9" => "identifiants explicites",
        "10" => "bureau à distance",
        "11" => "hors ligne (cache)",
        _ => "autre",
    }
}

/// Compte système ou de machine : sans intérêt pour la chronologie
fn compte_systeme(sid: &str, nom: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-0-0") || nom.ends_with('$') || nom.starts_with("DWM-") || nom.starts_with("UMFD-")
        || nom.is_empty() || nom == "-"
}

fn ip_utile(ip: &str) -> String {
    if ip == "-" || ip == "::1" || ip == "127.0.0.1" { String::new() } else { ip.to_string() }
}

/// Événement de journal Windows traduit pour le SIEM (testé de bout en bout avec la corrélation : cor_bout_en_bout)
pub(crate) fn traduire(xml: &str) -> Option<Evenement> {
    static ID: OnceLock<regex::Regex> = OnceLock::new();
    let id: u32 = ID.get_or_init(|| regex::Regex::new(r"<EventID[^>]*>(\d+)</EventID>").unwrap()).captures(xml)?[1].parse().ok()?;
    let d = crate::evenements::donnees(xml);
    let v = |c: &str| d.get(c).cloned().unwrap_or_default();
    let compte = |dom: &str, nom: &str| if v(dom).is_empty() || v(dom) == "-" { v(nom) } else { format!("{}\\{}", v(dom), v(nom)) };
    let nom_fichier = |p: &str| std::path::Path::new(p).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let mut e = Evenement { heure: heure_evenement(xml), source: "securite".into(), niveau: "Info".into(), ..Default::default() };
    match id {
        4624 => {
            if compte_systeme(&v("TargetUserSid"), &v("TargetUserName")) || matches!(v("LogonType").as_str(), "0" | "4" | "5") {
                return None;
            }
            e.type_ = "ouverture-session".into();
            e.utilisateur = compte("TargetDomainName", "TargetUserName");
            e.ip = ip_utile(&v("IpAddress"));
            e.processus = nom_fichier(&v("ProcessName"));
            e.message = format!("ouverture de session {} de {}{}", type_session(&v("LogonType")), e.utilisateur,
                if e.ip.is_empty() { String::new() } else { format!(" depuis {}", e.ip) });
        }
        4625 => {
            e.type_ = "echec-session".into();
            e.niveau = "Alerte".into();
            e.utilisateur = compte("TargetDomainName", "TargetUserName");
            e.ip = ip_utile(&v("IpAddress"));
            e.processus = nom_fichier(&v("ProcessName"));
            e.mitre = "T1110".into();
            e.message = format!("échec d'ouverture de session {} pour {}{}", type_session(&v("LogonType")), e.utilisateur,
                if e.ip.is_empty() { String::new() } else { format!(" depuis {}", e.ip) });
        }
        4634 => return None,
        4648 => {
            if compte_systeme(&v("SubjectUserSid"), &v("SubjectUserName")) {
                return None;
            }
            e.type_ = "identifiants-explicites".into();
            e.utilisateur = compte("SubjectDomainName", "SubjectUserName");
            e.processus = nom_fichier(&v("ProcessName"));
            e.destination = v("TargetServerName");
            e.message = format!("{} utilise les identifiants de {} vers {}", e.utilisateur, compte("TargetDomainName", "TargetUserName"), e.destination);
        }
        4672 => {
            if compte_systeme(&v("SubjectUserSid"), &v("SubjectUserName")) {
                return None;
            }
            e.type_ = "privileges-speciaux".into();
            e.utilisateur = compte("SubjectDomainName", "SubjectUserName");
            e.message = format!("session de {} avec privilèges administrateur", e.utilisateur);
        }
        4688 => {
            e.source = "processus".into();
            e.type_ = "processus-cree".into();
            e.utilisateur = if compte_systeme(&v("SubjectUserSid"), &v("SubjectUserName")) { String::new() } else { compte("SubjectDomainName", "SubjectUserName") };
            e.processus = nom_fichier(&v("NewProcessName"));
            e.pid = u32::from_str_radix(v("NewProcessId").trim_start_matches("0x"), 16).ok();
            // Secrets masqués avant d'être bornés (audit du 2026-11-23, A-6-1) : les règles PRC lisent la ligne entière
            // ailleurs (processus.rs), jamais ce message
            let ligne = commun::masquer_secrets(&v("CommandLine"));
            e.message = format!("{} lancé par {}{}", e.processus, nom_fichier(&v("ParentProcessName")),
                if ligne.is_empty() { String::new() } else { format!(" : {}", ligne.chars().take(400).collect::<String>()) });
        }
        4697 | 7045 => {
            e.type_ = "service-installe".into();
            let (nom, fichier) = if id == 7045 { (v("ServiceName"), v("ImagePath")) } else { (v("ServiceName"), v("ServiceFileName")) };
            e.source = if id == 7045 { "systeme".into() } else { "securite".into() };
            e.processus = nom.clone();
            e.destination = fichier.clone();
            e.mitre = "T1543.003".into();
            e.message = format!("service installé : {nom} ({fichier})");
        }
        4719 => {
            if v("SubjectUserSid") == "S-1-5-18" {
                return None;
            }
            e.type_ = "politique-audit-modifiee".into();
            e.niveau = "Alerte".into();
            e.utilisateur = compte("SubjectDomainName", "SubjectUserName");
            e.mitre = "T1685.001".into();
            e.message = format!("politique d'audit modifiée par {} ({})", e.utilisateur, v("SubcategoryGuid"));
        }
        4720 | 4722 | 4724 | 4725 | 4726 => {
            e.type_ = match id { 4720 => "compte-cree", 4722 => "compte-active", 4724 => "mot-de-passe-reinitialise", 4725 => "compte-desactive", _ => "compte-supprime" }.into();
            e.niveau = if id == 4720 { "Alerte".into() } else { "Info".into() };
            e.utilisateur = compte("SubjectDomainName", "SubjectUserName");
            e.destination = compte("TargetDomainName", "TargetUserName");
            if id == 4720 {
                e.mitre = "T1136.001".into();
                e.sid = v("TargetSid");
            }
            e.message = format!("{} : {} (par {})", e.type_.replace('-', " "), e.destination, e.utilisateur);
        }
        4728 | 4732 | 4756 => {
            e.type_ = "ajout-groupe".into();
            e.utilisateur = compte("SubjectDomainName", "SubjectUserName");
            e.destination = v("TargetUserName");
            let membre = if v("MemberName").is_empty() || v("MemberName") == "-" { v("MemberSid") } else { v("MemberName") };
            if v("TargetSid") == SID_ADMINISTRATEURS {
                e.niveau = "Alerte".into();
                e.mitre = "T1098".into();
                e.type_ = "ajout-administrateurs".into();
            }
            e.message = format!("{membre} ajouté au groupe {} (par {})", e.destination, e.utilisateur);
            e.ip = String::new();
            e.processus = membre;
            e.sid = v("MemberSid");
        }
        4740 => {
            e.type_ = "compte-verrouille".into();
            e.niveau = "Alerte".into();
            e.destination = v("TargetUserName");
            e.message = format!("compte verrouillé : {} (poste {})", e.destination, v("TargetDomainName"));
        }
        4798 => {
            // Énumération des groupes d'un utilisateur : très fréquent, n'est gardé que hors programmes Windows
            let p = v("CallerProcessName").to_lowercase();
            if p.contains(r"\windows\") || p.is_empty() || p == "-" {
                return None;
            }
            e.type_ = "enumeration-groupes".into();
            e.processus = nom_fichier(&v("CallerProcessName"));
            e.mitre = "T1069.001".into();
            e.message = format!("{} énumère les groupes de {}", e.processus, v("TargetUserName"));
        }
        1102 | 104 => {
            e.type_ = "journal-efface".into();
            e.niveau = "Critique".into();
            e.source = if id == 104 { "systeme".into() } else { "securite".into() };
            e.mitre = "T1685.005".into();
            e.message = if id == 104 { format!("journal « {} » effacé", v("Channel")) } else { "journal Sécurité effacé".into() };
        }
        7036 => {
            // Démarrage / arrêt de services : seulement deR4Tizer et les services de sécurité
            let nom = v("param1");
            let suivi = ["deR4Tizer", "Microsoft Defender Antivirus Service", "Windows Defender Firewall", "Windows Event Log", "Security Center"];
            if !suivi.iter().any(|s| nom.eq_ignore_ascii_case(s)) {
                return None;
            }
            e.source = "systeme".into();
            e.type_ = "etat-service".into();
            e.processus = nom.clone();
            let arret = v("param2").to_lowercase().contains("stop") || v("param2").to_lowercase().contains("arr");
            if arret && nom != "deR4Tizer" {
                e.niveau = "Alerte".into();
                e.mitre = "T1685 / T1489".into();
            }
            e.message = format!("service {nom} : {}", v("param2"));
        }
        _ => return None,
    }
    Some(e)
}

// ------------------------------------------------------------ recherche

#[derive(Default)]
pub struct Filtre {
    /// texte cherché dans tout l'événement (sans tenir compte de la casse)
    pub texte: String,
    pub source: String,
    pub type_: String,
    pub niveau_min: String,
    /// bornes « AAAA-MM-JJ HH:MM:SS » (ou le début seulement : « AAAA-MM-JJ »)
    pub depuis: String,
    pub jusqua: String,
    pub limite: usize,
    /// Au-delà, la recherche s'arrête et rend ce qu'elle a (chronologies : 5 s au plus)
    pub echeance: Option<Instant>,
}

/// Événements correspondants, du plus récent au plus ancien
pub fn rechercher(f: &Filtre) -> Vec<Evenement> {
    let jour = |h: &str| h.chars().filter(|c| c.is_ascii_digit()).take(8).collect::<String>();
    let (jour_min, jour_max) = (jour(&f.depuis), jour(&f.jusqua));
    let mut fichiers: Vec<(String, PathBuf)> = fs::read_dir(dossier()).into_iter().flatten().flatten()
        .filter_map(|e| {
            let nom = e.file_name().to_string_lossy().to_string();
            let j = nom.strip_prefix("evenements-")?.strip_suffix(".ndjson")?.to_string();
            (jour_min.is_empty() || j >= jour_min).then_some(())?;
            (jour_max.is_empty() || j <= jour_max).then_some(())?;
            Some((j, e.path()))
        })
        .collect();
    fichiers.sort_by(|a, b| b.0.cmp(&a.0));
    let texte = f.texte.to_lowercase();
    let rang = crate::export::rang(&f.niveau_min);
    let mut sortie = Vec::new();
    for (_, chemin) in fichiers {
        if f.echeance.is_some_and(|d| Instant::now() >= d) {
            return sortie;
        }
        // Propriétaire contrôlé, comme tout fichier du dossier de données
        let Some(contenu) = commun::lire_fichier_proprietaire(&chemin) else { continue };
        for ligne in contenu.lines().rev() {
            if f.echeance.is_some_and(|d| Instant::now() >= d) {
                return sortie;
            }
            if !texte.is_empty() && !ligne.to_lowercase().contains(&texte) {
                continue;
            }
            let Ok(e) = serde_json::from_str::<Evenement>(ligne) else { continue };
            if (!f.source.is_empty() && e.source != f.source)
                || (!f.type_.is_empty() && e.type_ != f.type_)
                || crate::export::rang(&e.niveau) < rang
                || (!f.depuis.is_empty() && e.heure.as_str() < f.depuis.as_str())
                || (!f.jusqua.is_empty() && e.heure.as_str() > f.jusqua.as_str() && !e.heure.starts_with(f.jusqua.as_str()))
            {
                continue;
            }
            sortie.push(e);
            if sortie.len() >= f.limite {
                return sortie;
            }
        }
    }
    sortie
}

// ------------------------------------------------------------ écriture et corrélation

/// Fichier du jour ouvert (AAAAMMJJ) et sa taille (plafond du jour, A-6-3)
pub(crate) struct FichierJour<W> {
    jour: String,
    f: W,
    taille: u64,
    /// Dernière écriture en échec, peut-être coupée : la suivante commence par une fin de ligne
    coupee: bool,
}

/// Issue de l'écriture d'un événement
#[derive(Debug, PartialEq)]
pub(crate) enum Ecriture {
    Ecrit,
    Plafonne,
    /// Non écrit, et pourquoi
    Echec(String),
}

/// Écrit un événement dans le fichier de son jour, ouvert par `ouvrir` (fichier et taille actuelle) s'il n'est pas déjà ce
/// fichier (testé avec un écrivain fourni). Ouverture ou écriture impossible, heure illisible : rendu en échec, jamais tenu
/// pour écrit (audit du 2026-11-29, D-21) ; une ouverture refusée est essayée de nouveau à l'événement suivant
pub(crate) fn ecrire_evenement<W: Write>(fichier: &mut Option<FichierJour<W>>, e: &Evenement,
                                         ouvrir: impl FnOnce(&str) -> std::io::Result<(W, u64)>) -> Ecriture {
    // Fichier du jour de l'événement (AAAAMMJJ)
    let jour: String = e.heure.chars().filter(|c| c.is_ascii_digit()).take(8).collect();
    if jour.len() != 8 {
        return Ecriture::Echec("heure de l'événement illisible".into());
    }
    let mut ligne = match serde_json::to_string(e) {
        Ok(l) => l,
        Err(er) => return Ecriture::Echec(format!("mise en forme : {er}")),
    };
    if fichier.as_ref().is_none_or(|x| x.jour != jour) {
        *fichier = None;
        match ouvrir(&jour) {
            Ok((f, taille)) => *fichier = Some(FichierJour { jour, f, taille, coupee: false }),
            Err(er) => return Ecriture::Echec(format!("ouverture : {er}")),
        }
    }
    let Some(x) = fichier.as_mut() else { return Ecriture::Echec("fichier du jour non ouvert".into()) };
    if !place_du_jour(x.taille, ligne.len() + usize::from(x.coupee)) {
        return Ecriture::Plafonne;
    }
    ligne.push('\n');
    if x.coupee {
        ligne.insert(0, '\n');
    }
    match x.f.write_all(ligne.as_bytes()) {
        Ok(()) => {
            x.taille = x.taille.saturating_add(ligne.len() as u64);
            x.coupee = false;
            Ecriture::Ecrit
        }
        Err(er) => {
            x.coupee = true;
            Ecriture::Echec(format!("écriture : {er}"))
        }
    }
}

/// Événement non écrit (ouverture ou écriture du fichier du jour impossible, heure illisible) : compté dans `compteur` (SAN-013),
/// une ligne dite par `dire` à la 1re, 10e, 100e… (testé)
pub(crate) fn compter_non_ecrit(raison: &str, compteur: &std::sync::atomic::AtomicU64, dire: impl FnOnce(&str)) {
    let n = compteur.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if puissance_de_dix(n) {
        dire(&format!("mini-SIEM : {n} événement(s) non écrit(s) depuis le démarrage, dernière raison : {raison}"));
    }
}

fn boucle(rx: Receiver<Evenement>, alertes: Arc<Mutex<Vec<Alerte>>>) {
    let mut correlation = Correlation::default();
    let mut incidents: Vec<Incident> = commun::lire("incidents.json").unwrap_or_default();
    // Fichier du jour ouvert, et sa taille (plafond du jour, A-6-3)
    let mut fichier: Option<FichierJour<fs::File>> = None;
    // Jamais de soustraction qui panique, quelle que soit l'origine d'Instant (audit du 2026-11-14, A1)
    let mut dernier_menage = Instant::now().checked_sub(Duration::from_secs(86_400)).unwrap_or_else(Instant::now);
    let mut ecrits = 0u64;
    while let Ok(e) = rx.recv() {
        let ecriture = ecrire_evenement(&mut fichier, &e, |jour| {
            let f = commun::ouvrir_pour_ecrire(fs::OpenOptions::new().create(true).append(true),
                dossier().join(format!("evenements-{jour}.ndjson")))?;
            let taille = f.metadata().map(|m| m.len()).unwrap_or(0);
            Ok((f, taille))
        });
        // Plafond du jour atteint, ou fichier du jour impossible à ouvrir ou à écrire (D-21) : l'événement n'est pas écrit
        // (compté ; une ligne de journal à la 1re, 10e, 100e…) ; la corrélation le voit quand même
        match ecriture {
            Ecriture::Ecrit => {
                ecrits += 1;
                if ecrits == 1 || ecrits % 5000 == 0 {
                    commun::journal(&format!("mini-SIEM : {ecrits} événement(s) enregistré(s) depuis le démarrage"));
                }
            }
            Ecriture::Plafonne => {
                let n = PLAFONNES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if puissance_de_dix(n) {
                    commun::journal(&format!("mini-SIEM : plafond du jour atteint ({} Mo), {n} événement(s) non écrit(s) depuis le démarrage", PLAFOND_JOUR / (1024 * 1024)));
                }
            }
            Ecriture::Echec(raison) => compter_non_ecrit(&raison, &NON_ECRITS, commun::journal),
        }
        let nouveaux = correlation.analyser(&e);
        if !nouveaux.is_empty() {
            for i in &nouveaux {
                commun::journal(&format!("incident {} : {} — {}", i.niveau, i.titre, i.resume));
                alertes.lock().unwrap().push(alerte_de_correlation(i));
            }
            incidents.extend(nouveaux);
            if incidents.len() > 500 {
                let surplus = incidents.len() - 500;
                incidents.drain(..surplus);
            }
            let _ = commun::ecrire("incidents.json", &incidents);
        }
        if dernier_menage.elapsed() > Duration::from_secs(3600) {
            menage();
            dernier_menage = Instant::now();
        }
    }
}

/// Alerte levée par un incident de corrélation ; elle porte l'entité du producteur (source ou compte, PR 4.3)
pub(crate) fn alerte_de_correlation(i: &Incident) -> Alerte {
    Alerte {
        // Corrélation R<n> : règle COR-R<n> du registre
        regle: regle_correlation(&i.regle),
        id: commun::nouvel_id(),
        heure: i.heure.clone(),
        niveau: i.niveau.clone(),
        score: if i.niveau == "Critique" { 10 } else { 5 },
        processus: "corrélation".into(),
        destination: format!("incident : {}", i.titre),
        raisons: i.resume.clone(),
        mitre: i.mitre.clone(),
        entite: i.entite.clone(),
        ..Default::default()
    }
}

/// Place pour une ligne de `ligne` octets (plus la fin de ligne) dans le fichier du jour qui en a `taille_jour` (pure, testée)
pub(crate) fn place_du_jour(taille_jour: u64, ligne: usize) -> bool {
    taille_jour.saturating_add(ligne as u64).saturating_add(1) <= PLAFOND_JOUR
}

/// Fichiers à supprimer (décision pure, testée ; audit du 2026-11-23, A-6-3) parmi `fichiers` (jour AAAAMMJJ, taille) :
/// ceux d'avant `limite` (30 jours), puis, tant que le total dépasse 1 Go, les plus anciens. Le fichier du jour
/// (`aujourdhui`, et tout jour daté d'après) n'est jamais supprimé : un jour en excès est borné par `PLAFOND_JOUR` à
/// l'écriture et ne chasse plus les autres. Rend (indice dans `fichiers`, supprimé pour la taille), du plus ancien au plus récent
pub(crate) fn a_supprimer(fichiers: &[(String, u64)], limite: &str, aujourdhui: &str) -> Vec<(usize, bool)> {
    let mut ordre: Vec<usize> = (0..fichiers.len()).collect();
    ordre.sort_by(|&a, &b| fichiers[a].0.cmp(&fichiers[b].0));
    // Le jour courant compte pour sa part bornée : un fichier du jour gonflé (écrit avant le plafond) ne chasse rien
    let mut total: u64 = fichiers.iter().fold(0u64, |t, f| t.saturating_add(if f.0.as_str() >= aujourdhui { f.1.min(PLAFOND_JOUR) } else { f.1 }));
    let mut sortie = Vec::new();
    for i in ordre {
        let (jour, taille) = (&fichiers[i].0, fichiers[i].1);
        if jour.as_str() >= aujourdhui {
            continue;
        }
        let vieux = jour.as_str() < limite;
        if vieux || total > TAILLE_MAX {
            sortie.push((i, !vieux));
            total = total.saturating_sub(taille);
        }
    }
    sortie
}

/// Jour AAAAMMJJ d'un instant (heure locale, comme les noms des fichiers)
fn jour_de(t: std::time::SystemTime) -> String {
    commun::heure(t).chars().filter(|c| c.is_ascii_digit()).take(8).collect()
}

/// Supprime les fichiers de plus de 30 jours, puis les plus anciens au-delà de 1 Go, jamais celui du jour (`a_supprimer`)
fn menage() {
    let Ok(lecture) = fs::read_dir(dossier()) else { return };
    let fichiers: Vec<(String, u64, PathBuf)> = lecture
        .flatten()
        .filter_map(|f| {
            let nom = f.file_name().to_string_lossy().to_string();
            let jour = nom.strip_prefix("evenements-")?.strip_suffix(".ndjson")?.to_string();
            Some((jour, f.metadata().ok()?.len(), f.path()))
        })
        .collect();
    let maintenant = std::time::SystemTime::now();
    let limite = maintenant.checked_sub(Duration::from_secs(JOURS_CONSERVES * 86_400)).map(jour_de).unwrap_or_default();
    let tailles: Vec<(String, u64)> = fichiers.iter().map(|(j, t, _)| (j.clone(), *t)).collect();
    for (i, par_taille) in a_supprimer(&tailles, &limite, &jour_de(maintenant)) {
        let Some((jour, _, chemin)) = fichiers.get(i) else { continue };
        if fs::remove_file(chemin).is_ok() && par_taille {
            let n = PURGES_TAILLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            commun::journal(&format!("mini-SIEM : evenements-{jour}.ndjson supprimé pour la taille totale (1 Go) ; {n} fichier(s) depuis le démarrage"));
        }
    }
}

/// Décision pure (testée, audit du 2026-11-23, B-5-02) : « compte créé » (nom, SID) et « ajouté aux Administrateurs »
/// (nom, SID) désignent le même compte. SID connus des deux côtés : ils décident ; sinon noms égaux après le dernier
/// « \ », sans casse. Jamais une sous-chaîne (« adm » créé n'est pas « admin2 » ajouté) ; nom vide ou « - » : non
pub(crate) fn meme_compte(cree: (&str, &str), ajoute: (&str, &str)) -> bool {
    let sid = |s: &str| Some(s.trim()).filter(|s| s.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("S-"))).map(str::to_ascii_uppercase);
    if let (Some(a), Some(b)) = (sid(cree.1), sid(ajoute.1)) {
        return a == b;
    }
    let nom = |s: &str| Some(s.rsplit('\\').next().unwrap_or("").trim().to_lowercase()).filter(|n| !n.is_empty() && n != "-");
    matches!((nom(cree.0), nom(ajoute.0)), (Some(a), Some(b)) if a == b)
}

/// Moteur de corrélation : règles à fenêtre de temps, chaque incident n'est levé qu'une fois par clé et par heure
#[derive(Default)]
pub(crate) struct Correlation {
    echecs: HashMap<String, VecDeque<(Instant, String)>>,
    /// Comptes créés depuis moins de 30 minutes : (nom, SID) → heure
    comptes_crees: HashMap<(String, String), Instant>,
    alertes_processus: HashMap<String, VecDeque<(Instant, String, String)>>,
    deja: HashMap<String, Instant>,
    /// Entités récentes de chaque règle (une heure), pour `entite_bornee`
    entites: HashMap<String, VecDeque<(Instant, String)>>,
}

/// Plafonds des files de corrélation (audit du 2026-11-14, A5) : événements gardés par clé, et clés distinctes ; au-delà,
/// la clé la moins récemment active est oubliée (une inondation de sources ne bloque pas l'entrée d'une source nouvelle)
pub(crate) const MAX_PAR_CLE: usize = 200;
pub(crate) const MAX_CLES: usize = 5000;

/// Garde au plus MAX_CLES clés : si `cle` est nouvelle et la table pleine, retire les files vides puis, s'il le faut,
/// une clé du même type que `cle` (compte ou adresse), de préférence à un seul événement, sinon la moins récente (pur,
/// testé). Une inondation de comptes locaux n'évince donc pas la file d'une adresse distante (audit de #176, S176-02)
pub(crate) fn borner_cles<T>(table: &mut HashMap<String, VecDeque<T>>, cle: &str, dernier: impl Fn(&VecDeque<T>) -> Option<Instant>) {
    if table.len() < MAX_CLES || table.contains_key(cle) {
        return;
    }
    table.retain(|_, f| !f.is_empty());
    let compte = |k: &str| k.starts_with("compte ");
    while table.len() >= MAX_CLES {
        let meme_type = table.keys().any(|k| compte(k) == compte(cle));
        let Some(vieille) = table.iter().filter(|(k, _)| !meme_type || compte(k) == compte(cle))
            .min_by_key(|(_, f)| (f.len(), dernier(f))).map(|(k, _)| k.clone()) else { break };
        table.remove(&vieille);
    }
}

/// Entités distinctes d'une même règle de corrélation par heure ; au-delà, regroupées
pub(crate) const MAX_ENTITES_PAR_REGLE: usize = 10;

/// Compte sans domaine, en minuscules (« POSTE\essai » → « essai »)
fn compte_de(u: &str) -> String {
    u.rsplit('\\').next().unwrap_or("").to_lowercase()
}

/// Image du service ou du pilote installé, lue par COR-R10 (testé)
pub(crate) fn image_installee(e: &Evenement) -> PathBuf {
    crate::hygiene::chemin_image(e.destination_pour_analyse())
}

impl Correlation {
    /// Entité d'un incident de corrélation, bornée (phase 4, PR 4.3) : au-delà de `MAX_ENTITES_PAR_REGLE` entités
    /// distinctes d'une même règle en une heure, les suivantes sont regroupées sous `COR-<règle>:regroupees`. Une attaque
    /// répartie sur des centaines d'adresses ou de comptes n'ouvre donc pas des centaines d'incidents (plafond du suivi :
    /// 500, au-delà duquel les alertes ne sont plus suivies)
    fn entite_bornee(&mut self, regle: &str, entite: String) -> String {
        let vues = self.entites.entry(regle.to_string()).or_default();
        vues.retain(|(t, _)| t.elapsed() < Duration::from_secs(3600));
        if vues.iter().any(|(_, x)| *x == entite) {
            return entite;
        }
        if vues.len() >= MAX_ENTITES_PAR_REGLE {
            return format!("COR-{regle}:regroupees");
        }
        vues.push_back((Instant::now(), entite.clone()));
        entite
    }

    fn une_fois(&mut self, cle: String) -> bool {
        self.deja.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
        if self.deja.contains_key(&cle) {
            return false;
        }
        self.deja.insert(cle, Instant::now());
        true
    }

    /// Incidents levés par un événement (testé : tests_detection.rs, COR-R1 à COR-R9)
    pub(crate) fn analyser(&mut self, e: &Evenement) -> Vec<Incident> {
        let mut sortie = Vec::new();
        // Entité de l'incident (phase 4, PR 4.3) : la source des échecs (adresse, ou compte sans adresse) pour COR-R1 ; le
        // compte qui a ouvert la session pour COR-R2 et R9, qui se rejoignent ; le compte pour COR-R3 ; sinon la règle et
        // sa clé. R1, R2 et R9 passent par `entite_bornee`
        let mut incident = |entite: String, regle: &str, titre: &str, niveau: &str, mitre: &str, resume: String, evenements: Vec<String>| {
            // Technique tirée de la table des règles (couverture ATT&CK, lot 2) ; COR-R7 garde celle de son événement
            let mitre = crate::mitre::identifiants_de_regle(&regle_correlation(regle), mitre).join(" / ");
            sortie.push(Incident {
                entite,
                id: commun::nouvel_id(),
                heure: e.heure.clone(),
                regle: regle.into(),
                titre: titre.into(),
                niveau: niveau.into(),
                mitre: mitre.into(),
                resume,
                evenements,
            });
        };
        let trace = |e: &Evenement| format!("{} [{}] {}", e.heure, e.source, e.message);

        match e.type_.as_str() {
            // R1 / R2 : force brute, puis réussite depuis la même source
            "echec-session" => {
                let cle = if e.ip.is_empty() { format!("compte {}", e.utilisateur) } else { e.ip.clone() };
                borner_cles(&mut self.echecs, &cle, |f| f.back().map(|x| x.0));
                let file = self.echecs.entry(cle.clone()).or_default();
                file.push_back((Instant::now(), trace(e)));
                file.retain(|(t, _)| t.elapsed() < Duration::from_secs(1800));
                // Au plus MAX_PAR_CLE échecs gardés par source (audit du 2026-11-14, A5) : plus de recopie illimitée
                while file.len() > MAX_PAR_CLE {
                    file.pop_front();
                }
                let recents: Vec<String> = file.iter().filter(|(t, _)| t.elapsed() < Duration::from_secs(300)).map(|(_, s)| s.clone()).collect();
                if recents.len() >= 5 && self.une_fois(format!("R1|{cle}")) {
                    let entite = self.entite_bornee("R1", format!("source:{cle}"));
                    incident(entite, "R1", "Tentatives de mot de passe en série", "Alerte", "T1110",
                        format!("{} échecs d'ouverture de session en 5 minutes ({cle})", recents.len()), recents.into_iter().rev().take(20).collect());
                }
            }
            "ouverture-session" => {
                for cle in [e.ip.clone(), format!("compte {}", e.utilisateur)] {
                    let Some(file) = self.echecs.get(&cle) else { continue };
                    let n = file.len();
                    let mut evts: Vec<String> = file.iter().map(|(_, s)| s.clone()).rev().take(19).collect();
                    if n >= 5 && self.une_fois(format!("R2|{cle}")) {
                        evts.insert(0, trace(e));
                        let compte = compte_de(&e.utilisateur);
                        let entite = self.entite_bornee("R2", if compte.is_empty() { format!("source:{cle}") } else { format!("compte:{compte}") });
                        incident(entite, "R2", "Session ouverte après une série d'échecs", "Critique", "T1110",
                            format!("{} a ouvert une session après {n} échecs depuis la même source ({cle}) : mot de passe probablement deviné",
                                e.utilisateur), evts);
                    }
                }
                // R9 : bureau à distance ou session réseau depuis une adresse publique
                if !e.ip.is_empty() && e.ip.parse().map(|a| crate::parefeu::publique(&a)).unwrap_or(false) && self.une_fois(format!("R9|{}|{}", e.ip, e.utilisateur)) {
                    let rdp = e.message.contains("bureau à distance");
                    let compte = compte_de(&e.utilisateur);
                    let entite = self.entite_bornee("R9", if compte.is_empty() { format!("source:{}", e.ip) } else { format!("compte:{compte}") });
                    incident(entite, "R9", if rdp { "Bureau à distance ouvert depuis Internet" } else { "Session ouverte depuis Internet" },
                        if rdp { "Critique" } else { "Alerte" }, "T1133", e.message.clone(), vec![trace(e)]);
                }
            }
            // R3 : compte créé puis ajouté aux administrateurs
            "compte-cree" => {
                self.comptes_crees.retain(|_, t| t.elapsed() < Duration::from_secs(1800));
                self.comptes_crees.insert((e.destination.clone(), e.sid.clone()), Instant::now());
            }
            "ajout-administrateurs" => {
                let membre = e.processus.rsplit('\\').next().unwrap_or("").to_lowercase();
                let nouveau = self.comptes_crees.keys().any(|(nom, sid)| meme_compte((nom, sid), (&e.processus, &e.sid)));
                if self.une_fois(format!("R3|{membre}")) {
                    if nouveau {
                        incident(format!("compte:{membre}"), "R3", "Nouveau compte administrateur", "Critique", "T1136.001",
                            format!("un compte créé il y a moins de 30 minutes a été ajouté aux Administrateurs : {}", e.message), vec![trace(e)]);
                    } else {
                        incident(format!("compte:{membre}"), "R3b", "Ajout au groupe Administrateurs", "Alerte", "T1098", e.message.clone(), vec![trace(e)]);
                    }
                }
            }
            // R4 : effacement d'un journal
            "journal-efface" => {
                if self.une_fois(format!("R4|{}", e.message)) {
                    incident(format!("COR-R4:{}", e.message), "R4", "Journal d'événements effacé", "Critique", "T1685.005",
                        format!("{} : technique classique pour effacer les traces d'une intrusion", e.message), vec![trace(e)]);
                }
            }
            // R5 : service installé depuis un dossier inscriptible par l'utilisateur
            "service-installe" => {
                // R10 : pilote vulnérable connu (BYOVD), où qu'il soit sur le disque
                let image = image_installee(e);
                if image.extension().map(|x| x.eq_ignore_ascii_case("sys")).unwrap_or(false) {
                    if let Some(h) = crate::hygiene::pilote_vulnerable(&image) {
                        if self.une_fois(format!("R10|{h}")) {
                            incident(format!("COR-R10:{h}"), "R10", "Pilote vulnérable installé (BYOVD)", "Critique", "T1068",
                                format!("{} : ce pilote figure dans LOLDrivers (SHA-256 {}…) ; il sert à désactiver les antivirus depuis le noyau",
                                    e.message, &h[..16]), vec![trace(e)]);
                        }
                    }
                }
                // Texte d'origine : le masquage d'un nom de service fabriqué peut cacher le chemin (S337-02)
                let m = e.message_pour_analyse().to_lowercase();
                let suspect = [r"\temp\", r"\appdata\", r"\users\public\", r"\downloads\", r"\téléchargements\", r"\programdata\"]
                    .iter().any(|d| m.contains(d)) || m.contains("powershell") || m.contains("cmd.exe /c") || m.contains("cmd /c");
                if suspect && self.une_fois(format!("R5|{}", e.processus)) {
                    incident(format!("COR-R5:{}", e.processus), "R5", "Service installé depuis un emplacement suspect", "Critique", "T1543.003",
                        format!("{} : les services légitimes s'installent dans Program Files ou Windows", e.message), vec![trace(e)]);
                }
            }
            // R7 : service de sécurité arrêté, politique d'audit modifiée
            "etat-service" | "politique-audit-modifiee" if e.niveau != "Info" => {
                if self.une_fois(format!("R7|{}", e.message)) {
                    incident(format!("COR-R7:{}", e.message), "R7", "Protection affaiblie", "Alerte", &e.mitre.clone(), e.message.clone(), vec![trace(e)]);
                }
            }
            _ => {}
        }

        // R6 : un même programme déclenche au moins 3 détections différentes en 10 minutes (attaque en plusieurs étapes)
        if e.source == "alerte" && e.type_ != "incident" && !e.processus.is_empty() && e.niveau != "Info" {
            let cle = e.processus.to_lowercase();
            borner_cles(&mut self.alertes_processus, &cle, |f| f.back().map(|x| x.0));
            let file = self.alertes_processus.entry(cle.clone()).or_default();
            // Détection distincte : technique et clé de mots du comportement (couverture ATT&CK, lot 2 : la technique seule
            // est la même pour toute une règle ; audit de #246, S246-02)
            let detection = format!("{}#{}", e.mitre, crate::mitre::cle_mots(&format!("{} {}", e.message, e.destination)));
            file.push_back((Instant::now(), detection, trace(e)));
            file.retain(|(t, _, _)| t.elapsed() < Duration::from_secs(600));
            while file.len() > MAX_PAR_CLE {
                file.pop_front();
            }
            let distinctes: HashSet<&String> = file.iter().map(|(_, d, _)| d).collect();
            if distinctes.len() >= 3 {
                let evts: Vec<String> = file.iter().map(|(_, _, s)| s.clone()).collect();
                let n = distinctes.len();
                if self.une_fois(format!("R6|{cle}")) {
                    incident(format!("COR-R6:{cle}"), "R6", "Attaque en plusieurs étapes", "Critique", "",
                        format!("{} a déclenché {n} détections différentes en 10 minutes", e.processus), evts);
                }
            }
        }
        sortie
    }
}
