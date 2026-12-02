//! Types et fichiers partagés avec l'interface C# (deR4Tizer.exe) : mêmes noms de champs JSON
//! (PascalCase), mêmes fichiers dans C:\ProgramData\deR4Tizer.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VERSION: &str = "4.4";
pub const NOM_SERVICE: &str = "deR4Tizer";
pub const NOM_PIPE: &str = r"\\.\pipe\deR4Tizer";
pub const SEUIL_ALERTE: i32 = 3;

static DOSSIER: OnceLock<PathBuf> = OnceLock::new();

pub fn definir_dossier(p: PathBuf) {
    let _ = DOSSIER.set(p);
}

pub fn dossier() -> &'static PathBuf {
    DOSSIER.get_or_init(|| {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("deR4Tizer")
    })
}

/// Les fichiers écrits par l'ancien service C# peuvent contenir `null` là où on attend une chaîne
fn nul_vide<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// Bloc de réglages à `null` (l'interface ne crée pas les blocs absents de config.json) : valeurs par défaut
fn nul_par_defaut<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(rename_all = "PascalCase", default)]
pub struct FluxInfo {
    pub cle: String,
    /// Codes stables des indices du score (comportement de l'alerte : empreinte des exceptions), hors etat.json
    #[serde(skip)]
    pub codes: String,
    pub score: i32,
    pub processus: String,
    pub pid: u32,
    pub chemin: String,
    pub signataire: String,
    pub ip: String,
    pub nom_dns: Option<String>,
    pub port: u16,
    pub raisons: String,
    pub premiere_vue: String,
    pub connexions: usize,
    pub parent: Option<String>,
    pub ligne_commande: Option<String>,
    /// « téléchargé depuis … » (marque Mark of the Web), s'il y a lieu
    pub origine: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Etat {
    pub mis_a_jour: String,
    pub demarrage: String,
    pub version: String,
    pub journal_dns_actif: bool,
    pub ip_connues: usize,
    pub source_processus: String,
    pub bureau_a_distance: bool,
    pub flux: Vec<FluxInfo>,
    pub peripheriques: Vec<UsagePeripherique>,
    pub outils_distants: Vec<OutilDistant>,
    pub ecoutes: Vec<Ecoute>,
    pub defender: crate::defender::EtatDefender,
    pub chaines: Vec<crate::chaines::Chaine>,
    /// Vrai si le budget de `chaines` (`chaines::BUDGET_CHAINES`) a fait retirer des signaux, des nœuds ou des chaînes
    /// (audit de #323, S323-01)
    pub chaines_tronquees: bool,
    /// Vrai dès que le mode panique n'est pas proprement inactif (actif ou incertain) : « Rétablir Internet » reste offert
    pub panique: bool,
    /// « active », « inactive » ou « incertaine » : compté sur les règles du pare-feu, pas sur le drapeau seul (PR 6.5)
    pub panique_etat: String,
    pub exposition: crate::parefeu::Exposition,
    /// Vide si la protection du dossier de données est vérifiée ; sinon la raison de l'échec
    pub protection_donnees: String,
    /// Registre des réponses (reponses.json) : vide s'il est écrit normalement ; sinon « EcritureEnEchec » (avec le début
    /// de l'échec), « LectureRefusee », « ContenuIllisible » ou « ProtectionEnEchec » (échéances de la session perdues au
    /// redémarrage). Code traduit par l'interface
    pub registre_reponses: String,
    pub registre_reponses_depuis: String,
    /// Exceptions et comportements appris d'un format d'empreinte précédent, qui ne s'appliquent plus (jamais perdus en
    /// silence : dits dans la page Santé ; revue de l'auditeur du 2026-11-22, point 2)
    pub exceptions_perimees: u32,
    pub appris_perimes: u32,
    /// apprentissage.json présent mais non chargé au démarrage (droits, verrou, contenu mal formé non mis de côté) : les
    /// exceptions posées depuis tiennent en mémoire seulement (page Santé)
    pub apprentissage_non_charge: bool,
    /// config.json présent mais non chargé (lecture refusée, impossible ou contenu mal formé ; audit du 2026-11-23, C-3) :
    /// le service tourne avec la configuration par défaut et ne réécrit jamais le fichier (page Santé, SAN-014)
    pub configuration_non_chargee: bool,
    /// État de chaque collecte (phase 3.3) et règles dont la télémétrie n'est pas lue (ou ne l'est qu'en partie)
    pub collectes: Vec<crate::collectes::EtatCollecte>,
    pub regles_sans_collecte: Vec<String>,
    pub regles_degradees: Vec<String>,
    /// Pour chaque règle sans collecte, les sources dont l'une au moins manque (phase 3.3d, lues par l'interface)
    pub causes_sans_collecte: Vec<crate::collectes::CauseSansCollecte>,
    /// États effectifs des réponses automatiques (T-18) : ce qui agirait vraiment, pas seulement le réglage
    pub reponses_auto: EtatReponsesAuto,
    /// États effectifs de l'export syslog et de l'API d'export (T-18)
    pub syslog: EtatSortie,
    pub api: EtatSortie,
    /// Alertes gardées seulement en mémoire, pas encore dans alertes.json (R-4) : l'interface le dit au-dessus de la liste
    /// des alertes et dans la page Santé
    pub alertes_non_ecrites: EtatAlertesNonEcrites,
}

/// États effectifs des réponses automatiques (T-18, décisions pures de `politique.rs`), en codes stables traduits par
/// l'interface : « Desactive », « Actif », « Partiel », « SansEffet », « NonVerifiable ». Vides dans un etat.json écrit
/// avant
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct EtatReponsesAuto {
    /// Suspension d'un programme qui touche un leurre (`politique::etat_rancongiciel`)
    pub rancongiciel: String,
    /// Blocage au pare-feu des adresses du niveau 3 (`politique::etat_blocage_listes`)
    pub blocage_listes: String,
}

/// État effectif d'une sortie vers un tiers (T-18) : réglage, et code « Desactive », « Joignable », « EnEchec » ou
/// « NonVerifiable » (`export::etat_syslog`, `api::etat_api`). Ni hôte, ni port, ni adresse
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct EtatSortie {
    pub actif: bool,
    pub etat: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct EntreeDemarrage {
    /// Anomalie du relevé des tâches, posée par le service seul : jamais déduite du texte de la commande, qu'une tâche choisit (relecture de #106, R3)
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub anomalie: bool,
    #[serde(deserialize_with = "nul_vide")]
    pub cle: String,
    #[serde(deserialize_with = "nul_vide")]
    pub categorie: String,
    #[serde(deserialize_with = "nul_vide")]
    pub nom: String,
    #[serde(deserialize_with = "nul_vide")]
    pub commande: String,
    #[serde(deserialize_with = "nul_vide")]
    pub cible: String,
    #[serde(deserialize_with = "nul_vide")]
    pub signataire: String,
    #[serde(deserialize_with = "nul_vide")]
    pub remarque: String,
    #[serde(deserialize_with = "nul_vide")]
    pub depuis: String,
    /// Commande lue par la détection quand `commande` (publiée) a été bornée secrets masqués : la même commande bornée,
    /// NON masquée (audit de #324, S324-03 : la détection lit la ligne non masquée). Jamais écrite ni publiée
    #[serde(skip)]
    pub commande_analysee: Option<String>,
    /// Empreinte à clé (« v2- » + HMAC-SHA256 de l'emplacement exact de l'entrée et de la commande entière NON masquée, clé
    /// locale réservée à SYSTEM et aux administrateurs) : un changement à l'intérieur d'une zone masquée se voit encore
    /// après un redémarrage, sans que le fichier serve d'oracle, ni hors ligne ni en ligne (revue de #328, D2, S328-07,
    /// A324-8). Vide ou d'une autre version : référence écrite avant, réenregistrée sans alerte au premier relevé
    #[serde(deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub empreinte: String,
    /// Cible lue par la signature et les remarques quand `cible` (publiée) a été masquée (revue de #328, S328-01). Jamais
    /// écrite ni publiée
    #[serde(skip)]
    pub cible_analysee: Option<String>,
}

impl EntreeDemarrage {
    /// Commande que lit la détection (cible, remarques) : jamais la copie masquée
    pub fn commande_pour_analyse(&self) -> &str {
        self.commande_analysee.as_deref().unwrap_or(&self.commande)
    }

    /// Cible que lisent la signature et les remarques : jamais la copie masquée
    pub fn cible_pour_analyse(&self) -> &str {
        self.cible_analysee.as_deref().unwrap_or(&self.cible)
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct UsagePeripherique {
    pub peripherique: String,
    pub programme: String,
    pub chemin: String,
    pub dernier_debut: String,
    pub derniere_fin: String,
    pub en_cours: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct OutilDistant {
    pub nom: String,
    pub pid: u32,
    pub chemin: String,
    pub signataire: String,
    pub depuis: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Ecoute {
    pub programme: String,
    pub chemin: String,
    pub pid: u32,
    pub adresse: String,
    pub port: u16,
    pub signataire: String,
    pub depuis: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct SourceMenace {
    pub nom: String,
    #[serde(rename = "Type")]
    pub type_: String,
    pub confiance: String,
    pub entrees: usize,
    pub statut: String,
    pub mis_a_jour: Option<String>,
    pub licence: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct InfosMenaces {
    pub mis_a_jour: String,
    pub total_ip: usize,
    pub total_reseaux: usize,
    pub total_domaines: usize,
    pub sources: Vec<SourceMenace>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "PascalCase", default)]
pub struct Config {
    /// Bloque au pare-feu, dès qu'une connexion est vue, les IP de Spamhaus DROP et de Feodo Tracker
    pub blocage_auto_menaces: bool,
    /// Suspend aussitôt le programme qui modifie un fichier leurre (rançongiciel probable)
    pub reponse_auto_rancongiciel: bool,
    /// Langue de l'interface : "fr" ou "en"
    #[serde(deserialize_with = "nul_vide")]
    pub langue: String,
    #[serde(deserialize_with = "nul_par_defaut")]
    pub syslog: ConfigSyslog,
    #[serde(deserialize_with = "nul_par_defaut")]
    pub api: ConfigApi,
    /// Prévention d'intrusion : l'IDS bloque au pare-feu l'adresse distante des règles « drop » ou de priorité 1
    pub ips: bool,
    /// Utiliser aussi les listes de menaces non commerciales ou aux conditions non vérifiées (usage personnel)
    pub listes_restreintes: bool,
    #[serde(deserialize_with = "nul_par_defaut")]
    pub notifications: ConfigNotifications,
    #[serde(deserialize_with = "nul_par_defaut")]
    pub maj: ConfigMaj,
    /// Filtrage par nom de domaine (phase 7) : catégories actives (vide par défaut : rien n'est téléchargé ni bloqué)
    /// et domaines autorisés par l'utilisateur
    #[serde(deserialize_with = "nul_par_defaut")]
    pub filtrage: ConfigFiltrage,
}

/// Filtrage par nom de domaine (phase 7, PR 7.2, `filtrage.rs`). Aucun effet réseau avant le résolveur local (7.3, 7.4)
#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConfigFiltrage {
    /// « securite », « publicite » ; noms inconnus ignorés
    pub categories: Vec<String>,
    /// Domaines jamais bloqués (et leurs sous-domaines), `filtrage::MAX_AUTORISES` au plus ; commandes
    /// filtrageAutoriser et filtrageRetirer
    pub autorises: Vec<String>,
    /// Filtrage activé sur les cartes (PR 7.4, commande `filtrage`) : repris au démarrage du service
    pub actif: bool,
    /// Résolveur d'amont : vide, celui du réseau (défaut) ; sinon la clé d'un résolveur tiers compilé (« quad9 ») (PR 7.6)
    pub amont: String,
}

/// Clé d'une commande reçue qui diffère d'une clé connue par la seule casse (« langue » à côté de « Langue ») :
/// l'interface (.NET, clés lues sans tenir compte de la casse) en afficherait la valeur à la confirmation, alors que le
/// service (serde, sensible à la casse) l'ignorerait et appliquerait l'autre (audit AUD6-03). `modele` : la valeur par
/// défaut sérialisée, qui donne les clés connues à chaque niveau. Une clé inconnue sans homonyme reste ignorée des deux
/// côtés, comme avant.
/// Texte illisible comme valeur JSON : refusé (Some), jamais laissé passer : serde_json peut lire comme Config un texte
/// qu'il refuse comme valeur (surrogat isolé ou nombre hors plage dans un champ ignoré : audit de sécurité S58-01).
pub fn cle_ambigue(texte: &str, modele: &serde_json::Value) -> Option<String> {
    fn chercher(v: &serde_json::Value, m: &serde_json::Value, chemin: &str) -> Option<String> {
        let (serde_json::Value::Object(v), serde_json::Value::Object(m)) = (v, m) else { return None };
        for (k, sous) in v {
            let nom = if chemin.is_empty() { k.clone() } else { format!("{chemin}.{k}") };
            match m.get(k) {
                Some(sm) => {
                    if let Some(c) = chercher(sous, sm, &nom) {
                        return Some(c);
                    }
                }
                None if m.keys().any(|c| c.eq_ignore_ascii_case(k)) => return Some(nom),
                None => {}
            }
        }
        None
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(texte) else { return Some("(texte illisible)".into()) };
    chercher(&v, modele, "")
}

/// Message de refus : texte illisible, ou clé ambiguë par la casse (nommée)
pub fn raison_refus(prefixe: &str, k: &str) -> String {
    if k == "(texte illisible)" { format!("{prefixe} : texte illisible") } else { format!("{prefixe} : clé « {} » ambiguë (casse)", ligne_de_journal(k)) }
}

/// Lecture complète d'une commande « reglages » (décision pure, testée) : texte illisible ou clé ambiguë refusés
/// (AUD6-03, S58-01), puis lecture, puis champs texte en listes fermées (S58-02). Seul chemin du service pour cette
/// commande.
pub fn lire_reglages(texte: &str) -> Result<Config, String> {
    if let Some(k) = cle_ambigue(texte, &serde_json::to_value(Config::default()).unwrap_or_default()) {
        return Err(raison_refus("réglages refusés", &k));
    }
    let n: Config = serde_json::from_str(texte).map_err(|_| "réglages illisibles".to_string())?;
    match reglages_invalides(&n) {
        Some(r) => Err(format!("réglages refusés : {r}")),
        None => Ok(n),
    }
}

/// Lecture d'une commande « majConfig » (décision pure, testée ; audits de sécurité de #67 et #68) : objet JSON
/// seulement (S68-04), clé ambiguë refusée (S67-01, comme les réglages), adresse du manifeste de forme simple
/// (`adresse_manifeste_simple`) ; adresse vide remplacée par l'adresse par défaut (S68-02 : vide, elle coupait la
/// vérification des mises à jour sans que la confirmation le dise)
pub fn lire_config_maj(texte: &str) -> Result<ConfigMaj, String> {
    if !texte.trim_start().starts_with('{') {
        return Err("réglages de mise à jour illisibles".into());
    }
    if let Some(k) = cle_ambigue(texte, &serde_json::to_value(ConfigMaj::default()).unwrap_or_default()) {
        return Err(raison_refus("réglages de mise à jour refusés", &k));
    }
    let mut m: ConfigMaj = serde_json::from_str(texte).map_err(|_| "réglages de mise à jour illisibles".to_string())?;
    if m.url.is_empty() {
        m.url = ConfigMaj::default().url;
    }
    if !adresse_manifeste_simple(&m.url) {
        return Err("adresse du manifeste refusée : https://hôte[:port]/chemin, lettres, chiffres, « . », « - », « _ », « ~ » et « / » seulement, sans segment « . » ni « .. », 600 caractères au plus".into());
    }
    Ok(m)
}

/// Adresse du manifeste lisible telle qu'elle sera suivie : https://hôte[:port]/chemin ; hôte en lettres, chiffres,
/// « . » et « - » (S67-02 : pas d'homoglyphe) ; port de 1 à 65535 ; chemin non vide en lettres, chiffres, « . », « - »,
/// « _ », « ~ » et « / », sans segment « . » ni « .. » (S68-01 : ni « ../ » derrière le début habituel, ni « @ », ni
/// « % », ni « \ ») ; ni « [ ] { } » (S68-03 : motifs de curl) ; 600 caractères au plus
pub fn adresse_manifeste_simple(url: &str) -> bool {
    let Some(reste) = url.strip_prefix("https://") else { return false };
    if url.len() > 600 {
        return false;
    }
    let Some((autorite, chemin)) = reste.split_once('/') else { return false };
    let (hote, port) = match autorite.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (autorite, None),
    };
    let hote_ok = !hote.is_empty() && hote.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && matches!(p.parse::<u32>(), Ok(1..=65535)));
    let chemin_ok = !chemin.is_empty()
        && chemin.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-~/".contains(&b))
        && chemin.split('/').all(|s| s != "." && s != "..");
    hote_ok && port_ok && chemin_ok
}

/// Lecture d'une commande « testerSyslog » (décision pure, testée) : mêmes contrôles que les réglages
pub fn lire_syslog_test(texte: &str) -> Result<ConfigSyslog, String> {
    if let Some(k) = cle_ambigue(texte, &serde_json::to_value(ConfigSyslog::default()).unwrap_or_default()) {
        return Err(raison_refus("test refusé", &k));
    }
    let s: ConfigSyslog = serde_json::from_str(texte).map_err(|_| "réglages syslog illisibles".to_string())?;
    match reglages_invalides(&Config { syslog: s.clone(), langue: "fr".into(), ..Config::default() }) {
        Some(r) => Err(format!("test refusé : {r}")),
        None => Ok(s),
    }
}

/// Raison de refuser des réglages reçus : champs texte en listes fermées (langue, protocole, format, niveau) et hôte
/// syslog en lettres, chiffres, « . », « - » et « : » (nom, IPv4 ou IPv6), même désactivé (il reste en configuration).
/// Avant, ces champs étaient affichés bruts à la confirmation en administrateur : un texte long ou inversé pouvait en
/// cacher le vrai contenu (audit de sécurité S58-02).
pub fn reglages_invalides(n: &Config) -> Option<String> {
    if !["fr", "en"].contains(&n.langue.as_str()) {
        return Some("langue inconnue".into());
    }
    let s = &n.syslog;
    if !["UDP", "TCP"].contains(&s.protocole.as_str()) || !["JSON", "CEF"].contains(&s.format.as_str())
        || !["Info", "Alerte", "Critique"].contains(&s.niveau_min.as_str()) {
        return Some("protocole, format ou niveau syslog inconnu".into());
    }
    // « : » seulement dans une adresse IPv6 valide : « 10.0.0.5:25 » s'affichait « 10.0.0.5:25:514 » (S58-07)
    if s.hote.len() > 253 || !s.hote.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
        || (s.hote.contains(':') && s.hote.parse::<std::net::Ipv6Addr>().is_err()) {
        return Some("serveur syslog : seulement un nom ou une adresse".into());
    }
    // Adresses autorisées de l'API (S58-06) : chiffres, « . », « / », « , », « ; » et espaces simples, longueur bornée
    // (un remplissage d'espaces cachait à la confirmation un réseau ouvert au pare-feu)
    let a = &n.api.adresses;
    if a.len() > 1000 || !a.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'/' | b',' | b';' | b' ')) || a.contains("   ") {
        return Some("adresses autorisées de l'API : adresses IPv4 ou réseaux, séparés par des virgules".into());
    }
    // 16 au plus (S60-03), affichées une par ligne à la confirmation
    if a.split([',', ';', ' ']).filter(|x| !x.is_empty()).count() > 16 {
        return Some("adresses autorisées de l'API : 16 au plus".into());
    }
    None
}

impl Default for Config {
    fn default() -> Self {
        Config {
            blocage_auto_menaces: true,
            reponse_auto_rancongiciel: true,
            langue: "fr".into(),
            syslog: ConfigSyslog::default(),
            api: ConfigApi::default(),
            ips: false,
            listes_restreintes: false,
            notifications: ConfigNotifications::default(),
            maj: ConfigMaj::default(),
            filtrage: ConfigFiltrage::default(),
        }
    }
}

/// Envoi des alertes à un serveur syslog (SIEM, collecteur)
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConfigSyslog {
    pub actif: bool,
    pub hote: String,
    pub port: u16,
    /// "UDP" ou "TCP"
    pub protocole: String,
    /// "JSON" (RFC 5424 avec le détail en JSON) ou "CEF" (ArcSight, accepté par la plupart des SIEM)
    pub format: String,
    /// Niveau minimal envoyé : "Info", "Alerte" ou "Critique"
    pub niveau_min: String,
}

impl Default for ConfigSyslog {
    fn default() -> Self {
        ConfigSyslog { actif: false, hote: String::new(), port: 514, protocole: "UDP".into(), format: "JSON".into(), niveau_min: "Alerte".into() }
    }
}

/// Remontée des alertes vers un tiers (prestataire, référent) ; les secrets sont rangés à part
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConfigNotifications {
    /// Niveau minimal envoyé : "Info", "Alerte" ou "Critique"
    pub niveau_min: String,
    pub max_par_heure: u32,
    pub ntfy: bool,
    pub teams: bool,
    pub smtp: bool,
    pub smtp_serveur: String,
    pub smtp_port: u16,
    /// "SSL" (port 465) ou "STARTTLS" (port 587)
    pub smtp_securite: String,
    pub smtp_utilisateur: String,
    pub expediteur: String,
    /// Adresses séparées par des virgules
    pub destinataires: String,
}

impl Default for ConfigNotifications {
    fn default() -> Self {
        ConfigNotifications {
            niveau_min: "Critique".into(), max_par_heure: 10, ntfy: false, teams: false, smtp: false,
            smtp_serveur: String::new(), smtp_port: 465, smtp_securite: "SSL".into(), smtp_utilisateur: String::new(),
            expediteur: String::new(), destinataires: String::new(),
        }
    }
}

/// Mise à jour automatique (maj.rs)
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConfigMaj {
    /// Installer automatiquement une version vérifiée (sinon : seulement la signaler)
    pub auto: bool,
    /// Manifeste de la dernière version publiée
    pub url: String,
}

impl Default for ConfigMaj {
    fn default() -> Self {
        // Désactivée par défaut : l'installation automatique n'a de sens qu'avec des versions signées par la clé
        // épinglée dans le binaire (voir maj.rs)
        ConfigMaj { auto: false, url: "https://github.com/cryptobones-1337/deR4Tizer/releases/latest/download/manifeste.json".into() }
    }
}

/// Chemin d'un profil utilisateur masqué (« C:\Users\marie\… » → « %USERPROFILE%\… ») : un poste partagé ne
/// montre pas les noms des comptes ni leurs dossiers
pub fn masquer_chemin(chemin: &str) -> String {
    // Toutes les formes d'un dossier de profil, où qu'elles soient dans le texte : « C:\Users\nom », « C:/Users/nom »,
    // « \\?\C:\Users\nom », « %SystemDrive%\Users\nom » (audit de #221, S221-01)
    static R: OnceLock<regex::Regex> = OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"(?i)(?:\\\\\?\\)?(?:[a-z]:|%systemdrive%)[\\/]users[\\/][^\\/:;,\r\n]+").unwrap())
        .replace_all(chemin, "%USERPROFILE%").into_owned()
}

/// Texte venu d'un fichier que seul un administrateur peut écrire, recopié dans un message : chemin de profil masqué et
/// longueur bornée (audit de #221, S221-02)
pub fn borner_texte(texte: &str, max: usize) -> String {
    let t = masquer_chemin(texte);
    if t.chars().count() <= max { t } else { format!("{}…", t.chars().take(max).collect::<String>()) }
}

/// API HTTP d'export (lecture seule), protégée par un jeton
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct ConfigApi {
    pub actif: bool,
    pub port: u16,
    /// Écoute sur le réseau local (sinon 127.0.0.1 seulement)
    pub reseau: bool,
    /// Adresses autorisées sur le réseau (SIEM), séparées par des virgules : obligatoires avec « reseau »
    #[serde(deserialize_with = "nul_vide")]
    pub adresses: String,
}

impl Default for ConfigApi {
    fn default() -> Self {
        ConfigApi { actif: false, port: 8642, reseau: false, adresses: String::new() }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Alerte {
    #[serde(deserialize_with = "nul_vide")]
    pub id: String,
    #[serde(deserialize_with = "nul_vide")]
    pub heure: String,
    /// "Critique", "Alerte" ou "Info"
    #[serde(deserialize_with = "nul_vide")]
    pub niveau: String,
    pub score: i32,
    #[serde(deserialize_with = "nul_vide")]
    pub processus: String,
    #[serde(deserialize_with = "nul_vide")]
    pub chemin: String,
    #[serde(deserialize_with = "nul_vide")]
    pub destination: String,
    pub ip: Option<String>,
    pub nom_dns: Option<String>,
    pub port: u16,
    #[serde(deserialize_with = "nul_vide")]
    pub raisons: String,
    /// Processus concerné, s'il est connu (sert à l'arbre des processus et aux actions de réponse)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Technique MITRE ATT&CK et conseil « Que faire ? »
    #[serde(deserialize_with = "nul_vide")]
    pub mitre: String,
    #[serde(deserialize_with = "nul_vide")]
    pub conseil: String,
    /// Code stable du comportement, posé par le code qui produit l'alerte (outil vu, type d'entrée, indices d'une
    /// connexion, règle IDS…) ; avec l'identifiant de règle, il fait la nature de l'empreinte des exceptions et de
    /// l'apprentissage, indépendante des techniques ATT&CK et des conseils (revue de l'auditeur du 2026-11-22, point 2).
    /// Vide : la nature retombe sur le début des raisons
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub comportement: String,
    /// Chemin du programme parent, s'il est connu (détections de processus)
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub parent: String,
    /// Version du modèle d'événement (docs/detection/modele-evenement.md) : 0 pour une alerte d'avant la phase 3,
    /// MODELE_ALERTE pour une alerte créée par cette version ; jamais réécrite pour une alerte relue
    pub modele: u32,
    /// Identifiant de la règle (docs/detection/regles.md), vide si l'alerte n'est rattachée à aucune (PR 3.2)
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub regle: String,
    /// Collecteur d'où vient l'alerte (état des collectes, PR 3.3)
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub collecte: String,
    /// Empreinte (« sha256:… ») du comportement, calculée sur le texte entier avant le bornage : c'est elle qu'une
    /// exception posée depuis cette alerte vise (audit de sécurité de #72, S72-10)
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub signature: String,
    /// Heure UTC (RFC 3339, « …Z ») et numéro d'ordre de création (phase 4, PR 4.1, D4-4) : l'heure locale est ambiguë
    /// pendant l'heure répétée du passage à l'heure d'hiver ; la chronologie ordonne sur (`HeureUtc`, `Seq`)
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub heure_utc: String,
    #[serde(default, skip_serializing_if = "est_zero")]
    pub seq: u64,
    /// Entité du suivi des incidents, quand le producteur la connaît mieux que le chemin ou la destination (phase 4,
    /// PR 4.3 : la source ou le compte d'une corrélation du SIEM) ; vide sinon
    #[serde(default, deserialize_with = "nul_vide", skip_serializing_if = "String::is_empty")]
    pub entite: String,
}

fn est_zero(n: &u64) -> bool {
    *n == 0
}

/// Empreinte d'une signature de comportement (apprentissage, exceptions) : taille fixe, quel que soit le texte
pub fn empreinte_signature(sig: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(sig.as_bytes());
    format!("sha256:{}", h.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Version actuelle du modèle d'événement des alertes
pub const MODELE_ALERTE: u32 = 1;

/// Pose le modèle actuel sur une alerte qui n'en a pas (appelé à un seul endroit : ajouter_alerte_brute)
pub fn marquer_modele(a: &mut Alerte) {
    if a.modele == 0 {
        a.modele = MODELE_ALERTE;
    }
    horodater(&mut a.heure_utc, &mut a.seq);
}

/// Numéro d'ordre de création des alertes et des événements, croissant depuis le démarrage du service (remis à zéro à
/// chaque démarrage ; `Etat.Demarrage` dit lequel)
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Pose l'heure UTC et le numéro d'ordre s'ils manquent (une alerte relue d'un ancien fichier garde les siens, vides :
/// son histoire n'est pas réécrite ; elle n'est horodatée qu'à sa création, par l'appelant de `marquer_modele`)
pub fn horodater(heure_utc: &mut String, seq: &mut u64) {
    if heure_utc.is_empty() {
        *heure_utc = heure_utc_de(SystemTime::now());
    }
    if *seq == 0 {
        *seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    }
}

/// Secondes depuis 1970 d'une heure UTC au format de `heure_utc_de` (« AAAA-MM-JJTHH:MM:SSZ »), None sinon (pur, testé)
pub fn secondes_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let n = |a: usize, z: usize| s.get(a..z).filter(|t| t.bytes().all(|c| c.is_ascii_digit())).and_then(|t| t.parse::<i64>().ok());
    let (an, mo, j, h, mi, se) = (n(0, 4)?, n(5, 7)?, n(8, 10)?, n(11, 13)?, n(14, 16)?, n(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&j) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let a = if mo <= 2 { an - 1 } else { an };
    let ere = a.div_euclid(400);
    let ade = a - ere * 400;
    let jda = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + j - 1;
    let jde = ade * 365 + ade / 4 - ade / 100 + jda;
    Some((ere * 146_097 + jde - 719_468) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Heure UTC au format RFC 3339 à la seconde (« 2026-10-25T01:30:00Z »), sans dépendance (pur, testé) ; jours civils
/// par l'algorithme de Howard Hinnant
pub fn heure_utc_de(t: SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (jours, reste) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = jours + 719_468;
    let ere = z.div_euclid(146_097);
    let jde = z - ere * 146_097;
    let ade = (jde - jde / 1460 + jde / 36_524 - jde / 146_096) / 365;
    let jda = jde - (365 * ade + ade / 4 - ade / 100);
    let mp = (5 * jda + 2) / 153;
    let jour = jda - (153 * mp + 2) / 5 + 1;
    let mois = if mp < 10 { mp + 3 } else { mp - 9 };
    let an = ade + ere * 400 + if mois <= 2 { 1 } else { 0 };
    format!("{an:04}-{mois:02}-{jour:02}T{:02}:{:02}:{:02}Z", reste / 3600, reste % 3600 / 60, reste % 60)
}

/// Longueurs maximales (caractères) des champs d'une alerte qui peuvent venir de l'extérieur (audit de sécurité de #72,
/// S72-01 : une valeur Run d'1 Mo faisait une alerte de 6 Mo, trois suffisaient à faire mettre de côté l'historique) ;
/// caractères de contrôle remplacés par « ? ». En UTF-8, 4 octets au plus par caractère une fois écrit : une alerte
/// bornée tient en moins de 16 Ko, 1000 alertes en moins de TAILLE_MAX_ALERTES
pub const MAX_RAISONS_ALERTE: usize = 1000;
pub const MAX_CHEMIN_ALERTE: usize = 520;
pub const MAX_CHAMP_ALERTE: usize = 256;

/// Garde le début et la fin (moitié chacun, « … » entre les deux) : la conclusion d'une alerte (remarque, motif) est
/// souvent à la fin, après une donnée externe longue (audit de sécurité de #72, S72-06)
fn borner(s: &mut String, max: usize) {
    let n = s.chars().count();
    if n > max || s.chars().any(|c| c.is_control()) {
        let propre = |c: char| if c.is_control() { '?' } else { c };
        *s = if n > max {
            let debut: String = s.chars().take(max / 2).map(propre).collect();
            let fin: String = s.chars().skip(n - (max - max / 2)).map(propre).collect();
            format!("{debut} … {fin}")
        } else {
            s.chars().map(propre).collect()
        };
    }
}

/// Entité d'alerte, bornée comme dans `borner_alerte` (160 caractères, début « … » fin, contrôles remplacés) : partagée
/// avec les chaînes d'etat.json, qui publient ainsi le même texte que l'alerte CHA-001 (prérelecture de #323, D1)
pub const MAX_ENTITE_ALERTE: usize = 160;
pub fn entite_bornee(entite: &str) -> String {
    let mut e = entite.to_string();
    borner(&mut e, MAX_ENTITE_ALERTE);
    e
}

/// Borne les champs d'une alerte (à la création, dans ajouter_alerte_brute, et à la relecture d'alertes.json depuis
/// l'audit de #94, S94-02 ; à la création, APRÈS les décisions prises sur le
/// texte entier : MITRE, signal fort, apprentissage ; AVANT tout usage : journal, export, notifications, SIEM,
/// alertes.json). Les champs posés par le code (Mitre, Conseil, Regle, Collecte) sont bornés aussi, pour que la borne
/// de taille reste vraie quand ils s'allongent (S72-07). Secrets des lignes de commande masqués dans les raisons et la
/// destination (audit du 2026-11-23, A-6-1) : ici, après les décisions et avant tout usage, alertes relues comprises
pub fn borner_alerte(a: &mut Alerte) {
    a.raisons = masquer_secrets(&a.raisons);
    a.destination = masquer_secrets(&a.destination);
    borner(&mut a.raisons, MAX_RAISONS_ALERTE);
    borner(&mut a.chemin, MAX_CHEMIN_ALERTE);
    borner(&mut a.parent, MAX_CHEMIN_ALERTE);
    // Heure UTC : 20 caractères quand le service la pose
    borner(&mut a.heure_utc, 32);
    a.entite = entite_bornee(&a.entite);
    for s in [&mut a.processus, &mut a.destination, &mut a.conseil] {
        borner(s, MAX_CHAMP_ALERTE);
    }
    // Champs posés par le code, courts par nature : bornes serrées, pour que la taille vaille dans le pire cas (S72-11)
    for (s, max) in [(&mut a.mitre, 128), (&mut a.regle, 64), (&mut a.collecte, 64), (&mut a.niveau, 16), (&mut a.heure, 32),
                     (&mut a.id, 64), (&mut a.signature, 80)] {
        borner(s, max);
    }
    // Code de comportement (revue de l'auditeur du 2026-11-22, point 2) : codes ASCII posés par le producteur ; tout
    // autre caractère est retiré (la même alerte donne toujours le même code), 120 octets au plus (pire cas, S72-11)
    a.comportement.retain(|c| c.is_ascii_graphic());
    a.comportement.truncate(120);
    for o in [&mut a.ip, &mut a.nom_dns] {
        if let Some(s) = o {
            borner(s, MAX_CHAMP_ALERTE);
        }
    }
}

/// Taille maximale d'alertes.json lue (1000 alertes bornées par borner_alerte en font moins) : au-delà, rien n'est lu
pub const TAILLE_MAX_ALERTES: u64 = 16 * 1024 * 1024;

/// Lecture tolérante d'alertes.json (décision pure, testée) : chaque élément du tableau est lu à part, un élément
/// illisible est écarté et compté, les autres sont gardés. None si le texte n'est pas un tableau JSON. Avant : une seule
/// alerte mal formée faisait perdre tout l'historique, puis le premier ajout réécrivait un fichier vide
pub fn lire_alertes_texte(texte: &str) -> Option<(Vec<Alerte>, usize)> {
    let serde_json::Value::Array(elements) = serde_json::from_str::<serde_json::Value>(texte).ok()? else { return None };
    let mut ecartees = 0;
    let mut alertes = Vec::with_capacity(elements.len());
    for e in elements {
        match serde_json::from_value::<Alerte>(e) {
            // Bornée à la relecture aussi (audit de #94, S94-02) : un fichier altéré par un administrateur ne fait plus
            // passer de champ démesuré vers l'interface et l'API ; sans effet sur une alerte écrite par le service
            Ok(mut a) => {
                borner_alerte(&mut a);
                alertes.push(a)
            }
            Err(_) => ecartees += 1,
        }
    }
    Some((alertes, ecartees))
}

/// Ce que le service fait d'alertes.json au démarrage (décision pure, testée ; relecture de #72)
pub enum DecisionAlertes {
    /// Lecture refusée (propriétaire, lien, protection) ou fichier absent : rien n'est lu, rien n'est déplacé (au démarrage,
    /// lire_alertes_de retient la réécriture d'un fichier refusé avant d'en venir là : S-08)
    Rien,
    /// Fichier gardé à part sous ce nom de raison, historique repris à vide (jamais écrasé)
    MettreDeCote(&'static str),
    /// Alertes lues ; si des éléments ont été écartés (nombre), une copie du fichier d'origine est gardée d'abord
    Lire(Vec<Alerte>, usize),
}

/// Ordre des contrôles : autorisation de lecture d'abord (un fichier refusé n'est jamais déplacé, même trop grand),
/// puis taille, puis contenu. Un contenu qui n'est pas de l'UTF-8 est mis de côté comme illisible (avant, il passait
/// pour « lecture refusée » et le premier ajout l'écrasait)
pub fn decision_alertes(autorisee: bool, taille: u64, contenu: Option<&[u8]>) -> DecisionAlertes {
    if !autorisee {
        return DecisionAlertes::Rien;
    }
    if taille > TAILLE_MAX_ALERTES {
        return DecisionAlertes::MettreDeCote("trop-grand");
    }
    let Some(octets) = contenu else { return DecisionAlertes::Rien };
    let Ok(texte) = std::str::from_utf8(octets) else { return DecisionAlertes::MettreDeCote("illisible") };
    match lire_alertes_texte(texte.trim_start_matches('\u{feff}')) {
        Some((a, n)) => DecisionAlertes::Lire(a, n),
        None => DecisionAlertes::MettreDeCote("illisible"),
    }
}

/// Lecture contrôlée autorisée (mêmes règles que lire_fichier, contrôles faits sur le handle), sans rien lire au-delà
/// d'un octet
pub(crate) fn lecture_fichier_autorisee(chemin: &Path) -> bool {
    let relatif = chemin.strip_prefix(dossier()).map(|r| r.to_string_lossy().to_string()).unwrap_or_default();
    matches!(lire_controle_detail(chemin, !lisible_en_echec(&relatif), 0), Lecture::Absent | Lecture::Octets(_) | Lecture::TropGrand)
}

/// alertes.json du dossier de données, par la lecture tolérante (decision_alertes). Trop grand, pas en UTF-8 ou pas un
/// tableau : mis de côté (alertes-<raison>-<horodatage>.json, dans le dossier de données) au lieu d'être écrasé au
/// premier ajout. Éléments écartés : copie du fichier d'origine gardée (alertes-partiel-<horodatage>.json). Présent mais
/// impossible à lire (tenu ouvert par un autre programme) après `ESSAIS_LECTURE` essais : historique repris à vide, mais le
/// fichier n'est jamais réécrit avant d'avoir été relu, ou mis de côté (alertes-non-lu-<horodatage>.json) ; avant, le premier
/// ajout le remplaçait (audit du 2026-11-29, D-3). Limites : un historique mis de côté n'est pas rechargé, il est dit dans la
/// liste des alertes (SAN-013, avec le nom du fichier gardé) ; les fichiers mis de côté ne sont jamais purgés
pub fn lire_alertes() -> Vec<Alerte> {
    let f = dossier().join("alertes.json");
    // Contrôles et contenu par un seul handle (C-8)
    let mut lire = avec_pause(|| lire_controle_detail(&f, !lisible_en_echec("alertes.json"), TAILLE_MAX_ALERTES));
    lire_alertes_de(&f, &mut lire, &MISE_DE_COTE_EN_ATTENTE)
}

/// `lire_alertes` du fichier `f`, lu par `lire`, mise de côté en attente notée dans `attente` (tests : dossier de travail)
pub fn lire_alertes_de(f: &Path, lire: &mut dyn FnMut() -> Lecture, attente: &MiseDeCoteEnAttente) -> Vec<Alerte> {
    // Absent à l'ouverture : rien n'est lu
    let (autorisee, taille, contenu) = match lecture_reessayee(lire) {
        Lecture::Absent => return Vec::new(),
        Lecture::TropGrand => (true, TAILLE_MAX_ALERTES + 1, None),
        // Refusé (propriétaire, lien) : rien n'en est lu, mais il n'est pas absent, l'écraser perdrait l'historique (S-08)
        Lecture::Refusee(r) => {
            *attente.lock().unwrap() = Some((REFUSE, false));
            journal(&format!("alertes.json refusé ({r}) : historique repris à vide, fichier mis de côté avant la première écriture"));
            return Vec::new();
        }
        Lecture::Erreur(e) => {
            *attente.lock().unwrap() = Some((NON_LU, false));
            journal(&format!("alertes.json présent mais illisible ({e}) : historique repris à vide, fichier jamais réécrit avant d'avoir été relu ou mis de côté"));
            return Vec::new();
        }
        Lecture::Octets(o) => (true, o.len() as u64, Some(o)),
    };
    match decision_alertes(autorisee, taille, contenu.as_deref()) {
        DecisionAlertes::Rien => Vec::new(),
        DecisionAlertes::MettreDeCote(raison) => {
            if !mettre_alertes_de_cote(f, raison, false) {
                *attente.lock().unwrap() = Some((raison, false));
            }
            Vec::new()
        }
        DecisionAlertes::Lire(a, 0) => a,
        DecisionAlertes::Lire(a, n) => {
            if !mettre_alertes_de_cote(f, "partiel", true) {
                *attente.lock().unwrap() = Some(("partiel", true));
            }
            journal(&format!("alertes.json : {n} alerte(s) illisible(s) écartée(s), {} gardée(s)", a.len()));
            a
        }
    }
}

/// Mise de côté d'alertes.json qui a échoué au démarrage (fichier tenu ouvert ailleurs), ou qui reste à faire parce qu'il
/// n'a pas pu être lu (D-3) : raison et copie ou renommage
pub type MiseDeCoteEnAttente = Mutex<Option<(&'static str, bool)>>;
static MISE_DE_COTE_EN_ATTENTE: MiseDeCoteEnAttente = Mutex::new(None);
/// Raison d'une mise de côté en attente parce que le fichier n'a pas pu être lu (D-3)
const NON_LU: &str = "non-lu";
/// Raison d'une mise de côté d'un fichier refusé par le contrôle (propriétaire, lien, liens physiques : S-08)
pub const REFUSE: &str = "refuse";

/// Mise de côté d'alertes.json en attente : une écriture est à tenter sans attendre une alerte neuve (R-1)
pub fn alertes_en_attente() -> bool {
    alertes_en_attente_de(&MISE_DE_COTE_EN_ATTENTE)
}

/// `alertes_en_attente` (tests)
pub fn alertes_en_attente_de(attente: &MiseDeCoteEnAttente) -> bool {
    attente.lock().unwrap().is_some()
}

/// Le service peut-il réécrire alertes.json ? Non tant qu'une mise de côté est en attente : elle est tentée à chaque appel,
/// les nouvelles alertes restent en mémoire jusque-là (audit de sécurité de #72, S72-02 : le premier ajout écrasait
/// l'historique qu'on n'avait pas pu mettre de côté). Fichier pas encore lu (D-3) : relu d'abord par `lire` (un seul essai,
/// appel sous le verrou du moniteur) ; entièrement lisible, l'historique est repris en tête de `alertes`, sans les Id déjà
/// en mémoire, et rien n'est mis de côté (S-03)
pub fn ecriture_alertes_permise_de(f: &Path, alertes: &mut Vec<Alerte>, lire: &mut dyn FnMut() -> Lecture, attente: &MiseDeCoteEnAttente) -> bool {
    let mut attente = attente.lock().unwrap();
    let Some((raison, copie)) = *attente else { return true };
    // Racine non vérifiée : rien n'est relu, déplacé ni tenu pour absent, l'attente reste (R-2)
    if garde_racine(f).is_err() {
        return false;
    }
    if raison == NON_LU || raison == REFUSE {
        if let Lecture::Octets(o) = lire() {
            if let DecisionAlertes::Lire(mut lues, 0) = decision_alertes(true, o.len() as u64, Some(&o)) {
                let connus: HashSet<&str> = alertes.iter().map(|a| a.id.as_str()).filter(|id| !id.is_empty()).collect();
                lues.retain(|a| !connus.contains(a.id.as_str()));
                journal(&format!("alertes.json relu : {} alerte(s) de l'historique reprise(s)", lues.len()));
                lues.append(alertes);
                *alertes = lues;
                *attente = None;
                return true;
            }
        }
    }
    // Seule une absence établie dispense de la mise de côté : toute autre erreur n'est pas une absence (D-3)
    let absent = fs::symlink_metadata(f).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if absent || mettre_alertes_de_cote(f, raison, copie) {
        *attente = None;
        return true;
    }
    false
}

/// Écrit alertes.json, borné aux 1000 dernières. Vrai seulement si le fichier a été remplacé ; faux (écriture retenue ou en
/// échec) : l'appelant retente (S-02)
pub fn ecrire_alertes(alertes: &mut Vec<Alerte>) -> bool {
    let f = dossier().join("alertes.json");
    let mut lire = || lire_controle_detail(&f, !lisible_en_echec("alertes.json"), TAILLE_MAX_ALERTES);
    ecrire_alertes_de(&f, alertes, &mut lire, &MISE_DE_COTE_EN_ATTENTE)
}

/// `ecrire_alertes` dans le fichier `f`, relu par `lire` (tests : dossier de travail)
pub fn ecrire_alertes_de(f: &Path, alertes: &mut Vec<Alerte>, lire: &mut dyn FnMut() -> Lecture, attente: &MiseDeCoteEnAttente) -> bool {
    let permise = ecriture_alertes_permise_de(f, alertes, lire, attente);
    if alertes.len() > 1000 {
        let surplus = alertes.len() - 1000;
        alertes.drain(..surplus);
    }
    permise && ecrire_suivi("alertes.json", f, alertes).is_ok()
}

/// Alertes gardées seulement en mémoire parce qu'alertes.json n'a pas été remplacé (R-4) : nombre depuis le premier essai
/// non abouti de la série, et heure de ce premier essai (secondes UNIX). Un essai non abouti est un échec d'écriture
/// (fichier tenu ouvert sans partage de suppression, disque plein…) ou une écriture retenue par une mise de côté en attente
/// (S72-02) : dans les deux cas le fichier ne contient pas ces alertes. Remis à zéro à la première écriture réussie
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct AlertesNonEcrites {
    pub nombre: u64,
    pub depuis: Option<i64>,
}

/// Décision pure (R-4, testée) : essai d'écriture d'alertes.json abouti (`ecrite`) ou non, `ajoutees` alertes ajoutées en
/// mémoire depuis l'essai précédent, `en_memoire` alertes en mémoire après la borne de 1000, à l'heure `t`
pub fn suivre_alertes_non_ecrites(s: &mut AlertesNonEcrites, ecrite: bool, ajoutees: u64, en_memoire: usize, t: i64) {
    if ecrite {
        *s = AlertesNonEcrites::default();
        return;
    }
    s.depuis = Some(s.depuis.unwrap_or(t));
    s.nombre = s.nombre.saturating_add(ajoutees).min(en_memoire as u64);
}

static ALERTES_NON_ECRITES: Mutex<AlertesNonEcrites> = Mutex::new(AlertesNonEcrites { nombre: 0, depuis: None });

/// Issue d'un essai d'écriture d'alertes.json (moniteur, sous son verrou), lue par le fil « sante » (SAN-013) et etat.json
pub fn noter_ecriture_alertes(ecrite: bool, ajoutees: u64, en_memoire: usize) {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    suivre_alertes_non_ecrites(&mut ALERTES_NON_ECRITES.lock().unwrap_or_else(|e| e.into_inner()), ecrite, ajoutees, en_memoire, t);
}

pub fn alertes_non_ecrites() -> AlertesNonEcrites {
    *ALERTES_NON_ECRITES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Partie `AlertesNonEcrites` d'etat.json (R-4) : nombre, et heure locale du premier essai non abouti ; vide s'il n'y a pas
/// d'alerte gardée seulement en mémoire. Lue par l'interface (liste des alertes, page Santé)
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct EtatAlertesNonEcrites {
    pub nombre: u64,
    pub depuis: String,
}

pub fn publier_alertes_non_ecrites(s: AlertesNonEcrites) -> EtatAlertesNonEcrites {
    match s.depuis {
        Some(d) if s.nombre > 0 => EtatAlertesNonEcrites {
            nombre: s.nombre,
            depuis: heure_filetime((d.max(0) as u64).saturating_mul(10_000_000).saturating_add(116_444_736_000_000_000)),
        },
        _ => EtatAlertesNonEcrites::default(),
    }
}

/// Fichiers d'historique des alertes mis de côté depuis le démarrage (noms seulement), dits à l'utilisateur par le fil
/// « sante » (SAN-013)
static HISTORIQUES_MIS_DE_COTE: Mutex<HistoriquesMisDeCote> = Mutex::new(HistoriquesMisDeCote { total: 0, noms: Vec::new() });

/// Nombre total, et premiers noms (MAX_HISTORIQUES) : un dossier posé d'avance par un autre compte peut en faire écarter un
/// très grand nombre, aux noms choisis par lui (B-5)
#[derive(Clone, Default)]
pub struct HistoriquesMisDeCote {
    pub total: usize,
    pub noms: Vec<String>,
}

const MAX_HISTORIQUES: usize = 100;

impl HistoriquesMisDeCote {
    pub fn noter(&mut self, nom: &str) {
        self.total += 1;
        if self.noms.len() < MAX_HISTORIQUES {
            self.noms.push(crate::siem::texte_sur(nom, 120));
        }
    }
}

pub fn historiques_mis_de_cote() -> HistoriquesMisDeCote {
    HISTORIQUES_MIS_DE_COTE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Fichier d'historique (alertes ou suivi des incidents) mis de côté sous ce nom
pub fn noter_historique_mis_de_cote(nom: String) {
    HISTORIQUES_MIS_DE_COTE.lock().unwrap_or_else(|e| e.into_inner()).noter(&nom);
}

/// Lecture d'alertes.json sans aucun effet (API) : lecture contrôlée et tolérante, rien n'est déplacé
pub fn lire_alertes_sans_effet() -> Vec<Alerte> {
    lire_fichier(&dossier().join("alertes.json"))
        .and_then(|t| lire_alertes_texte(t.trim_start_matches('\u{feff}')))
        .map(|(a, _)| a)
        .unwrap_or_default()
}

/// Garde alertes.json à part sous un nom neuf (jamais un fichier existant : horodatage, puis numéro), par renommage, ou
/// par copie si `copie` (le fichier d'origine reste en place). Vrai si c'est fait. Rien tant que la racine n'est pas sûre (S-06)
fn mettre_alertes_de_cote(f: &Path, raison: &str, copie: bool) -> bool {
    if garde_racine(f).is_err() {
        return false;
    }
    let horodatage: String = maintenant().chars().filter(|c| c.is_ascii_digit()).collect();
    let Some(dest) = (0..100).map(|i| f.with_file_name(if i == 0 { format!("alertes-{raison}-{horodatage}.json") } else { format!("alertes-{raison}-{horodatage}-{i}.json") }))
        .find(|d| fs::symlink_metadata(d).is_err()) else {
        journal(&format!("alertes.json {raison} : aucun nom libre pour la mise de côté"));
        return false;
    };
    // Copie : destination créée neuve (create_new), jamais un fichier ou un lien posé entre-temps (relecture de #72, R4)
    let r = if copie {
        copier_neuf(f, &dest)
    } else {
        fs::rename(f, &dest)
    };
    static ECHEC_SIGNALE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match r {
        Ok(()) => {
            journal(&format!("alertes.json {raison} : {} ({})", if copie { "copie gardée" } else { "mis de côté, historique repris à vide" }, dest.display()));
            if let Some(n) = dest.file_name() {
                noter_historique_mis_de_cote(n.to_string_lossy().to_string());
            }
            ECHEC_SIGNALE.store(false, std::sync::atomic::Ordering::Relaxed);
            true
        }
        Err(e) => {
            // Une ligne au journal par série d'échecs, pas une par alerte (audit de sécurité de #72, S72-08)
            if !ECHEC_SIGNALE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                journal(&format!("alertes.json {raison} : mise de côté impossible ({e}), écriture retenue jusqu'à ce qu'elle réussisse"));
            }
            false
        }
    }
}

/// Un historique d'alertes existe-t-il (décision pure, testée) ? alertes.json, ou un fichier mis de côté
/// (alertes-<raison>-…json) : sert à ne pas prendre un poste déjà en service pour une première installation (relecture
/// de #72, D7 : une mise de côté renommait alertes.json et pouvait relancer l'apprentissage)
pub fn historique_alertes_existe(noms: &[String]) -> bool {
    noms.iter().any(|n| {
        let n = n.to_ascii_lowercase();
        n == "alertes.json" || (n.starts_with("alertes-") && n.ends_with(".json"))
    })
}

/// Noms des fichiers du dossier de données (premier niveau)
pub fn noms_du_dossier() -> Vec<String> {
    fs::read_dir(dossier()).map(|l| l.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default()
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Blocage {
    /// "hosts" ou "parefeu"
    #[serde(rename = "Type", deserialize_with = "nul_vide")]
    pub type_: String,
    #[serde(deserialize_with = "nul_vide")]
    pub cible: String,
    #[serde(deserialize_with = "nul_vide")]
    pub raison: String,
    #[serde(deserialize_with = "nul_vide")]
    pub date: String,
    /// Fin du blocage (« aaaa-mm-jj hh:mm:ss ») pour les blocages automatiques ; vide : permanent
    #[serde(default, deserialize_with = "nul_vide")]
    pub expire: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Commande {
    /// bloquer, bloquerIp, debloquer, toutDebloquer, config, majMenaces, reglages, notifications…
    pub action: Option<String>,
    pub valeur: Option<String>,
    pub ip: Option<String>,
    pub nom_dns: Option<String>,
    #[serde(rename = "Type")]
    pub type_: Option<String>,
    pub cible: Option<String>,
    pub raison: Option<String>,
    pub categories: Option<Vec<String>>,
    /// Identité du processus visé, telle qu'elle a été montrée à l'administrateur (tuer, suspendre, reprendre, tuerChaine)
    pub chemin: Option<String>,
    pub creation: Option<u64>,
    /// SID du client du tube, posé par le canal après l'admission (jamais lu dans la commande) : auteur des
    /// transitions d'incident (phase 4, PR 4.2)
    #[serde(skip)]
    pub auteur: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Reponse {
    pub ok: bool,
    pub message: String,
    /// Aperçu des valeurs par défaut de Windows (R-5, « baseline » « defautsApercu ») ; absent de toute autre réponse
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub liste: Vec<crate::baseline::DefautAudit>,
}

impl Reponse {
    pub fn ok(m: impl Into<String>) -> Self {
        Reponse { ok: true, message: m.into(), liste: Vec::new() }
    }
    pub fn erreur(m: impl Into<String>) -> Self {
        Reponse { ok: false, message: m.into(), liste: Vec::new() }
    }
}

/// Domaines de télémétrie connus, par éditeur (mêmes catégories que l'interface)
pub fn telemetrie() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("Microsoft / Windows", vec![
            "vortex.data.microsoft.com", "vortex-win.data.microsoft.com", "settings-win.data.microsoft.com",
            "v10.events.data.microsoft.com", "v20.events.data.microsoft.com", "self.events.data.microsoft.com",
            "mobile.events.data.microsoft.com", "umwatson.events.data.microsoft.com", "watson.events.data.microsoft.com",
            "watson.telemetry.microsoft.com", "telecommand.telemetry.microsoft.com", "oca.telemetry.microsoft.com",
            "sqm.telemetry.microsoft.com",
        ]),
        ("NVIDIA", vec!["telemetry.gfe.nvidia.com", "events.gfe.nvidia.com"]),
        ("Mozilla", vec!["incoming.telemetry.mozilla.org"]),
        ("Adobe", vec!["cc-api-data.adobe.io"]),
    ]
}

// ------------------------------------------------------------ fichiers

/// Échec de la protection du dossier de données (None : protection vérifiée)
static ECHEC_PROTECTION: Mutex<Option<String>> = Mutex::new(None);

pub fn definir_echec_protection(e: Option<String>) {
    *ECHEC_PROTECTION.lock().unwrap() = e;
}

pub fn echec_protection() -> Option<String> {
    ECHEC_PROTECTION.lock().unwrap().clone()
}

fn signaler_une_fois(chemin: &Path, raison: &str) {
    static SIGNALES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let cle = format!("{}|{raison}", chemin.display());
    if SIGNALES.get_or_init(|| Mutex::new(HashSet::new())).lock().unwrap().insert(cle) {
        journal(&format!("protection des données : {} ignoré ({raison})", chemin.display()));
    }
}

/// Décision pure de lecture d'un fichier du dossier de données. Hors service (tests, console), pas de
/// contrôle. En service : refus tant que la protection du dossier n'est pas vérifiée (si `avec_verrou`), et
/// refus d'un fichier dont le propriétaire n'est ni SYSTEM ni Administrateurs : posé par un compte standard,
/// il ne doit jamais être cru. Un propriétaire illisible n'est admis que si le fichier n'existe pas (la
/// lecture échoue alors d'elle-même). Un fichier à plusieurs liens physiques (`liens`, lu sur le handle) est refusé :
/// un lien dur vers un fichier de SYSTEM pris ailleurs porte le propriétaire de ce fichier (audit du 2026-11-23, C-2) ;
/// un nombre de liens illisible aussi (échec fermé).
pub fn lecture_autorisee(systeme: bool, avec_verrou: bool, echec_protection: bool, existe: bool, proprietaire_ok: Option<bool>, liens: Option<u32>) -> Result<(), &'static str> {
    if !systeme {
        return Ok(());
    }
    if avec_verrou && echec_protection {
        return Err(REFUS_PROTECTION);
    }
    match proprietaire_ok {
        Some(true) => {}
        Some(false) => return Err("propriétaire ni SYSTEM ni Administrateurs"),
        None if existe => return Err("propriétaire illisible"),
        None => return Ok(()),
    }
    match liens {
        Some(1) => Ok(()),
        _ if !existe => Ok(()),
        Some(_) => Err("plusieurs liens physiques (lien dur)"),
        None => Err("nombre de liens physiques illisible"),
    }
}

/// Raison d'un refus dû à la protection du dossier de données (passager), pas au fichier
pub const REFUS_PROTECTION: &str = "protection du dossier non vérifiée";

/// Résultat d'une lecture contrôlée d'un fichier du dossier de données (C-3 : absent n'est pas illisible)
#[derive(Debug, PartialEq)]
pub enum Lecture {
    /// Le fichier n'existe pas : rien n'a été lu
    Absent,
    /// Présent, lecture refusée par le contrôle (protection, propriétaire, lien, liens physiques)
    Refusee(&'static str),
    /// Présent, ouverture ou lecture impossible (verrou, droits)
    Erreur(String),
    /// Présent, plus grand que la taille lue au plus (rien n'est rendu)
    TropGrand,
    Octets(Vec<u8>),
}

/// Accès de lecture du handle : GENERIC_READ (READ_CONTROL compris, pour lire le propriétaire sur le même handle)
const LECTURE_HANDLE: u32 = 0x8000_0000;

/// Lecture contrôlée (audit du 2026-11-23, C-8) : en service, le fichier est ouvert UNE fois, sans suivre de lien, et
/// propriétaire, nombre de liens physiques et contenu sont lus sur ce même handle ; un fichier absent à l'ouverture n'est
/// jamais lu (avant : propriétaire lu par le chemin, puis contenu relu par le chemin, deux accès entre lesquels le
/// fichier pouvait changer). Au plus `max` octets (au-delà : TropGrand). `de_confiance` : règle d'acceptation du
/// propriétaire (SYSTEM et Administrateurs en service ; fournie par les tests)
pub fn lire_controle_avec(chemin: &Path, systeme: bool, avec_verrou: bool, echec: bool, max: u64, de_confiance: &dyn Fn(&str) -> bool) -> Lecture {
    use std::io::Read;
    let f = if systeme {
        match crate::natif::ouvrir_sans_lien(chemin, LECTURE_HANDLE, 0x7, false) {
            Ok(f) => f,
            Err(crate::natif::ErreurOuverture::Absent) => return Lecture::Absent,
            Err(crate::natif::ErreurOuverture::Lien) => return Lecture::Refusee("lien (jonction ou lien symbolique)"),
            Err(e) => return Lecture::Erreur(e.to_string()),
        }
    } else {
        match fs::File::open(chemin) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Lecture::Absent,
            Err(e) => return Lecture::Erreur(e.to_string()),
        }
    };
    let (proprietaire, liens) = if systeme {
        (crate::natif::proprietaire_par_handle(&f).map(|s| de_confiance(&s)), crate::natif::nombre_de_liens(&f))
    } else {
        (None, None)
    };
    if let Err(raison) = lecture_autorisee(systeme, avec_verrou, echec, true, proprietaire, liens) {
        return Lecture::Refusee(raison);
    }
    let mut octets = Vec::new();
    match (&f).take(max.saturating_add(1)).read_to_end(&mut octets) {
        Ok(_) if octets.len() as u64 > max => Lecture::TropGrand,
        Ok(_) => Lecture::Octets(octets),
        Err(e) => Lecture::Erreur(e.to_string()),
    }
}

/// `lire_controle_avec` du service : refus signalés une fois au journal
fn lire_controle_detail(chemin: &Path, avec_verrou: bool, max: u64) -> Lecture {
    let l = lire_controle_avec(chemin, crate::natif::est_systeme(), avec_verrou, echec_protection().is_some(), max,
        &crate::protection::proprietaire_acceptable);
    if let Lecture::Refusee(raison) = &l {
        signaler_une_fois(chemin, raison);
    }
    l
}

fn lire_controle(chemin: &Path, avec_verrou: bool) -> Option<String> {
    match lire_controle_detail(chemin, avec_verrou, u64::MAX) {
        Lecture::Octets(o) => String::from_utf8(o).ok(),
        _ => None,
    }
}

/// Lecture avec le seul contrôle du propriétaire (sans le verrou d'échec de la protection)
pub fn lire_fichier_proprietaire(chemin: &Path) -> Option<String> {
    lire_controle(chemin, false)
}

/// Décision pure : fichier encore lisible quand la protection du dossier est en échec (chemin relatif au
/// dossier de données). Liste d'autorisation, le reste est refusé par défaut : seules les données que le
/// service retélécharge lui-même (GeoIP) et l'historique qu'il écrit (alertes, incidents, journal), qui
/// n'accordent aucune confiance et ne changent pas son comportement. Le cache DNS (dns.json) n'en fait plus
/// partie : il nomme les destinations des alertes et du trafic, un fichier piégé pourrait les maquiller. Tout ce qui le fait
/// (configuration, comptes autorisés, apprentissage, blocages, quarantaine, bases « connues », secrets,
/// jeton) reste refusé. Le contrôle du propriétaire s'applique dans tous les cas.
pub fn lisible_en_echec(relatif: &str) -> bool {
    let r = relatif.replace('/', "\\").to_ascii_lowercase();
    if let Some(nom) = r.strip_prefix("geoip\\") {
        return !nom.is_empty() && !nom.contains('\\') && nom.ends_with(".txt");
    }
    matches!(r.as_str(), "alertes.json" | "incidents.json" | "journal.txt")
}

/// Lecture d'un fichier du dossier de données : propriétaire contrôlé, et refus tant que la protection du
/// dossier n'est pas vérifiée, sauf pour les fichiers de `lisible_en_echec` (échec fermé : le service garde
/// ses valeurs par défaut, la détection continue)
pub fn lire_fichier(chemin: &Path) -> Option<String> {
    let relatif = chemin.strip_prefix(dossier()).map(|r| r.to_string_lossy().to_string()).unwrap_or_default();
    lire_controle(chemin, !lisible_en_echec(&relatif))
}

/// Fichier du dossier de données lu par `lire_etat` (audit du 2026-11-23, C-3) : absent, présent mais non chargé
/// (lecture refusée, impossible ou contenu mal formé, avec la raison), ou chargé
#[derive(Debug, PartialEq)]
pub enum Lu<T> {
    Absent,
    NonCharge(String),
    Valeur(T),
}

/// Essais de lecture d'un fichier présent mais impossible à lire (verrou passager) avant de le dire non chargé
pub const ESSAIS_LECTURE: u32 = 3;

/// Décision pure (C-3) à partir des lectures successives d'un même fichier : la première lecture qui aboutit (absent,
/// refus de contrôle, contenu) décide ; une erreur d'ouverture ou de lecture est réessayée, `ESSAIS_LECTURE` fois en tout
pub fn lecture_reessayee(lire: &mut dyn FnMut() -> Lecture) -> Lecture {
    let mut derniere = String::new();
    for _ in 0..ESSAIS_LECTURE {
        match lire() {
            Lecture::Erreur(e) => derniere = e,
            lue => return lue,
        }
    }
    Lecture::Erreur(derniere)
}

/// `lire` précédé d'une courte pause à partir du deuxième essai (verrou passager)
fn avec_pause(mut lire: impl FnMut() -> Lecture) -> impl FnMut() -> Lecture {
    let mut premiere = true;
    move || {
        if !premiere {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        premiere = false;
        lire()
    }
}

/// Lecture contrôlée du fichier `nom` du dossier de données, `max` octets au plus ; `reessayer` : comme `lire_etat`, une
/// erreur est réessayée (sinon un seul essai, pour un appel sous le verrou du moniteur)
pub fn lecture_suivie(nom: &str, max: u64, reessayer: bool) -> Lecture {
    let f = dossier().join(nom);
    let mut lire = avec_pause(|| lire_controle_detail(&f, !lisible_en_echec(nom), max));
    if reessayer {
        lecture_reessayee(&mut lire)
    } else {
        lire()
    }
}

/// Décision pure (C-3) à partir de `lecture_reessayee`. Contenu mal formé : non chargé, sans nouvel essai
pub fn lu_de<T: DeserializeOwned>(lire: &mut dyn FnMut() -> Lecture) -> Lu<T> {
    match lecture_reessayee(lire) {
        Lecture::Absent => Lu::Absent,
        Lecture::Refusee(r) => Lu::NonCharge(format!("lecture refusée : {r}")),
        Lecture::TropGrand => Lu::NonCharge("trop grand".into()),
        Lecture::Octets(o) => match std::str::from_utf8(&o).map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())) {
            Ok(v) => Lu::Valeur(v),
            Err(e) => Lu::NonCharge(format!("{MAL_FORME} : {e}")),
        },
        Lecture::Erreur(e) => Lu::NonCharge(format!("lecture impossible : {e}")),
    }
}

/// Début de la raison d'un fichier lu dont le contenu n'est pas celui attendu (`lu_de`)
const MAL_FORME: &str = "contenu mal formé";

/// Décision pure : raison de `lu_de` pour un fichier lu (ni verrou, ni refus) dont le contenu est mal formé
pub fn raison_mal_forme(raison: &str) -> bool {
    raison.starts_with(MAL_FORME)
}

/// Décision pure (A-8) : un contenu mal formé n'est conclu qu'après une seconde lecture, qui décide (fichier édité en place,
/// lu entre la troncature et l'écriture) ; tout autre résultat est rendu tel quel
pub fn confirmer_mal_forme<T>(lu: Lu<T>, relire: &mut dyn FnMut() -> Lu<T>) -> Lu<T> {
    match &lu {
        Lu::NonCharge(raison) if raison_mal_forme(raison) => relire(),
        _ => lu,
    }
}

/// Attente avant la seconde lecture de `confirmer_mal_forme`
const DELAI_CONFIRMATION: std::time::Duration = std::time::Duration::from_millis(500);

/// Copie `f` vers `dest`, créé neuf (jamais un fichier ou un lien posé à ce nom) ; copie ratée : `dest` ne reste pas, vide ou
/// tronqué (A-9)
pub fn copier_neuf(f: &Path, dest: &Path) -> std::io::Result<()> {
    let mut source = fs::File::open(f)?;
    let mut d = ouvrir_pour_ecrire(fs::OpenOptions::new().write(true).create_new(true), dest)?;
    let r = std::io::copy(&mut source, &mut d);
    drop(d);
    if r.is_err() {
        let _ = fs::remove_file(dest);
    }
    r.map(|_| ())
}

/// Fichiers présents mais non chargés à leur dernière lecture par `lire_etat` (C-3), en minuscules, vrai si le contenu a été
/// lu mais est mal formé : jamais réécrits par `ecrire` tant qu'une lecture ne les a pas chargés ou vus absents. Avant :
/// illisible valait absent, et la première écriture remplaçait le fichier légitime par les valeurs par défaut
/// (configuration, blocages, bases « connues »)
static NON_CHARGES: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);

fn cle_fichier(nom: &str) -> String {
    nom.replace('/', "\\").to_lowercase()
}

/// Le fichier `nom` (relatif au dossier de données) était-il présent mais non chargé à sa dernière lecture ?
pub fn non_charge(nom: &str) -> bool {
    NON_CHARGES.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|s| s.contains_key(&cle_fichier(nom)))
}

/// Le fichier `nom` a-t-il été lu avec un contenu mal formé à sa dernière lecture ? (pas un verrou, pas un refus)
pub fn mal_forme(nom: &str) -> bool {
    NON_CHARGES.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|s| s.get(&cle_fichier(nom)) == Some(&true))
}

/// Dernière lecture de `nom` : (mal formé, présent mais pas lu) ; (faux, faux) : chargé, vu absent ou jamais lu (A-3)
pub fn etat_lecture(nom: &str) -> (bool, bool) {
    match NON_CHARGES.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|s| s.get(&cle_fichier(nom)).copied()) {
        None => (false, false),
        Some(mal_forme) => (mal_forme, !mal_forme),
    }
}

/// `non_charge` : None si le fichier a été chargé ou vu absent, sinon la raison de `lu_de` ; mal formé n'est noté que
/// `confirme` (A-8), sinon l'état d'avant est gardé
fn noter_lecture(nom: &str, non_charge: Option<&str>, confirme: bool) {
    let mut g = NON_CHARGES.lock().unwrap_or_else(|e| e.into_inner());
    let s = g.get_or_insert_with(HashMap::new);
    match non_charge {
        None => {
            s.remove(&cle_fichier(nom));
        }
        Some(raison) => {
            let avant = s.get(&cle_fichier(nom)) == Some(&true);
            s.insert(cle_fichier(nom), raison_mal_forme(raison) && (confirme || avant));
        }
    }
}

/// Lecture d'un fichier JSON du dossier de données qui distingue « absent » de « présent mais non chargé » (C-3) ; un
/// fichier non chargé n'est plus réécrit (`ecrire`) jusqu'à une lecture qui le charge ou le voit absent
pub fn lire_etat<T: DeserializeOwned>(nom: &str) -> Lu<T> {
    lire_etat_de(nom, &dossier().join(nom))
}

/// `lire_etat` du fichier `chemin`, suivi sous le nom `nom` (tests : dossier de travail)
pub fn lire_etat_de<T: DeserializeOwned>(nom: &str, chemin: &Path) -> Lu<T> {
    lire_etat_avec(nom, chemin, !lisible_en_echec(nom), false)
}

/// `lire_etat_de` avec le seul contrôle du propriétaire, sans le verrou d'échec de la protection (lecteurs.json, pour
/// reprendre après un échec ; D-8). `confirmer` : contenu mal formé relu une fois après DELAI_CONFIRMATION (A-8) ; jamais
/// sous le verrou du moniteur
pub fn lire_etat_proprietaire_de<T: DeserializeOwned>(nom: &str, chemin: &Path, confirmer: bool) -> Lu<T> {
    lire_etat_avec(nom, chemin, false, confirmer)
}

fn lire_etat_avec<T: DeserializeOwned>(nom: &str, chemin: &Path, avec_verrou: bool, confirmer: bool) -> Lu<T> {
    let lire = || lu_de(&mut avec_pause(|| lire_controle_detail(chemin, avec_verrou, u64::MAX)));
    let mut lu = lire();
    if confirmer {
        lu = confirmer_mal_forme(lu, &mut || {
            std::thread::sleep(DELAI_CONFIRMATION);
            lire()
        });
    }
    match &lu {
        Lu::NonCharge(raison) => {
            if !non_charge(nom) {
                journal(&format!("{nom} présent mais non chargé ({raison}) : il n'est pas réécrit tant qu'il n'a pas été relu"));
            }
            noter_lecture(nom, Some(raison), confirmer);
        }
        _ => noter_lecture(nom, None, confirmer),
    }
    lu
}

pub fn lire<T: DeserializeOwned>(nom: &str) -> Option<T> {
    match lire_etat(nom) {
        Lu::Valeur(v) => Some(v),
        _ => None,
    }
}

/// Écriture atomique : fichier temporaire synchronisé sur le disque, puis remplacement (écriture immédiate),
/// pour que l'interface ne lise jamais un fichier à moitié écrit. Erreur si le fichier n'a pas été remplacé :
/// les appelants pour qui l'écriture fait partie d'une transaction (quarantaine) la vérifient. Un fichier présent mais
/// non chargé à sa dernière lecture n'est jamais remplacé (C-3)
pub fn ecrire<T: Serialize + ?Sized>(nom: &str, donnees: &T) -> Result<(), String> {
    ecrire_suivi(nom, &dossier().join(nom), donnees)
}

/// `ecrire` vers `chemin`, suivi sous le nom `nom` (tests : dossier de travail)
pub fn ecrire_suivi<T: Serialize + ?Sized>(nom: &str, chemin: &Path, donnees: &T) -> Result<(), String> {
    if non_charge(nom) {
        return Err(format!("{nom} présent mais non chargé : il n'est pas réécrit"));
    }
    ecrire_dans(chemin, donnees)
}

// ------------------------------------------------------------ racine du dossier de données (C-1)

/// Racine du dossier de données vérifiée par handle (audit du 2026-11-23, C-1) : ouverte sans suivre de lien, chemin final
/// vérifié, propriétaire et droits relus sur ce handle (protection::securiser au démarrage du service, et toutes les heures ;
/// protection::verifier_racine pour les actions du MSI lancées en SYSTEM)
static RACINE_VERIFIEE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn definir_racine_verifiee(v: bool) {
    RACINE_VERIFIEE.store(v, std::sync::atomic::Ordering::SeqCst);
}

/// Décision pure (C-1), seule réponse à « racine sûre ? » : hors SYSTEM (tests, console), oui ; en SYSTEM, seulement une
/// racine vérifiée par handle. Une jonction à la racine posée par un compte standard faisait écrire le service, en SYSTEM,
/// dans le dossier de ce compte (essai en VM du 2026-11-23 : journal, état, alertes, SIEM, secrets, 42 éléments)
pub fn ecriture_permise(systeme: bool, racine_verifiee: bool) -> bool {
    !systeme || racine_verifiee
}

pub fn racine_sure() -> bool {
    ecriture_permise(crate::natif::est_systeme(), RACINE_VERIFIEE.load(std::sync::atomic::Ordering::SeqCst))
}

/// Chemin dans le dossier de données (racine comprise), comparé élément par élément sans tenir compte de la casse (pur, testé)
pub fn dans_le_dossier(f: &Path, racine: &Path) -> bool {
    let bas = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (f, r) = (bas(f), bas(racine));
    !r.is_empty() && f.get(..r.len()) == Some(&r[..])
}

/// Décision pure (audit de #287, S287-01) : écriture directe permise sur `f` ? Refusée seulement pour un chemin SOUS la
/// racine du dossier de données (la racine elle-même exclue : protection.rs la crée par son chemin quand elle est absente,
/// puis la vérifie par handle) tant que la racine n'est pas sûre
pub fn ecriture_directe_permise(f: &Path, racine: &Path, sure: bool) -> bool {
    sure || !dans_le_dossier(f, racine) || dans_le_dossier(racine, f)
}

/// Garde de toutes les écritures directes (fichier, dossier, ouverture en écriture) dans le dossier de données (S287-01) :
/// les modules ne passent jamais par std::fs pour écrire dessous, mais par ecrire_fichier, creer_dossiers ou
/// ouvrir_pour_ecrire (test de structure lot_a_ecritures_directes_par_la_garde)
pub fn garde_racine(f: &Path) -> std::io::Result<()> {
    if ecriture_directe_permise(f, dossier(), racine_sure()) {
        Ok(())
    } else {
        Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            format!("{} : racine du dossier de données non vérifiée, rien n'est écrit", f.display())))
    }
}

/// `std::fs::write` sous la garde de la racine (S287-01)
pub fn ecrire_fichier<P: AsRef<Path>, C: AsRef<[u8]>>(f: P, contenu: C) -> std::io::Result<()> {
    garde_racine(f.as_ref())?;
    fs::write(f, contenu)
}

/// `std::fs::create_dir_all` sous la garde de la racine (S287-01)
pub fn creer_dossiers<P: AsRef<Path>>(d: P) -> std::io::Result<()> {
    garde_racine(d.as_ref())?;
    fs::create_dir_all(d)
}

/// `std::fs::create_dir` (un seul niveau : le parent doit exister) sous la garde de la racine (S287-01)
pub fn creer_dossier<P: AsRef<Path>>(d: P) -> std::io::Result<()> {
    garde_racine(d.as_ref())?;
    fs::create_dir(d)
}

/// Ouverture en écriture (création, ajout, remplacement) sous la garde de la racine (S287-01)
pub fn ouvrir_pour_ecrire<P: AsRef<Path>>(options: &fs::OpenOptions, f: P) -> std::io::Result<fs::File> {
    garde_racine(f.as_ref())?;
    options.open(f)
}

/// `ecrire` vers un chemin quelconque (tests, dossiers de travail). Rien sous le dossier de données tant que sa racine
/// n'est pas sûre (C-1)
pub fn ecrire_dans<T: Serialize + ?Sized>(f: &Path, donnees: &T) -> Result<(), String> {
    if dans_le_dossier(f, dossier()) && !racine_sure() {
        return Err(format!("{} : racine du dossier de données non vérifiée, rien n'est écrit", f.display()));
    }
    let nom = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = f.with_file_name(format!("{nom}.tmp"));
    let json = serde_json::to_vec(donnees).map_err(|e| format!("{nom} : {e}"))?;
    let ecrit = (|| -> std::io::Result<()> {
        let mut h = fs::File::create(&tmp)?;
        h.write_all(&json)?;
        h.sync_all()
    })();
    if let Err(e) = ecrit {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{nom} : écriture : {e}"));
    }
    let mut derniere = String::new();
    for _ in 0..5 {
        match crate::natif::remplacer_fichier(&tmp, f) {
            Ok(()) => return Ok(()),
            Err(e) => derniere = e,
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = fs::remove_file(&tmp);
    Err(format!("{nom} : remplacement : {derniere}"))
}

pub fn lire_carte(nom: &str) -> Option<HashMap<String, String>> {
    lire(nom)
}

// ------------------------------------------------------------ heure locale

/// Instant (UTC, en FILETIME) vers "aaaa-mm-jj hh:mm:ss" à l'heure locale
pub fn heure_filetime(filetime: u64) -> String {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ft = FILETIME { dwLowDateTime: filetime as u32, dwHighDateTime: (filetime >> 32) as u32 };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    unsafe {
        if FileTimeToSystemTime(&ft, &mut utc).is_err() || SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_err() {
            return String::new();
        }
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond)
}

pub fn filetime(t: SystemTime) -> u64 {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    (d.as_secs() + 11_644_473_600) * 10_000_000 + d.subsec_nanos() as u64 / 100
}

pub fn heure(t: SystemTime) -> String {
    heure_filetime(filetime(t))
}

pub fn maintenant() -> String {
    heure(SystemTime::now())
}

// ------------------------------------------------------------ journal

/// Admission d'une clé de déduplication d'alertes (audit du 2026-11-14, A6, A7 ; audit de #176, S176-01)
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Nouvelle clé : alerter
    Nouvelle,
    /// Déjà alertée dans la fenêtre
    Deja,
    /// Budget de la catégorie épuisé : une seule alerte de synthèse par catégorie et par fenêtre
    PlafondAtteint(String),
    /// Budget épuisé, synthèse de cette catégorie déjà émise dans la fenêtre
    PlafondDejaSignale,
}

/// Catégorie d'une clé : ce qui précède le premier « | » (« dhcp|10.0.0.9 » → « dhcp »)
fn categorie_cle(cle: &str) -> &str {
    cle.split('|').next().unwrap_or(cle)
}

/// Table `deja` bornée par catégorie (pur, testé) : au plus `par_categorie` clés vivantes par catégorie ; au-delà,
/// cette catégorie seule cesse d'alerter une à une, avec une synthèse par fenêtre. Une inondation dans une catégorie
/// (options DHCP variées, ports sortants) ne tait donc jamais les autres (usurpation de passerelle, JA3, serveur de
/// contrôle : S176-01). Les marques de synthèse commencent par U+0000, qu'aucune clé construite par les modules ne
/// porte (préfixes ASCII fixes)
pub(crate) fn admettre_cle(deja: &mut HashMap<String, std::time::Instant>, cle: String, fenetre: std::time::Duration, par_categorie: usize) -> Admission {
    if deja.get(&cle).is_some_and(|t| t.elapsed() < fenetre) {
        return Admission::Deja;
    }
    // Purge des clés expirées dès que la table dépasse ce que 16 catégories pleines occuperaient : une catégorie
    // maintenue sous son budget ne la fait plus grossir sans fin (audit v2 de #176, S176-04)
    if deja.len() > par_categorie.saturating_mul(16) {
        deja.retain(|_, t| t.elapsed() < fenetre);
    }
    let cat = categorie_cle(&cle).to_string();
    let prefixe = format!("{cat}|");
    let compter = |d: &HashMap<String, std::time::Instant>| d.iter().filter(|(k, t)| (k.starts_with(&prefixe) || **k == cat) && t.elapsed() < fenetre).count();
    if compter(deja) >= par_categorie {
        deja.retain(|_, t| t.elapsed() < fenetre);
        if compter(deja) >= par_categorie {
            let marque = format!("\u{0}plafond|{cat}");
            if deja.get(&marque).is_some_and(|t| t.elapsed() < fenetre) {
                return Admission::PlafondDejaSignale;
            }
            deja.insert(marque, std::time::Instant::now());
            return Admission::PlafondAtteint(cat);
        }
    }
    deja.insert(cle, std::time::Instant::now());
    Admission::Nouvelle
}

// ------------------------------------------------------------ secrets des lignes de commande

/// Ce qui remplace une valeur secrète (audit du 2026-11-23, A-6-1)
pub const MASQUE: &str = "***";

/// Options suivies de leur valeur secrète quel que soit l'outil, comparées sans tenir compte de la casse : --password,
/// -Password, -Credential et -SecurePassword de PowerShell… ; jetons et clés d'API (revue de #324, A324-1) : --token,
/// -Token, -AccessToken (Az), -NuGetApiKey, --api-key… Comparaison exacte : `--tokenizer` n'est pas `--token`
const OPTIONS_SUIVIES_DU_SECRET: &[&str] = &["--password", "-password", "--pass", "--passwd", "-pwd", "-credential", "-securepassword",
    "--token", "-token", "--access-token", "-accesstoken", "--auth-token", "--api-key", "--apikey", "-apikey", "-nugetapikey",
    "--client-secret", "-clientsecret"];

/// Options dont la valeur secrète est collée, quel que soit l'outil (casse ignorée) : /p:x (xfreerdp, wevtutil), /pass:x
/// (cmdkey), /password:x (wmic), --password=x (mysql, wget), -Password:x (PowerShell), et les variables d'environnement
/// qui portent un mot de passe (PGPASSWORD=x psql, set MYSQL_PWD=x, $env:SSHPASS='x')
const PREFIXES_DU_SECRET: &[&str] = &["/p:", "/pass:", "/password:", "/pwd:", "--password=", "-password=", "--pass=", "--passwd=",
    "-password:", "--http-password=", "--ftp-password=", "--proxy-password=", "pgpassword=", "mysql_pwd=", "sshpass=",
    "$env:pgpassword=", "$env:mysql_pwd=", "$env:sshpass=",
    // Revue de #324, A324-1 : --token=x, -Token:x, --api-key=x…
    "--token=", "-token=", "-token:", "--access-token=", "--auth-token=", "--api-key=", "--apikey=", "--client-secret="];

/// Où est le secret d'une option : dans le mot suivant (en entier, ou après le séparateur `compte<sep>motdepasse`), ou
/// collé à l'option
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Forme {
    Suivie,
    Collee,
    CompteSuivi(char),
    CompteColle(char),
}

/// Outils Windows d'administration à distance dont `/p <mot de passe>` suit `/s <poste> /u <compte>`
const OUTILS_SLASH_P: &[&str] = &["schtasks", "gpresult", "systeminfo", "tasklist", "taskkill", "eventcreate", "getmac", "openfiles",
    "driverquery", "eventtriggers", "waitfor"];

/// Options qui ne portent un secret que pour certains outils (revue de #269) : ailleurs, `/p` est un drapeau sans valeur
/// (xcopy, del, findstr) et `-p` ou `-P` un port (ssh, scp, nc). Les options en `/` se comparent sans la casse, celles en
/// `-` avec (sqlcmd -P mot de passe, mais ssh -P port n'est pas listé)
const OPTIONS_PAR_OUTIL: &[(&[&str], &str, Forme)] = &[
    (OUTILS_SLASH_P, "/p", Forme::Suivie),
    (&["schtasks"], "/rp", Forme::Suivie),
    (&["mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlshow", "mariadb", "mariadb-dump"], "-p", Forme::Collee),
    (&["psexec", "psexec64", "paexec", "sshpass", "rdesktop"], "-p", Forme::Suivie),
    (&["sshpass"], "-p", Forme::Collee),
    (&["7z", "7za", "7zr", "7zg", "rar", "winrar", "unrar"], "-p", Forme::Collee),
    (&["plink", "pscp", "psftp", "putty", "winscp"], "-pw", Forme::Suivie),
    (&["unzip", "zip", "pkzipc"], "-P", Forme::Suivie),
    (&["sqlcmd", "osql", "isql", "bcp"], "-P", Forme::Suivie),
    (&["sqlcmd", "osql", "isql", "bcp"], "-P", Forme::Collee),
    (&["openssl"], "-pass", Forme::Suivie),
    (&["openssl"], "-passin", Forme::Suivie),
    (&["openssl"], "-passout", Forme::Suivie),
    (&["openssl"], "-k", Forme::Suivie),
    (&["curl"], "-u", Forme::CompteSuivi(':')),
    (&["curl"], "--user", Forme::CompteSuivi(':')),
    (&["curl"], "--proxy-user", Forme::CompteSuivi(':')),
    (&["curl"], "-u", Forme::CompteColle(':')),
    (&["smbclient", "rpcclient", "smbmap"], "-U", Forme::CompteSuivi('%')),
    (&["smbclient", "rpcclient"], "--user", Forme::CompteSuivi('%')),
];

/// Nom d'outil d'un mot (sans guillemets, chemin ni « .exe », en minuscules)
fn nom_outil(v: &str) -> String {
    // `sch^tasks` (échappement de cmd) et `@schtasks` (écho coupé) désignent le même outil
    let v = v.replace('^', "");
    let v = v.trim_matches(|c| c == '"' || c == '\'' || c == '(');
    let v = v.strip_prefix('@').unwrap_or(v);
    let n = v.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase();
    n.strip_suffix(".exe").map(str::to_string).unwrap_or(n)
}

/// Outil qui porte un secret dans ses options (`OPTIONS_PAR_OUTIL`)
pub(crate) fn outil_a_secret(nom: &str) -> bool {
    outil_connu(nom).is_some()
}

/// Outil de `OPTIONS_PAR_OUTIL` avec ses seules options, dans l'ordre de la table (D-23)
struct OutilASecret {
    nom: &'static str,
    options: Vec<(&'static str, Forme)>,
}

fn outil_connu(nom: &str) -> Option<&'static OutilASecret> {
    outils().iter().find(|o| o.nom == nom)
}

/// Noms de tous les outils de la table, dans son ordre (tests)
#[cfg(test)]
pub(crate) fn noms_des_outils() -> Vec<&'static str> {
    outils().iter().map(|o| o.nom).collect()
}

fn outils() -> &'static [OutilASecret] {
    static OUTILS: OnceLock<Vec<OutilASecret>> = OnceLock::new();
    OUTILS.get_or_init(|| {
        let mut v: Vec<OutilASecret> = Vec::new();
        for nom in OPTIONS_PAR_OUTIL.iter().flat_map(|(outils, _, _)| outils.iter().copied()) {
            if !v.iter().any(|o| o.nom == nom) {
                let options = OPTIONS_PAR_OUTIL.iter().filter(|(outils, _, _)| outils.contains(&nom)).map(|&(_, o, f)| (o, f)).collect();
                v.push(OutilASecret { nom, options });
            }
        }
        v
    })
}

/// Outils actifs, partagés (jamais copiés tant qu'ils ne changent pas) entre les mots cités d'une ligne (D-23)
type Actifs = std::rc::Rc<Vec<&'static OutilASecret>>;

/// Lanceurs dont la commande suit une option : `cmd /c …`, `powershell -c …`. Après cette option, le mot suivant est en tête
/// de commande
const LANCEURS_PAR_OPTION: &[(&[&str], &[&str])] = &[
    (&["cmd"], &["/c", "/k", "/r"]),
    (&["powershell", "pwsh"], &["-c", "-command", "/c", "/command"]),
];

/// Lanceurs dont la commande est le premier mot qui n'est ni une option, ni la valeur d'une option, ni un poste (`\\srv`),
/// ni un titre entre guillemets : `start "" ssh …`, `sshpass -p x ssh …`, `psexec \\srv -u a cmd …`
const LANCEURS_DIRECTS: &[&str] = &["start", "call", "sshpass", "psexec", "psexec64", "paexec", "runas", "nohup", "sudo", "start-process", "saps"];

/// Options d'un lanceur direct suivies d'une valeur (le mot suivant n'est pas la commande) ; les autres options sont des
/// drapeaux (psexec -d, -s, -i, -h, -accepteula ; start /b, /min, /wait…), sautés
const OPTIONS_A_VALEUR_DES_LANCEURS: &[(&[&str], &[&str])] = &[
    (&["psexec", "psexec64", "paexec"], &["-u", "-p", "-w", "-n", "-a", "-cpu", "-r", "-f"]),
    (&["sshpass"], &["-p", "-f", "-d"]),
    (&["start"], &["/d", "/node", "/affinity"]),
    (&["sudo"], &["-u", "-g"]),
    (&["start-process", "saps"], &["-argumentlist", "-args", "-windowstyle", "-workingdirectory", "-credential", "-verb",
        "-redirectstandardoutput", "-redirectstandarderror", "-redirectstandardinput"]),
];

/// Le mot qui suit `mot` est-il en tête de commande, pour l'outil courant `outil` (décision pure, testée) ? Après un
/// séparateur, après « : » seul ou collé à un mot (« Processus créé: <ligne> », raisons d'une alerte), après `cmd /c` ou
/// `powershell -c`
pub(crate) fn tete_apres(outil: &str, mot: &str) -> bool {
    let fin_de_prefixe = mot == ":" || (mot.ends_with(':') && mot.chars().count() > 2 && !mot.starts_with('-') && !mot.starts_with('/'));
    separateur_de_commandes(mot) || fin_de_prefixe
        || LANCEURS_PAR_OPTION.iter().any(|(outils, options)| outils.contains(&outil) && options.iter().any(|o| mot.eq_ignore_ascii_case(o)))
}

/// `mot` (précédé de `precedent`) est-il la commande lancée par le lanceur direct `outil` (décision pure, testée) ? Ni une
/// option, ni la valeur d'une option du lanceur, ni un poste (`\\srv`), ni un titre entre guillemets
pub(crate) fn commande_lancee(outil: &str, mot: &str, precedent: &str) -> bool {
    let option = |m: &str| m.starts_with('-') || m.starts_with('/');
    let valeur = OPTIONS_A_VALEUR_DES_LANCEURS.iter()
        .any(|(lanceurs, options)| lanceurs.contains(&outil) && options.iter().any(|o| precedent.eq_ignore_ascii_case(o)));
    LANCEURS_DIRECTS.contains(&outil) && !mot.is_empty() && !option(mot) && !mot.starts_with("\\\\") && !mot.starts_with('"')
        && !mot.starts_with('\'') && !valeur
}

/// Ce qu'il faut masquer pour le mot `mot` d'une ligne dont l'outil courant est `outil` (décision pure, testée) :
/// `Dans(o)` masque le mot à partir de l'octet `o` ; `Suivant(None)` le mot suivant en entier ; `Suivant(Some(c))` le mot
/// suivant après le séparateur `c`
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Masque {
    Dans(usize),
    Suivant(Option<char>),
}

#[cfg(test)]
thread_local! {
    /// Compteurs des tests (D-23) : lectures des tables communes, et lignes d'options d'outil examinées, sur ce fil
    pub(crate) static LECTURES_DES_TABLES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// Masque d'un mot pour les outils actifs `noms`, dans leur ordre, comme `zones_de_mots` (tests)
#[cfg(test)]
pub(crate) fn masque_par_noms(noms: &[&str], mot: &str) -> Option<Masque> {
    let actifs: Vec<&OutilASecret> = noms.iter().filter_map(|n| outil_connu(n)).collect();
    masque_du_mot(&actifs, mot)
}

/// `mot` commence par l'option `o`, avec au moins un caractère de plus
fn commence_par(mot: &str, o: &str, casse: bool) -> bool {
    mot.len() > o.len() && mot.get(..o.len()).is_some_and(|x| if casse { x == o } else { x.eq_ignore_ascii_case(o) })
}

/// Masque d'un mot (décision pure, testée contre `secret_d_option`) : les tables communes, qui ne dépendent pas de l'outil et
/// passent avant lui, sont lues une seule fois, puis les seules options des outils actifs, dans leur ordre (audit du
/// 2026-11-29, D-23 : toutes les tables étaient relues pour chaque outil actif, à chaque mot)
fn masque_du_mot(actifs: &[&'static OutilASecret], mot: &str) -> Option<Masque> {
    secret_commun(mot).or_else(|| actifs.iter().find_map(|o| secret_de_l_outil(o, mot)))
}

fn secret_commun(mot: &str) -> Option<Masque> {
    #[cfg(test)]
    LECTURES_DES_TABLES.with(|l| l.set((l.get().0 + 1, l.get().1)));
    if let Some(p) = PREFIXES_DU_SECRET.iter().find(|p| commence_par(mot, p, false)) {
        return Some(Masque::Dans(p.len()));
    }
    OPTIONS_SUIVIES_DU_SECRET.iter().any(|o| mot.eq_ignore_ascii_case(o)).then_some(Masque::Suivant(None))
}

fn secret_de_l_outil(outil: &OutilASecret, mot: &str) -> Option<Masque> {
    #[cfg(test)]
    LECTURES_DES_TABLES.with(|l| l.set((l.get().0, l.get().1 + outil.options.len() as u64)));
    for &(option, forme) in &outil.options {
        let sans_casse = option.starts_with('/');
        let egal = if sans_casse { mot.eq_ignore_ascii_case(option) } else { mot == option };
        match forme {
            Forme::Suivie if egal => return Some(Masque::Suivant(None)),
            Forme::CompteSuivi(c) if egal => return Some(Masque::Suivant(Some(c))),
            Forme::Collee if commence_par(mot, option, !sans_casse) => return Some(Masque::Dans(option.len())),
            Forme::CompteColle(c) if commence_par(mot, option, !sans_casse) => {
                let reste = mot.get(option.len()..).unwrap_or("");
                if let Some(i) = reste.find(c).filter(|i| i + 1 < reste.len()) {
                    return Some(Masque::Dans(option.len() + i + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Décision d'avant D-23 pour un outil et un mot, gardée telle quelle : référence des tests de `masque_du_mot`
#[cfg(test)]
pub(crate) fn secret_d_option(outil: &str, mot: &str) -> Option<Masque> {
    let commence = |o: &str, casse: bool| mot.len() > o.len() && mot.get(..o.len()).is_some_and(|x| if casse { x == o } else { x.eq_ignore_ascii_case(o) });
    if let Some(p) = PREFIXES_DU_SECRET.iter().find(|p| commence(p, false)) {
        return Some(Masque::Dans(p.len()));
    }
    if OPTIONS_SUIVIES_DU_SECRET.iter().any(|o| mot.eq_ignore_ascii_case(o)) {
        return Some(Masque::Suivant(None));
    }
    for (outils, option, forme) in OPTIONS_PAR_OUTIL {
        if !outils.contains(&outil) {
            continue;
        }
        let sans_casse = option.starts_with('/');
        let egal = if sans_casse { mot.eq_ignore_ascii_case(option) } else { mot == *option };
        match forme {
            Forme::Suivie if egal => return Some(Masque::Suivant(None)),
            Forme::CompteSuivi(c) if egal => return Some(Masque::Suivant(Some(*c))),
            Forme::Collee if commence(option, !sans_casse) => return Some(Masque::Dans(option.len())),
            Forme::CompteColle(c) if commence(option, !sans_casse) => {
                let reste = mot.get(option.len()..).unwrap_or("");
                if let Some(i) = reste.find(*c).filter(|i| i + 1 < reste.len()) {
                    return Some(Masque::Dans(option.len() + i + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Ligne de commande secrets masqués, pour tout ce qui est stocké ou publié (SIEM, alertes, etat.json, exports) ; jamais pour
/// la détection, qui analyse la ligne entière (pur, testé ; audit du 2026-11-23, A-6-1). Remplace par `***` : la valeur des
/// options de `OPTIONS_SUIVIES_DU_SECRET` et `PREFIXES_DU_SECRET` (tout outil), celle des options de `OPTIONS_PAR_OUTIL` pour
/// leurs seuls outils (`masque_du_mot`, revue de #269), la valeur de `ConvertTo-SecureString`, les mots de passe
/// de `net use` (tout argument qui n'est ni une option, ni un lecteur, ni un chemin réseau, ni `*`) et de `net user <compte>
/// <mot de passe>`, et le mot de passe d'une adresse `schéma://compte:motdepasse@hôte`. Une valeur entre guillemets est
/// masquée en entier ; une valeur qui est une expression PowerShell (`$variable`, `(…)`) ne l'est pas. Le texte entre
/// guillemets est aussi lu comme une ligne (powershell -c "…"). Aucune indexation qui puisse paniquer (règle 4)
///
/// Jetons d'authentification HTTP et d'API (revue de #324, A324-1, `zones_de_jetons`, `zones_ajoutees`) : la valeur d'un en-tête
/// `Authorization:` (après son schéma Basic, Bearer…), des paramètres `token=`, `access_token=`, `api_key=`, `apikey=`,
/// `client_secret=`, `password=`, `sig=` d'une adresse ou d'un argument, des variables `*_TOKEN=`, `*_SECRET=`,
/// `*_API_KEY=`, `*_ACCESS_KEY=`, `*_PASSWORD=`, et le compte d'une adresse `http(s)://jeton@hôte`. Un guillemet jamais
/// fermé court jusqu'à la fin de la ligne (A324-7)
pub fn masquer_secrets(ligne: &str) -> String {
    let s = masquer_urls(ligne);
    let jetons = zones_de_jetons(&s);
    let sans_ajout = emettre(&s, &jetons);
    let ajoutees = zones_ajoutees(&s);
    if ajoutees.is_empty() {
        return masquer_mots(&sans_ajout);
    }
    // Jamais moins que sans zone ajoutée : une zone ajoutée peut couvrir le nom d'outil ou le guillemet dont `masquer_mots`
    // a besoin pour la suite ; ce qu'il masque sans elles est donc réuni aux zones, puis il relit le texte réuni
    let mut mots = Vec::new();
    zones_de_mots(&sans_ajout, 0, &Actifs::default(), 0, &mut mots);
    let mut toutes = replacer_zones(&mots, &jetons);
    toutes.extend(jetons);
    toutes.extend(ajoutees);
    masquer_mots(&emettre(&s, &reunir(toutes)))
}

/// Zones (début, fin en octets) triées, celles qui se recouvrent ou se touchent réunies, les vides retirées
fn reunir(mut zones: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    zones.retain(|(a, b)| a < b);
    zones.sort_unstable();
    let mut sortie: Vec<(usize, usize)> = Vec::with_capacity(zones.len());
    for (a, b) in zones {
        match sortie.last_mut() {
            Some((_, fin)) if a <= *fin => *fin = (*fin).max(b),
            _ => sortie.push((a, b)),
        }
    }
    sortie
}

/// `s` où chaque zone (triées, disjointes) est remplacée une fois par `MASQUE`
fn emettre(s: &str, zones: &[(usize, usize)]) -> String {
    remplacer_zones(s, zones, |_| MASQUE.to_string())
}

fn remplacer_zones(s: &str, zones: &[(usize, usize)], par: impl Fn(usize) -> String) -> String {
    let mut sortie = String::with_capacity(s.len());
    let mut position = 0;
    for &(a, b) in zones {
        sortie.push_str(s.get(position..a).unwrap_or(""));
        sortie.push_str(&par(b.saturating_sub(a)));
        position = b;
    }
    sortie.push_str(s.get(position..).unwrap_or(""));
    sortie
}

/// Zones lues dans le texte émis par `emettre` ramenées au texte d'origine : une borne qui tombe dans un `MASQUE` va au
/// bord de la zone qu'il remplace
fn replacer_zones(zones: &[(usize, usize)], remplacees: &[(usize, usize)]) -> Vec<(usize, usize)> {
    // Début de chaque MASQUE dans le texte émis, avec la zone d'origine
    let (mut retires, mut ajoutes) = (0usize, 0usize);
    let reperes: Vec<(usize, usize, usize)> = remplacees.iter().map(|&(a, b)| {
        let debut = a.saturating_sub(retires) + ajoutes;
        retires += b.saturating_sub(a);
        ajoutes += MASQUE.len();
        (debut, a, b)
    }).collect();
    let place = |p: usize, fin: bool| {
        // Dernier MASQUE commencé avant `p` (ou en `p` pour un début de zone)
        let n = reperes.partition_point(|&(d, _, _)| if fin { d < p } else { d <= p });
        match n.checked_sub(1).and_then(|k| reperes.get(k)) {
            None => p,
            Some(&(d, a, b)) if p < d + MASQUE.len() => if fin { b } else { a },
            Some(&(d, _, b)) => b + (p - d - MASQUE.len()),
        }
    };
    zones.iter().map(|&(a, b)| (place(a, false), place(b, true))).collect()
}

/// Schémas d'un en-tête `Authorization:` gardés dans le texte (seule la valeur qui les suit est secrète)
const SCHEMAS_AUTORISATION: &[&str] = &["basic", "bearer", "token", "digest", "negotiate", "ntlm"];

fn schema_connu(mot: &str) -> bool {
    SCHEMAS_AUTORISATION.iter().any(|m| mot.eq_ignore_ascii_case(m))
}

/// Jetons d'authentification HTTP et d'API (pur ; revue de #324, A324-1) : zones à masquer. Trois motifs du moteur
/// `regex`, à coût linéaire garanti (aucun retour arrière exponentiel) ; seule la valeur (groupe `v`) est remplacée. Une
/// valeur qui est une expression PowerShell (`$jeton`) est gardée, comme ailleurs ; un schéma seul (`Authorization:
/// Bearer`) aussi. Chaque motif lit le texte déjà masqué par les précédents, à longueur égale (`*` par octet) : les
/// positions restent celles de `s`
fn zones_de_jetons(s: &str) -> Vec<(usize, usize)> {
    static R: OnceLock<[regex::Regex; 3]> = OnceLock::new();
    let motifs = R.get_or_init(|| [
        // En-tête : `Authorization: Bearer x`, `-H "Proxy-Authorization: Basic x"`, `@{Authorization="Bearer x"}`,
        // `{"Authorization": "x"}` ; la valeur s'arrête au blanc, au guillemet, à « ; », « , » ou « } »
        regex::Regex::new(r#"(?i)(?-u:\b)authorization["']?[ \t]*[:=][ \t]*["']?[ \t]*(?:(?:basic|bearer|token|digest|negotiate|ntlm)[ \t]+)?(?P<v>[^\s"';,}]+)"#).unwrap(),
        // Paramètre d'adresse ou argument : `?token=x`, `&access_token=x`, ` api_key=x`, `/token=x` ; jamais collé à un
        // mot (`mytoken=` reste) ; la valeur s'arrête à « & », au blanc, au guillemet, à « # », « ; », « , » ou « ) »
        regex::Regex::new(r#"(?i)(?:^|[?&;/\s"',(])(?:access_token|refresh_token|id_token|auth_token|token|api[_-]?key|apikey|client_secret|password|passwd|sig)=(?P<v>[^&\s"'#;,)]+)"#).unwrap(),
        // Variable d'environnement : `GITHUB_TOKEN=x`, `set "NPM_TOKEN=x"`, `$env:CLIENT_SECRET='x y'` ; une valeur entre
        // guillemets est masquée en entier, jusqu'à la fin de la ligne si le guillemet n'est jamais fermé (A324-7)
        regex::Regex::new(r#"(?i)(?-u:\b)[a-z0-9_]*_(?:token|secret|api_?key|access_key|password|passwd)=(?P<v>'[^'\r\n]*'?|"[^"\r\n]*"?|[^\s"'&|;]+)"#).unwrap(),
    ]);
    let mut texte = std::borrow::Cow::Borrowed(s);
    let mut zones = Vec::new();
    for (n, r) in motifs.iter().enumerate() {
        let garder = |v: &str| v.starts_with('$') || v.starts_with('(') || (n == 0 && schema_connu(v));
        let trouvees: Vec<(usize, usize)> = r.captures_iter(&texte).filter_map(|c| c.name("v"))
            .filter(|v| !garder(v.as_str())).map(|v| (v.start(), v.end())).collect();
        if !trouvees.is_empty() {
            texte = std::borrow::Cow::Owned(remplacer_zones(&texte, &trouvees, |l| "*".repeat(l)));
            zones.extend(trouvees);
        }
    }
    reunir(zones)
}

/// Paires de guillemets de `s`, par octet du guillemet ouvrant : `Some((debut, fin))` s'il est fermé sur sa ligne (début de
/// la séquence fermante, barres d'échappement comprises, et octet qui la suit), `None` s'il ne l'est pas ; un guillemet
/// fermant n'y est pas. Niveau d'un guillemet : le nombre de `\` qui le précèdent s'il est impair, un accent grave, 0
/// sinon ; seul un guillemet du même caractère et du même niveau ferme. Fermer un guillemet ferme ceux qu'il contient.
/// Un guillemet simple n'ouvre qu'aux endroits où `ouvre_guillemet` l'admet (`d'Arc` n'ouvre rien). Un seul passage, quatre
/// niveaux imbriqués au plus : coût linéaire
fn guillemets(s: &str) -> HashMap<usize, Option<(usize, usize)>> {
    const IMBRIQUES: usize = 4;
    let mut paires = HashMap::new();
    let mut pile: Vec<(char, u32, usize)> = Vec::new();
    // Échappements (caractère, nombre) juste avant, et caractère qui les précède
    let (mut echap, mut precedent): (Option<(char, u32)>, Option<char>) = (None, None);
    for (i, c) in s.char_indices() {
        match c {
            '\\' | '`' => {
                echap = match echap {
                    Some((e, n)) if e == c => Some((e, n.saturating_add(1))),
                    autre => {
                        precedent = autre.map(|(e, _)| e).or(precedent);
                        Some((c, 1))
                    }
                };
                continue;
            }
            '"' | '\'' => {
                let (niveau, longueur) = match echap {
                    Some(('\\', n)) if n % 2 == 1 => (n, n as usize),
                    Some(('`', n)) if n % 2 == 1 => (u32::MAX, 1),
                    Some((e, _)) => {
                        precedent = Some(e);
                        (0, 0)
                    }
                    None => (0, 0),
                };
                let ouvre = c == '"' || precedent.is_none_or(|p| p.is_whitespace() || matches!(p, ':' | '=' | '(' | ',' | '&' | '|'));
                if let Some(n) = pile.iter().rposition(|&(q, l, _)| q == c && l == niveau) {
                    if let Some(&(_, _, o)) = pile.get(n) {
                        paires.insert(o, Some((i.saturating_sub(longueur), i + 1)));
                    }
                    pile.truncate(n);
                } else if ouvre && pile.len() < IMBRIQUES {
                    paires.insert(i, None);
                    pile.push((c, niveau, i));
                }
            }
            '\r' | '\n' => pile.clear(),
            _ => {}
        }
        echap = None;
        precedent = Some(c);
    }
    paires
}

/// Guillemet en tête de `s[debut..]`, après ses échappements éventuels : son octet
fn guillemet_en_tete(s: &str, debut: usize) -> Option<usize> {
    let reste = s.get(debut..)?;
    let apres = reste.trim_start_matches(['\\', '`']);
    apres.starts_with(['"', '\'']).then(|| debut + reste.len() - apres.len())
}

/// Zones ajoutées à celles de `zones_de_jetons` (audit du 2026-11-29, D-6 et D-20) ; elles ne retirent rien
/// 1. Argument (`"Authorization: ApiKey x y"`) ou valeur (`Authorization="ApiKey x y"`) cité par un guillemet ouvrant et
///    fermé sur la ligne : jusqu'au guillemet fermant (`zones_de_valeur_citee`)
/// 2. En-tête non cité, après « : » : le mot qui suit un schéma inconnu (`second_mot`)
/// 3. Nom de paramètre ou de variable collé à un guillemet ouvrant et fermé (`"DB_PASSWORD=a b"`) : jusqu'à ce guillemet
/// 4. Valeur de paramètre citée et fermée (`password="a b"`) ; paramètre d'une chaîne de connexion (`; Password=a b;`) :
///    jusqu'au « ; » ou au guillemet, s'il vient avant « & », « | » et la fin de la ligne
fn zones_ajoutees(s: &str) -> Vec<(usize, usize)> {
    static R: OnceLock<[regex::Regex; 3]> = OnceLock::new();
    let [entete, parametre, variable] = R.get_or_init(|| [
        regex::Regex::new(r#"(?i)(?:(?P<q0>["'])(?:(?:proxy|x)-)?|(?-u:\b))authorization(?P<qk>\\*["'])?[ \t]*(?P<sep>[:=])[ \t]*"#).unwrap(),
        regex::Regex::new(r#"(?i)(?:^|(?P<q0>["'])|(?P<pv>;[ \t]*)|[?&/\s,(])(?:access_token|refresh_token|id_token|auth_token|token|api[_-]?key|apikey|client_secret|password|passwd|sig)="#).unwrap(),
        regex::Regex::new(r#"(?i)(?P<q0>["'])[a-z0-9_]*_(?:token|secret|api_?key|access_key|password|passwd)="#).unwrap(),
    ]);
    let mut zones = Vec::new();
    let mut memoire: Option<HashMap<usize, Option<(usize, usize)>>> = None;
    // Fin du premier mot de la dernière valeur non citée : un en-tête qui s'y trouve est déjà masqué (coût linéaire)
    let mut vu = 0;
    for c in entete.captures_iter(s) {
        let Some(m) = c.get(0) else { continue };
        let paires = memoire.get_or_insert_with(|| guillemets(s));
        let debut = m.end();
        let q0 = c.name("q0").filter(|_| c.name("qk").is_none()).and_then(|q| paires.get(&q.start()));
        if let Some(paire) = q0 {
            if let Some((fin, apres)) = paire {
                zones_de_valeur_citee(s, debut, *fin, &mut zones);
                // Guillemet fermant échappé (\") : le motif d'origine masque la barre collée à la valeur ; la zone aussi (stabilité)
                if let Some(z) = zones.last_mut().filter(|z| z.1 == *fin) {
                    z.1 = apres.saturating_sub(1);
                }
            }
        } else if let Some(q) = guillemet_en_tete(s, debut) {
            if let Some(Some((fin, apres))) = paires.get(&q) {
                let avant = zones.len();
                zones_de_valeur_citee(s, q + 1, *fin, &mut zones);
                // Guillemet ouvrant échappé, clé sans échappement : le motif d'origine masque la barre seule, ce qui
                // défait la paire ; la valeur est alors masquée avec ses guillemets (stabilité)
                if zones.len() > avant && q > debut && !c.name("qk").is_some_and(|k| k.as_str().starts_with('\\')) {
                    zones.push((debut, *apres));
                }
            }
        } else if c.name("sep").is_some_and(|x| x.as_str() == ":") && m.start() >= vu {
            let (fin, zone) = second_mot(s, debut);
            vu = fin;
            zones.extend(zone);
        }
    }
    for c in parametre.captures_iter(s).chain(variable.captures_iter(s)) {
        let Some(m) = c.get(0) else { continue };
        let v = m.end();
        let paires = memoire.get_or_insert_with(|| guillemets(s));
        if let Some(q) = guillemet_en_tete(s, v) {
            if let Some(Some((fin, apres))) = paires.get(&q) {
                if *fin > q + 1 {
                    zones.push((v, *apres));
                }
            }
        }
        let reste = s.get(v..).unwrap_or("");
        if reste.starts_with(['$', '(']) {
            continue;
        }
        if let Some(Some((_, apres))) = c.name("q0").and_then(|q| paires.get(&q.start())) {
            zones.push((v, apres.saturating_sub(1)));
        }
        if c.name("pv").is_some() {
            if let Some(n) = reste.find([';', '"', '\'', '&', '|', '\r', '\n']) {
                if reste.get(n..).is_some_and(|x| x.starts_with([';', '"', '\''])) {
                    zones.push((v, v + n));
                }
            }
        }
    }
    zones.retain(|(a, b)| a < b);
    zones
}

/// Valeur citée d'un en-tête Authorization, de `debut` au guillemet fermant `fin` : gardés, un schéma connu en tête, les
/// mots qui commencent par `$` (variable) et tout ce qui suit `$(` ; le reste est masqué, une zone par suite de mots
fn zones_de_valeur_citee(s: &str, debut: usize, fin: usize, zones: &mut Vec<(usize, usize)>) {
    let mut plage: Option<(usize, usize)> = None;
    let (mut a, mut premier) = (debut, true);
    for mot in s.get(debut..fin).unwrap_or("").split([' ', '\t']) {
        let b = a + mot.len();
        if mot.starts_with("$(") {
            break;
        }
        if !mot.is_empty() {
            if mot.starts_with('$') || (premier && schema_connu(mot)) {
                zones.extend(plage.take());
            } else {
                plage = Some((plage.map_or(a, |(x, _)| x), b));
            }
            premier = false;
        }
        a = b + 1;
    }
    zones.extend(plage);
}

/// En-tête Authorization non cité dont la valeur commence en `debut` : fin de son premier mot, et zone du mot suivant si le
/// premier peut être un schéma inconnu (ni un schéma connu, ni `MASQUE`, ni coupé par « & » ou « | »). Le mot suivant est
/// gardé s'il est une option, une adresse, un chemin réseau, une expression PowerShell, ou un mot que `masquer_mots`
/// attend (outil à secret, net, lanceur, ConvertTo-SecureString)
fn second_mot(s: &str, debut: usize) -> (usize, Option<(usize, usize)>) {
    let coupe = |x: char| x.is_whitespace() || matches!(x, '"' | '\'' | ';' | ',' | '}');
    let reste = s.get(debut..).unwrap_or("");
    let n = reste.find(coupe).unwrap_or(reste.len());
    let (premier, apres) = (reste.get(..n).unwrap_or(""), reste.get(n..).unwrap_or(""));
    let suite = apres.trim_start_matches([' ', '\t']);
    let a = debut + reste.len() - suite.len();
    if premier.is_empty() || suite.len() == apres.len() || schema_connu(premier) || premier == MASQUE || premier.contains(['&', '|']) {
        return (debut + n, None);
    }
    let mot = suite.get(..suite.find(|x| coupe(x) || matches!(x, '&' | '|')).unwrap_or(suite.len())).unwrap_or("");
    let (x, y) = interieur(mot);
    let nom = nom_outil(mot.get(x..y).unwrap_or(""));
    let attendu = outil_a_secret(&nom) || matches!(nom.as_str(), "net" | "net1" | "convertto-securestring")
        || LANCEURS_DIRECTS.contains(&nom.as_str()) || LANCEURS_PAR_OPTION.iter().any(|(outils, _)| outils.contains(&nom.as_str()));
    let garde = mot.is_empty() || mot.starts_with(['-', '/', '&', '|', '<', '>', '$', '(']) || mot.starts_with("\\\\") || mot.contains("://") || attendu;
    (debut + n, (!garde).then_some((a, a + mot.len())))
}

/// Mots d'une ligne de commande, en octets (début, fin), séparés par des blancs ; un mot entre guillemets doubles (où qu'ils
/// s'ouvrent) ou simples (`ouvre_guillemet`) garde ses blancs. Un guillemet jamais fermé s'arrête à la fin de la ligne (A324-7) : le mot
/// court jusque-là, entier dans le masque, et la ligne suivante est lue pour elle-même. Une virgule qui suit un guillemet
/// fermant sépare deux mots (tableau PowerShell `@('/p','x')`, revue de #269) ; une virgule dans un mot nu (`/p pa,ss`)
/// ne sépare rien
fn mots_de_commande(s: &str) -> Vec<(usize, usize)> {
    let mut mots = Vec::new();
    let (mut debut, mut guillemet, mut precedent): (Option<usize>, Option<char>, Option<char>) = (None, None, None);
    for (i, c) in s.char_indices() {
        match guillemet {
            // Fin de ligne dans un guillemet ouvert : le mot s'arrête là (A324-7)
            Some(_) if c == '\r' || c == '\n' => {
                guillemet = None;
                if let Some(d) = debut.take() {
                    mots.push((d, i));
                }
            }
            Some(q) => {
                if c == q {
                    guillemet = None;
                }
            }
            None if c.is_whitespace() => {
                if let Some(d) = debut.take() {
                    mots.push((d, i));
                }
            }
            // Séparateur collé (`echo x&&schtasks`, revue de #269) : un mot à lui seul, hors guillemets
            None if c == '&' || c == '|' => {
                if let Some(d) = debut.take() {
                    mots.push((d, i));
                }
                mots.push((i, i + 1));
            }
            None if c == ',' && matches!(precedent, Some('\'' | '"')) => {
                if let Some(d) = debut.take() {
                    mots.push((d, i));
                }
            }
            None => {
                let d = *debut.get_or_insert(i);
                if ouvre_guillemet(s.get(d..).unwrap_or(""), i - d, c, precedent) {
                    guillemet = Some(c);
                }
            }
        }
        precedent = Some(c);
    }
    if let Some(d) = debut {
        mots.push((d, s.len()));
    }
    mots
}

/// Le caractère `c`, à l'octet `i` du mot `mot` (hors guillemets) et précédé de `precedent`, ouvre-t-il un guillemet ? Un
/// guillemet double, où qu'il soit ; un simple en début de mot, après « : », « = », « ( » ou « , », ou collé à une option
/// courte qui prend sa valeur collée (`-p'x y'` de mysql, 7-Zip, sshpass, `-P'…'` de sqlcmd, `-u'…'` de curl ; revue de
/// #324, A324-7). Jamais après une lettre ailleurs (revue de #328, D1 : `O'Brien`, `-m'it`, `d'Arc` ouvraient un
/// guillemet jusqu'à la fin de la ligne, qui avalait les secrets suivants)
fn ouvre_guillemet(mot: &str, i: usize, c: char, precedent: Option<char>) -> bool {
    let o = mot.as_bytes();
    let colle = i == 2 && o.first() == Some(&b'-') && matches!(o.get(1), Some(b'p' | b'P' | b'u'));
    c == '"' || (c == '\'' && (i == 0 || colle || matches!(precedent, Some(':' | '=' | '(' | ','))))
}

/// Octet du guillemet qui reste ouvert à la fin du mot `t` (mêmes règles que `mots_de_commande`), s'il y en a un : son
/// contenu est relu comme une ligne (revue de #328, D1 et D3)
fn guillemet_non_ferme(t: &str) -> Option<usize> {
    let (mut ouvert, mut precedent): (Option<(usize, char)>, Option<char>) = (None, None);
    for (i, c) in t.char_indices() {
        match ouvert {
            Some((_, q)) if c == q => ouvert = None,
            Some(_) => {}
            None if ouvre_guillemet(t, i, c, precedent) => ouvert = Some((i, c)),
            None => {}
        }
        precedent = Some(c);
    }
    ouvert.map(|(i, _)| i)
}

/// Partie utile d'un mot, en octets (début, fin) : sans `@(` ou `(` de tête, sans `)`, `,` ou `;` de fin, ni les guillemets
/// qui l'entourent (`@('/p'` → `/p`, `'x')` → `x`) ; seuls des caractères ASCII sont retirés (bornes de caractère sûres)
fn interieur(t: &str) -> (usize, usize) {
    let o = t.as_bytes();
    let (mut a, mut b) = (0, o.len());
    if o.first() == Some(&b'@') && o.get(1) == Some(&b'(') {
        a = 2;
    } else if o.first() == Some(&b'(') {
        a = 1;
    }
    while b > a && matches!(o.get(b - 1), Some(b')' | b',' | b';')) {
        b -= 1;
    }
    if let Some(&q) = o.get(a).filter(|q| matches!(q, b'\'' | b'"')) {
        a += 1;
        if b > a && o.get(b - 1) == Some(&q) {
            b -= 1;
        }
    }
    (a, b.max(a))
}

/// Valeur littérale (à masquer) : ni vide, ni une expression PowerShell, ni un séparateur de commandes
fn valeur_litterale(v: &str) -> bool {
    !v.is_empty() && !v.starts_with('$') && !v.starts_with('(') && !separateur_de_commandes(v)
}

fn separateur_de_commandes(v: &str) -> bool {
    matches!(v, "&" | "&&" | "|" | "||" | ";")
}

/// `net`, `net1`, avec ou sans chemin ni extension
fn est_net(v: &str) -> bool {
    let v = v.trim_matches('"').to_ascii_lowercase();
    matches!(v.rsplit(['\\', '/']).next().unwrap_or(""), "net" | "net.exe" | "net1" | "net1.exe")
}

/// Mots masqués en entier comme mot de passe de `net use` ou `net user`, en un seul passage (audit de #324, S324-01 : chaque
/// couple `net use` reparcourait la ligne jusqu'au séparateur suivant, coût quadratique). Entre deux séparateurs, un mot
/// après un `net use` (deux mots après le `net`) est masqué s'il n'est ni une option, ni `*`, ni un lecteur, ni un chemin
/// réseau ; après un `net user`, tout argument qui n'est ni une option ni `*` à partir du deuxième. Le premier `net use`
/// et le premier `net user` d'une commande suffisent : un suivant ne masque qu'une partie de ce qu'ils masquent déjà
fn mots_de_net(s: &str, mots: &[(usize, usize)]) -> Vec<bool> {
    let texte = |k: usize| mots.get(k).and_then(|&(a, b)| s.get(a..b)).unwrap_or("");
    let mut net = vec![false; mots.len()];
    // Début (indice du premier mot visé) du premier `net use` et du premier `net user` de la commande ; arguments vus
    // depuis ce `net user`
    let (mut depuis_use, mut depuis_user, mut positionnels): (Option<usize>, Option<usize>, usize) = (None, None, 0);
    for (j, masque) in net.iter_mut().enumerate() {
        let v = texte(j);
        if separateur_de_commandes(v) {
            (depuis_use, depuis_user, positionnels) = (None, None, 0);
            continue;
        }
        if !v.starts_with('/') && v != "*" {
            let lecteur = v.len() == 2 && v.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && v.ends_with(':');
            let reseau = v.trim_start_matches('"').starts_with("\\\\") || v.contains("://");
            let par_use = depuis_use.is_some_and(|d| j >= d) && !lecteur && !reseau;
            let mut par_user = false;
            if depuis_user.is_some_and(|d| j >= d) {
                positionnels += 1;
                par_user = positionnels >= 2;
            }
            *masque = par_use || par_user;
        }
        let (a, z) = interieur(v);
        if est_net(v.get(a..z).unwrap_or("")) {
            let suivant = texte(j + 1);
            if suivant.eq_ignore_ascii_case("use") && depuis_use.is_none() {
                depuis_use = Some(j + 2);
            } else if suivant.eq_ignore_ascii_case("user") && depuis_user.is_none() {
                (depuis_user, positionnels) = (Some(j + 2), 0);
            }
        }
    }
    net
}

fn masquer_mots(s: &str) -> String {
    let mut zones = Vec::new();
    zones_de_mots(s, 0, &Actifs::default(), 0, &mut zones);
    emettre(s, &reunir(zones))
}

/// Zones que `masquer_mots` remplace, décalées de `base` (début de `s` dans le texte lu), dans l'ordre du texte ; `herites` :
/// outils à secret actifs là où ce texte est cité (`Start-Process schtasks -ArgumentList '/p x'`, revue de #269)
fn zones_de_mots(s: &str, profondeur: u8, herites: &Actifs, base: usize, zones: &mut Vec<(usize, usize)>) {
    let mots = mots_de_commande(s);
    let texte = |k: usize| mots.get(k).and_then(|&(a, b)| s.get(a..b)).unwrap_or("");
    // Pour chaque mot : partie masquée (octets du mot, début et fin) ; outils à secret actifs pour un mot entre guillemets
    let mut masques: Vec<Option<(usize, usize)>> = vec![None; mots.len()];
    let sans_outil = Actifs::default();
    let mut contextes: Vec<Actifs> = vec![Actifs::clone(&sans_outil); mots.len()];
    // Deux états (revue de #269, D2 et D3). `actifs` : les outils qui portent un secret vus dans la commande ; le passage vers
    // l'un d'eux est permis sur n'importe quel mot (`start /b schtasks`, `call schtasks`, `psexec … -d schtasks`, « Processus
    // créé: schtasks ») et reste acquis jusqu'au séparateur suivant (verrou : au pire on masque trop). `outil` : l'outil
    // courant, qui ne passe à un outil sans secret qu'en tête de commande (premier mot, après un séparateur, après « : »,
    // après `cmd /c` ou `powershell -c`) ou comme commande d'un lanceur direct, jamais sur la valeur d'une option (`/tr
    // cmd.exe`). La commande d'un lanceur met fin à ses options : le lanceur quitte `actifs` (`sshpass -p x ssh -p 22`)
    let mut actifs = Actifs::clone(herites);
    let mut outil = String::new();
    let mut tete = true;
    let net = mots_de_net(s, &mots);
    for k in 0..mots.len() {
        // Mot de passe de `net use` / `net user` (`mots_de_net`) : posé au même moment qu'avant (au plus tard deux mots
        // après le `net`, avant tout autre masque de ce mot), pour que les masques suivants le remplacent comme avant
        if net.get(k + 2) == Some(&true) {
            if let Some(m) = masques.get_mut(k + 2) {
                *m = Some((0, texte(k + 2).len()));
            }
        }
        let brut = texte(k);
        // Mot sans parenthèses ni guillemets de tableau (`@('/p'` → `/p`) ; `a` : décalage de sa partie utile
        let (a, z) = interieur(brut);
        let t = brut.get(a..z).unwrap_or("");
        if separateur_de_commandes(brut) {
            actifs = Actifs::clone(&sans_outil);
            outil.clear();
            tete = true;
            continue;
        }
        let nom = nom_outil(t);
        let precedent = if k > 0 { texte(k - 1).get(interieur(texte(k - 1)).0..interieur(texte(k - 1)).1).unwrap_or("") } else { "" };
        let lancee = commande_lancee(&outil, brut, precedent);
        if lancee && actifs.iter().any(|a| a.nom == outil) {
            Actifs::make_mut(&mut actifs).retain(|a| a.nom != outil);
        }
        if let Some(connu) = outil_connu(&nom) {
            if !actifs.iter().any(|a| a.nom == nom) {
                Actifs::make_mut(&mut actifs).push(connu);
            }
            outil = nom;
            tete = false;
        } else if tete {
            // Affectation en tête (PGPASSWORD=x psql) : la commande suit
            if !(brut.contains('=') && !brut.starts_with('-') && !brut.starts_with('/')) {
                outil = nom;
                tete = false;
            }
        } else if lancee {
            outil = nom;
        }
        if tete_apres(&outil, t) {
            tete = true;
        }
        if brut.starts_with('"') || brut.starts_with('\'') {
            contextes[k] = Actifs::clone(&actifs);
        }
        match masque_du_mot(&actifs, t) {
            Some(Masque::Dans(o)) => masques[k] = Some((a + o, z)),
            Some(Masque::Suivant(separateur)) => {
                let brut_v = texte(k + 1);
                let (va, vz) = interieur(brut_v);
                let v = brut_v.get(va..vz).unwrap_or("");
                let depuis = match separateur {
                    None => Some(va),
                    Some(c) => v.find(c).filter(|i| i + 1 < v.len()).map(|i| va + i + 1),
                };
                if let (true, Some(o), Some(m)) = (valeur_litterale(brut_v) && !v.is_empty(), depuis, masques.get_mut(k + 1)) {
                    *m = Some((o, vz));
                }
            }
            None => {}
        }
        if t.trim_start_matches('(').eq_ignore_ascii_case("convertto-securestring") {
            let j = if texte(k + 1).eq_ignore_ascii_case("-string") { k + 2 } else { k + 1 };
            if valeur_litterale(texte(j)) && !texte(j).starts_with('-') {
                if let Some(m) = masques.get_mut(j) {
                    *m = Some((0, texte(j).len()));
                }
            }
        }
    }
    for (k, &(a, b)) in mots.iter().enumerate() {
        if let Some((o, z)) = masques.get(k).copied().flatten() {
            zones.push((base + a + o, base + a + z));
            continue;
        }
        if profondeur >= 3 {
            continue;
        }
        // Texte entre guillemets : lu comme une ligne (powershell -c "…"), trois niveaux au plus
        let t = s.get(a..b).unwrap_or("");
        let herites = contextes.get(k).unwrap_or(&sans_outil);
        if let Some(q) = t.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let ferme = t.len() > 1 && t.ends_with(q);
            let dedans = t.get(1..if ferme { t.len() - 1 } else { t.len() }).unwrap_or("");
            zones_de_mots(dedans, profondeur + 1, herites, base + a + 1, zones);
        } else if let Some(o) = guillemet_non_ferme(t) {
            // Guillemet ouvert au milieu du mot et jamais fermé (`--name="abc -Password x`) : son contenu, jusqu'à
            // la fin de la ligne, est relu comme une ligne (revue de #328, D1 et D3)
            zones_de_mots(t.get(o + 1..).unwrap_or(""), profondeur + 1, herites, base + a + o + 1, zones);
        }
    }
}

/// Mot de passe d'une adresse `schéma://compte:motdepasse@hôte` masqué ; pour http et https, le compte sans « : »
/// aussi (`https://jeton@hôte`, jeton d'accès d'un dépôt ; revue de #324, A324-1). Ailleurs (`ssh://git@hôte`), un
/// compte seul n'est pas un secret
fn masquer_urls(s: &str) -> String {
    let mut sortie = String::with_capacity(s.len());
    let mut reste = s;
    while let Some(i) = reste.find("://") {
        let (avant, apres) = (reste.get(..i + 3).unwrap_or(""), reste.get(i + 3..).unwrap_or(""));
        sortie.push_str(avant);
        let fin = apres.find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'').unwrap_or(apres.len());
        let autorite = apres.get(..fin).unwrap_or("");
        let compte = autorite.rfind('@').and_then(|at| autorite.get(..at).and_then(|u| u.find(':')).map(|c| (c, at)));
        let schema = avant.to_ascii_lowercase();
        let web = schema.ends_with("http://") || schema.ends_with("https://");
        match (compte, autorite.rfind('@')) {
            (Some((c, at)), _) if at > c + 1 => {
                sortie.push_str(autorite.get(..=c).unwrap_or(""));
                sortie.push_str(MASQUE);
                sortie.push_str(autorite.get(at..).unwrap_or(""));
            }
            (None, Some(at)) if web && at > 0 => {
                sortie.push_str(MASQUE);
                sortie.push_str(autorite.get(at..).unwrap_or(""));
            }
            _ => sortie.push_str(autorite),
        }
        reste = apres.get(fin..).unwrap_or("");
    }
    sortie.push_str(reste);
    sortie
}

/// HMAC-SHA256 (RFC 2104) sur le SHA-256 déjà utilisé par le service, sans dépendance ajoutée (pur, testé sur les
/// vecteurs de la RFC 4231 ; revue de #328, D2)
pub fn hmac_sha256(cle: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 64];
    if cle.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(cle));
    } else {
        k[..cle.len()].copy_from_slice(cle);
    }
    let mut interne = Sha256::new();
    interne.update(k.map(|b| b ^ 0x36));
    interne.update(message);
    let i = interne.finalize();
    let mut externe = Sha256::new();
    externe.update(k.map(|b| b ^ 0x5c));
    externe.update(&i);
    let mut o = [0u8; 32];
    o.copy_from_slice(&externe.finalize());
    o
}

/// Sortie d'un outil lancé par le service (stderr, stdout), telle qu'elle est journalisée ou rendue en erreur (pur, testé ;
/// revue de #324, A324-3) : secrets masqués sur le texte entier, puis coupée à `max` caractères (`usize::MAX` : entière)
pub fn sortie_publiee(octets: &[u8], max: usize) -> String {
    masquer_secrets(String::from_utf8_lossy(octets).trim()).chars().take(max).collect()
}

/// Message ramené à une seule ligne de journal (pur, testé)
pub fn ligne_de_journal(message: &str) -> String {
    message.chars().map(|c| if c.is_control() || c == '\u{2028}' || c == '\u{2029}' { ' ' } else { c }).collect()
}

/// `f` dans un fil, attendu `duree` au plus : au-delà, rend None et laisse le fil, qui peut rester bloqué. Lecture ou suppression
/// d'un élément qu'un compte standard peut verrouiller, sans délai maximal connu (audit de #103, S103-01)
pub fn avec_echeance<T: Send + 'static>(duree: std::time::Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (envoi, reception) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = envoi.send(f());
    });
    reception.recv_timeout(duree).ok()
}

/// Comme `avec_echeance`, un seul fil à la fois par `garde` : tant que le précédent reste bloqué, `f` n'est pas lancée et rend None.
/// Le nombre de fils abandonnés reste borné
pub fn avec_echeance_unique<T: Send + 'static>(garde: &'static std::sync::atomic::AtomicBool, duree: std::time::Duration,
                                               f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    use std::sync::atomic::Ordering;
    if garde.swap(true, Ordering::SeqCst) {
        return None;
    }
    avec_echeance(duree, move || {
        let r = f();
        garde.store(false, Ordering::SeqCst);
        r
    })
}

/// Taille au-delà de laquelle journal.txt tourne, et générations gardées : journal.1.txt (la plus récente) à journal.5.txt,
/// 12 Mo environ en tout (audit du 2026-11-23, A-8-3 : une seule génération, un bruit provoqué effaçait l'historique en
/// deux rotations) ; rotation empêchée par un fichier tenu ouvert : sept fichiers (une génération en attente, journal.0.txt,
/// et journal.txt compris) de `PLAFOND_JOURNAL` au plus, 28 Mo, sauf fichier déjà plus gros (écrit par une version d'avant
/// le plafond), qui garde sa taille jusqu'à ce que la rotation le remplace
pub const TAILLE_JOURNAL: u64 = 2 * 1024 * 1024;
pub const GENERATIONS_JOURNAL: usize = 5;
/// Plafond de journal.txt quand sa rotation échoue (fichier tenu ouvert sans partage de suppression par un compte lecteur ;
/// audit du 2026-11-29, D-7) : au-delà, les lignes ne sont plus écrites, elles sont comptées (SAN-013)
pub const PLAFOND_JOURNAL: u64 = 2 * TAILLE_JOURNAL;

/// Rotation due (pure, testée)
pub fn rotation_due(taille: u64) -> bool {
    taille > TAILLE_JOURNAL
}

/// Heure en tête d'une ligne de journal (« AAAA-MM-JJ HH:MM:SS »), si elle y est
fn heure_de_ligne(l: &str) -> Option<&str> {
    let h = l.get(..19)?;
    h.bytes().enumerate().all(|(i, b)| match i { 4 | 7 => b == b'-', 10 => b == b' ', 13 | 16 => b == b':', _ => b.is_ascii_digit() }).then_some(h)
}

/// Heures de la première et de la dernière ligne d'un journal, lues au début et à la fin du fichier (jamais les 2 Mo) ;
/// « inconnu » si elles ne s'y lisent pas
fn bornes_journal(f: &Path) -> (String, String) {
    use std::io::{Read, Seek, SeekFrom};
    let mut debut = None;
    let mut fin = None;
    if let Ok(mut fichier) = fs::File::open(f) {
        let mut tete = [0u8; 64];
        let n = fichier.read(&mut tete).unwrap_or(0);
        debut = heure_de_ligne(&String::from_utf8_lossy(tete.get(..n).unwrap_or(&[]))).map(String::from);
        let taille = fichier.metadata().map(|m| m.len()).unwrap_or(0);
        let mut queue = Vec::new();
        if fichier.seek(SeekFrom::Start(taille.saturating_sub(1024))).is_ok() && fichier.take(1024).read_to_end(&mut queue).is_ok() {
            fin = String::from_utf8_lossy(&queue).lines().rev().find_map(|l| heure_de_ligne(l).map(String::from));
        }
    }
    (debut.unwrap_or_else(|| "inconnu".into()), fin.unwrap_or_else(|| "inconnu".into()))
}

/// Fait tourner journal.txt du dossier `d` : journal.txt → journal.0 (attente), journal.4 → journal.5 (l'ancien journal.5 est
/// remplacé), …, journal.0 → journal.1 ; rend la ligne qui dit l'intervalle couvert par journal.1, écrite en tête du nouveau
/// journal ; None sans journal.txt ou si un renommage échoue (testé). Audit du 2026-11-29, D-7 : journal.txt est déplacé
/// d'abord, et le décalage s'arrête au premier refus, donc aucune génération n'est remplacée par une plus récente qui ne
/// peut pas suivre (fichier tenu ouvert par un compte lecteur) ; journal.0, s'il reste, est repris à l'appel suivant, avant
/// journal.txt. Un renommage dans le même dossier garde les droits du fichier, hérités du dossier de données (lecteurs
/// compris) ; la désinstallation efface tout le contenu du dossier
pub fn tourner_journal(d: &Path) -> Option<String> {
    let f = d.join("journal.txt");
    fs::metadata(&f).ok()?;
    let generation = |g: usize| d.join(format!("journal.{g}.txt"));
    // Seule l'absence constatée permet de prendre la place d'une génération en attente
    let absent = |p: &Path| matches!(fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if absent(&generation(0)) {
        fs::rename(&f, generation(0)).ok()?;
    }
    let (debut, fin) = bornes_journal(&generation(0));
    // Décalage jusqu'à la première place libre seulement (laissée par un décalage interrompu), sinon jusqu'à la dernière, qui
    // est remplacée : répété, un décalage interrompu ne pousse pas d'autre génération dehors
    let place = (1..=GENERATIONS_JOURNAL).find(|&g| absent(&generation(g))).unwrap_or(GENERATIONS_JOURNAL);
    for g in (0..place).rev() {
        fs::rename(generation(g), generation(g + 1)).ok()?;
    }
    Some(format!("journal : rotation au-delà de {} Mo ; la génération passée alors en journal.1.txt couvre {debut} à {fin} ; générations gardées : journal.1 à journal.{GENERATIONS_JOURNAL}",
        TAILLE_JOURNAL / (1024 * 1024)))
}

/// Ce que `journal` garde d'une ligne à l'autre, sous son verrou : lignes non écrites depuis la dernière ligne écrite, lignes
/// de rotation pas encore écrites, et dernière écriture en échec, peut-être coupée (la suivante commence par une fin de ligne)
#[derive(Default)]
pub(crate) struct EtatJournal {
    pub(crate) non_ecrites: u64,
    pub(crate) rotations: Vec<String>,
    pub(crate) coupee: bool,
    /// Fin des derniers essais d'ouverture (gardée après une écriture réussie)
    pub(crate) dernier_essai: Option<std::time::Instant>,
}

/// Essais d'ouverture de journal.txt après une violation de partage, et pause entre eux : une lecture passagère (export,
/// sauvegarde, antivirus) ne doit pas perdre de ligne. Seulement pour la première ligne d'un épisode (un verrou qui dure ne
/// ralentit pas les suivantes), et pas moins de `REPOS_ESSAIS` après les essais précédents (verrou clignotant, posé et
/// relâché en boucle : audit de F2, F2-12)
const ESSAIS_JOURNAL: u32 = 2;
const PAUSE_JOURNAL: std::time::Duration = std::time::Duration::from_millis(15);
const REPOS_ESSAIS: std::time::Duration = std::time::Duration::from_secs(1);

/// `ouvrir`, puis `essais` essais de plus après une pause tant que l'erreur est une violation de partage (32) ; toute autre
/// erreur est rendue aussitôt (testé)
pub(crate) fn ouvrir_avec_essais<T>(essais: u32, pause: std::time::Duration, mut ouvrir: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..essais {
        match ouvrir() {
            Err(e) if e.raw_os_error() == Some(32) => std::thread::sleep(pause),
            r => return r,
        }
    }
    ouvrir()
}

/// Écrit une ligne dans journal.txt du dossier `d`, rotation comprise (essayée sous Windows par les tests)
pub(crate) fn ecrire_ligne(d: &Path, ligne: &str, etat: &mut EtatJournal) -> Result<(), String> {
    let f = d.join("journal.txt");
    let taille = || fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
    // Rotation : au-delà de 2 Mo, sur 5 générations (un bruit provoqué n'efface pas tout). Deux tours au plus : le premier
    // peut n'avoir terminé qu'une rotation en attente, journal.txt étant lui-même au plafond
    for _ in 0..2 {
        if !rotation_due(taille()) {
            break;
        }
        let Some(r) = tourner_journal(d) else { break };
        etat.rotations.push(r);
    }
    let octets = taille();
    if octets == 0 {
        etat.coupee = false;
    }
    ecrire_texte(ligne, etat, octets, || fs::OpenOptions::new().create(true).append(true).open(&f))
}

/// Écrit une ligne dans le journal de `taille` octets ouvert par `ouvrir` (testé avec un écrivain fourni). Échec (fichier tenu
/// ouvert sans partage d'écriture, plafond atteint, disque plein) : la raison est rendue et la ligne comptée ; l'écriture
/// suivante qui réussit dit d'abord combien de lignes manquent à cet endroit (audit du 2026-11-29, D-22)
pub(crate) fn ecrire_texte<W: Write>(ligne: &str, etat: &mut EtatJournal, taille: u64, mut ouvrir: impl FnMut() -> std::io::Result<W>) -> Result<(), String> {
    let heure = maintenant();
    let mut texte = String::new();
    if etat.coupee {
        texte.push_str("\r\n");
    }
    for r in &etat.rotations {
        texte.push_str(&format!("{heure}  {r}\r\n"));
    }
    if etat.non_ecrites > 0 {
        texte.push_str(&format!("{heure}  journal : {} ligne(s) non écrite(s) ici (fichier tenu ouvert, plafond ou disque plein) : texte perdu\r\n",
            etat.non_ecrites));
    }
    texte.push_str(&format!("{heure}  {ligne}\r\n"));
    let repos = etat.dernier_essai.is_some_and(|d| std::time::Instant::now().saturating_duration_since(d) < REPOS_ESSAIS);
    let essais = if etat.non_ecrites == 0 && !repos { ESSAIS_JOURNAL } else { 0 };
    let mut ouvertures = 0u32;
    let ecrit = if taille.saturating_add(texte.len() as u64) > PLAFOND_JOURNAL {
        Err(std::io::Error::other(format!("plafond de {} Mo atteint, rotation impossible", PLAFOND_JOURNAL / (1024 * 1024))))
    } else {
        ouvrir_avec_essais(essais, PAUSE_JOURNAL, || {
            ouvertures += 1;
            ouvrir()
        }).and_then(|mut h| {
            let r = h.write_all(texte.as_bytes());
            etat.coupee |= r.is_err();
            r
        })
    };
    if ouvertures > 1 {
        etat.dernier_essai = Some(std::time::Instant::now());
    }
    match ecrit {
        Ok(()) => {
            *etat = EtatJournal { dernier_essai: etat.dernier_essai, ..Default::default() };
            Ok(())
        }
        Err(e) => {
            etat.non_ecrites = etat.non_ecrites.saturating_add(1);
            Err(e.to_string())
        }
    }
}

/// Lignes non écrites dans journal.txt depuis le démarrage, lues par le fil « sante » (SAN-013, D-22)
static LIGNES_NON_ECRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn lignes_non_ecrites() -> u64 {
    LIGNES_NON_ECRITES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Au plus un événement par minute pour les lignes non écrites
pub(crate) const DELAI_EVENEMENT_PERTE: std::time::Duration = std::time::Duration::from_secs(60);

/// Événement à écrire au journal Application pour `total` lignes non écrites depuis le démarrage (pur, testé ; D-22) : le compte
/// cumulé et la raison de la dernière, jamais le texte d'une ligne (ce journal est lisible par tout compte interactif) ;
/// None tant qu'un événement date de moins d'une minute. Un indice, jamais une preuve : tout compte peut écrire au journal
/// Application sous la même source
pub(crate) fn evenement_de_perte(dernier: &mut Option<std::time::Instant>, total: u64, raison: &str, t: std::time::Instant) -> Option<String> {
    if dernier.is_some_and(|d| t.saturating_duration_since(d) < DELAI_EVENEMENT_PERTE) {
        return None;
    }
    *dernier = Some(t);
    Some(format!("journal.txt : {total} ligne(s) non écrite(s) depuis le démarrage, dernière raison : {}", ligne_de_journal(raison)))
}

pub fn journal(message: &str) {
    // Une ligne par message : caractères de contrôle et séparateurs de ligne Unicode remplacés par une espace (noms
    // DNS, NBNS, UPnP, lignes de commande venus du poste ou du réseau ajoutaient de fausses lignes horodatées,
    // audit AUD4-05)
    let propre = ligne_de_journal(message);
    // Racine du dossier de données non vérifiée (C-1) : rien n'est écrit dessous, la ligne va au journal d'événements de
    // Windows (journal Application, source « deR4Tizer », sans enregistrement de source)
    if !racine_sure() {
        crate::natif::journal_evenements(&propre, false);
        return;
    }
    let mut evenement = None;
    {
        // Un seul écrivain à la fois : deux fils ne font jamais tourner le journal deux fois de suite
        static ETAT: Mutex<EtatJournal> = Mutex::new(EtatJournal { non_ecrites: 0, rotations: Vec::new(), coupee: false, dernier_essai: None });
        let mut etat = ETAT.lock().unwrap_or_else(|e| e.into_inner());
        // Ligne non écrite (D-22) : comptée, et en service dite au journal d'événements de Windows, sans son texte
        if let Err(raison) = ecrire_ligne(dossier(), &propre, &mut etat) {
            let total = LIGNES_NON_ECRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if crate::natif::est_systeme() {
                static DERNIER: Mutex<Option<std::time::Instant>> = Mutex::new(None);
                let mut dernier = DERNIER.lock().unwrap_or_else(|e| e.into_inner());
                evenement = evenement_de_perte(&mut dernier, total, &raison, std::time::Instant::now());
            }
        }
    }
    // Verrous relâchés : un journal Application lent ne retient pas les autres fils
    if let Some(texte) = evenement {
        crate::natif::journal_evenements(&texte, false);
    }
}

/// Table de déduplication (clé → dernière fois) bornée : entrées plus anciennes que `age` retirées, puis, au-delà de
/// `max`, les plus anciennes (audit AUD4-02, AUD4-03 : des sources usurpées faisaient grossir ces tables sans fin)
pub fn purger_anciens<K: std::hash::Hash + Eq + Clone>(m: &mut HashMap<K, std::time::Instant>, age: std::time::Duration, max: usize) {
    m.retain(|_, t| t.elapsed() < age);
    if m.len() > max {
        let mut v: Vec<(K, std::time::Instant)> = m.iter().map(|(k, t)| (k.clone(), *t)).collect();
        v.sort_by_key(|x| x.1);
        for (k, _) in v.into_iter().take(m.len() - max) {
            m.remove(&k);
        }
    }
}

pub fn nouvel_id() -> String {
    // Identifiant unique suffisant pour distinguer les alertes (pas de dépendance à une bibliothèque UUID)
    use std::sync::atomic::{AtomicU64, Ordering};
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
    format!("{:016x}-{:08x}-{:04x}", filetime(SystemTime::now()), std::process::id(), n & 0xFFFF)
}
