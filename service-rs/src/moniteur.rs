//! Cœur du service : relève les connexions toutes les 3 s, évalue chaque flux, lève les alertes,
//! fait tourner les modules (vie privée, persistance, origine des processus) et applique les commandes.

use crate::baseline;
use crate::blocage;
use crate::chaines::{Arbre, Chaine};
use crate::collectes::{self, Collecte};
use crate::reponse;
use crate::persistance;
use crate::{hygiene, mitre, parefeu};
use crate::defender::{self, EtatDefender};
use crate::commun::{self, Alerte, Blocage, Commande, Config, Etat, FluxInfo, Reponse};
use crate::evenements;
use crate::mesure;
use crate::menaces::Menaces;
use crate::execution;
use crate::politique::{self, Action, Autorisation, Contexte, Decision, Declencheur, Genre, Passage, SourceAuto};
use crate::natif::{self, Connexion};
use crate::persistance::Persistance;
use crate::processus::{self, Processus};
use crate::surveillances::Surveillances;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

const JOURNAL_DNS: &str = "Microsoft-Windows-DNS-Client/Operational";
const NAVIGATEURS_DOH: &[&str] = &["chrome", "brave", "firefox", "msedge", "opera", "vivaldi"];
const PORTS_COURANTS: &[u16] = &[80, 443, 53, 853, 123, 993, 995, 465, 587, 22, 1119, 5222, 8080, 8443];

pub fn est_locale(ip: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|::1$|::$|fe80:|f[cd][0-9a-f]{2}:)").unwrap())
        .is_match(ip)
}

fn dossier_suspect(chemin: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\\(Temp|Downloads|Téléchargements)\\|\\Users\\Public\\").unwrap()).is_match(chemin)
}

fn dossier_microsoft(chemin: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^[A-Z]:\\Program Files( \(x86\))?\\(Windows [^\\]+|Common Files\\microsoft shared)\\").unwrap()).is_match(chemin)
}

/// État partagé entre le fil de surveillance, le fil DNS et le canal de commandes
pub struct Partage {
    pub dns: Mutex<HashMap<String, String>>,
    /// Alertes produites hors du fil de surveillance (DNS, Defender, baseline…)
    pub alertes_externes: Arc<Mutex<Vec<Alerte>>>,
    /// Adresses à bloquer demandées par l'IPS : (IP, raison)
    pub blocages_ips: Arc<Mutex<Vec<(String, String)>>>,
    pub menaces: RwLock<Menaces>,
    /// Filtrage par nom de domaine (phase 7, PR 7.2) : listes chargées, protection, autorisations ; consulté par le
    /// résolveur local à partir de 7.3, aucun effet réseau avant
    pub filtrage: RwLock<crate::filtrage::Filtrage>,
    /// Catégories actives lues par le résolveur à chaque requête (changées par filtrageCategories sans relancer, PR 7.5a)
    pub categories_filtrage: RwLock<Vec<crate::filtrage::Categorie>>,
    /// Compteurs et derniers noms bloqués (jamais les noms relayés)
    pub stats_filtrage: Mutex<crate::filtrage::StatsFiltrage>,
    pub defender: Mutex<EtatDefender>,
    pub baseline_occupee: AtomicBool,
    /// Une commande baseline est arrivée de l'interface depuis le démarrage : l'application automatique du profil
    /// « journalisation » ne passe plus par-dessus (audit de #216, S216-03)
    pub baseline_commande_recue: AtomicBool,
    pub arret: AtomicBool,
    /// Alertes du relevé des démarrages automatiques (fil « persistance »), traitées comme avant, sans clé de
    /// déduplication
    pub alertes_persistance: Mutex<Vec<Alerte>>,
    /// Nombre d'entrées de démarrage relevées (affichage console)
    pub entrees_persistance: AtomicUsize,
    /// Relevé des démarrages en cours : l'arrêt l'attend avant de vider la file (sinon une alerte déjà retirée de la
    /// référence demarrage.json serait perdue pour toujours : relecture de #61)
    pub persistance_en_cours: AtomicBool,
    /// Adresses IPv4 des connexions signalées au dernier relevé (`ips_signalees`), lues par trafic.rs pour publier leurs
    /// pays dans trafic.json (T-19, lecture seulement)
    pub ips_signalees: Mutex<Vec<std::net::Ipv4Addr>>,
}

/// Alertes de persistance encore en file, après la fin du relevé en cours (attendue au plus `attente`) : appelé à
/// l'arrêt du service, qui les enregistre avant de s'arrêter
pub fn vider_persistance(en_cours: &AtomicBool, file: &Mutex<Vec<Alerte>>, attente: Duration) -> Vec<Alerte> {
    let fin = Instant::now() + attente;
    while en_cours.load(Ordering::SeqCst) && Instant::now() < fin {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::mem::take(&mut *file.lock().unwrap())
}

/// Toutes les files d'alertes à l'arrêt : celle de la persistance (relevé en cours attendu, `vider_persistance`), puis
/// les autres (alertes externes des fils, détections de processus), prises après cette attente pour reprendre aussi ce
/// qu'elles ont reçu pendant. Rend (alertes sans clé de déduplication, alertes avec clé), comme le cycle les traite
pub fn vider_a_l_arret(en_cours: &AtomicBool, persistance: &Mutex<Vec<Alerte>>, autres: &[&Mutex<Vec<Alerte>>], attente: Duration) -> (Vec<Alerte>, Vec<Alerte>) {
    let sans_cle = vider_persistance(en_cours, persistance, attente);
    let avec_cle = autres.iter().flat_map(|f| std::mem::take(&mut *f.lock().unwrap())).collect();
    (sans_cle, avec_cle)
}

/// Attente avant de retenter une écriture d'alertes.json qui n'a pas abouti, sans alerte neuve (un essai en échec peut
/// durer au moins 250 ms, sous le verrou du moniteur)
const CADENCE_ALERTES: Duration = Duration::from_secs(30);

/// Décision pure (S-02) : alertes.json à écrire à ce cycle ? Alerte neuve : aussitôt ; écriture précédente qui n'a pas
/// abouti : de nouveau après CADENCE_ALERTES
pub fn essai_alertes_du(modifiees: bool, a_ecrire: bool, depuis_essai: Duration) -> bool {
    modifiees || (a_ecrire && depuis_essai >= CADENCE_ALERTES)
}

/// Décision pure (B-3) : reprise (suivi pas encore lu ou mis de côté) ou écriture (précédente en échec) du suivi des incidents
/// à tenter à ce cycle, sans alerte neuve, pas plus souvent que CADENCE_ALERTES ?
pub fn essai_suivi_du(permise: bool, modifie: bool, depuis_essai: Duration) -> bool {
    (!permise || modifie) && depuis_essai >= CADENCE_ALERTES
}

pub struct Moniteur {
    partage: Arc<Partage>,
    console: bool,
    demarrage: String,
    config: Config,
    signatures: HashMap<String, String>,
    premieres_vues: HashMap<String, String>,
    preexistants: HashSet<String>,
    dernieres_alertes: HashMap<String, Instant>,
    executables_vus: HashSet<String>,
    apprentissage: bool,
    alertes: Vec<Alerte>,
    /// Dernière écriture d'alertes.json retenue ou en échec : retentée (S-02)
    alertes_a_ecrire: bool,
    dernier_essai_alertes: Instant,
    /// Alertes ajoutées depuis le dernier essai d'écriture d'alertes.json : comptées en mémoire seulement s'il n'aboutit pas (R-4)
    ajoutees_depuis_essai: u64,
    /// Suivi des incidents (phase 4, PR 4.2), écrit avec alertes.json ; jamais réécrit s'il était illisible au démarrage
    suivis: Vec<crate::incidents::IncidentSuivi>,
    suivi_modifie: bool,
    suivi_ecriture_permise: bool,
    /// Dernier essai de relecture d'un suivi dont l'écriture n'est pas permise
    dernier_essai_suivi: Instant,
    /// Dernière ligne au SIEM pour une action retenue, par cible et par motif (phase 6, PR 6.2)
    retenues_siem: HashMap<String, u64>,
    /// Alertes non suivies faute de place (500 incidents non clos) depuis le démarrage (SAN-012, PR 4.4)
    pub non_suivies: u64,
    blocages: Vec<Blocage>,
    dernieres_connexions: Vec<Connexion>,
    empreinte_hosts: String,
    expiration: Instant,
    derniere_signature_etat: String,
    dernier_etat_ecrit: Instant,
    derniere_sauvegarde_dns: Instant,
    /// Dernière publication de filtrage-etat.json (heure, contenu sans l'heure)
    dernier_etat_filtrage: (Instant, crate::filtrage::EtatFiltrage),
    premier_passage: bool,
    numero_passage: u64,
    surveillances: Surveillances,
    processus: Processus,
    notre_dossier: String,
    arbre: Arbre,
    chaines: Vec<Chaine>,
    origines: HashMap<String, Option<reponse::Origine>>,
    leurres: Vec<hygiene::Leurre>,
    /// Dernière pose des leurres (None en console : jamais posés) ; reprise régulière pour les utilisateurs qui
    /// ouvrent une session après le démarrage du service (création sous leur identité seulement)
    pose_leurres: Option<Instant>,
    /// Pour repérer les « balises » : ports locaux déjà vus et instants des nouvelles connexions, par flux
    balises: HashMap<(u32, String, u16), (HashSet<u16>, Vec<Instant>)>,
    journal_parefeu: parefeu::LecteurJournal,
    /// Plage dynamique UDP du poste, lue au démarrage (exposition à Internet)
    udp_dynamique: (u16, u16),
    adresses_publiques: Vec<String>,
    exposition: parefeu::Exposition,
}

impl Moniteur {
    pub fn demarrer(console: bool) -> (Arc<Mutex<Moniteur>>, Arc<Partage>) {
        let _ = crate::commun::creer_dossiers(commun::dossier().join("sauvegardes"));
        let partage = Arc::new(Partage {
            dns: Mutex::new(commun::lire_carte("dns.json").unwrap_or_default()),
            alertes_externes: Arc::new(Mutex::new(Vec::new())),
            blocages_ips: Arc::new(Mutex::new(Vec::new())),
            menaces: RwLock::new(Menaces::charger(&HashMap::new())),
            filtrage: RwLock::new(Default::default()),
            categories_filtrage: RwLock::new(Vec::new()),
            stats_filtrage: Mutex::new(Default::default()),
            defender: Mutex::new(EtatDefender::default()),
            baseline_occupee: AtomicBool::new(false),
            baseline_commande_recue: AtomicBool::new(false),
            arret: AtomicBool::new(false),
            alertes_persistance: Mutex::new(Vec::new()),
            entrees_persistance: AtomicUsize::new(0),
            persistance_en_cours: AtomicBool::new(false),
            ips_signalees: Mutex::new(Vec::new()),
        });
        crate::siem::demarrer(partage.alertes_externes.clone(), !console);
        if !console {
            crate::protection::demarrer(partage.alertes_externes.clone());
            std::thread::spawn(baseline::forcer_tailles);
            crate::maj::demarrer();
        }
        defender::surveiller(partage.alertes_externes.clone());
        {
            // Changements de règles du pare-feu, avec le signataire du programme auteur
            let cache = Mutex::new(HashMap::new());
            let notre = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_string_lossy().to_lowercase())).unwrap_or_default();
            parefeu::surveiller_regles(partage.alertes_externes.clone(), move |c| signataire_cache(&mut cache.lock().unwrap(), &notre, c));
        }
        if !console {
            // Pose d'audit (SACL) : réservée au service, qui tourne en SYSTEM
            crate::vol_donnees::surveiller(partage.alertes_externes.clone());
        } else {
            collectes::desactivee(Collecte::AuditDonnees, "mode console : audit des données non posé");
        }
        let exes: Option<Vec<String>> = commun::lire("executables.json");
        let processus = Processus::nouveau();
        let notre_dossier = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_lowercase()))
            .unwrap_or_default();

        let journal_dns_actif = demarrer_dns(&partage);
        {
            let p = partage.clone();
            processus.demarrer(!console, move |nom, resultats| traiter_dns(&p, nom, resultats));
        }

        let (suivis, suivi_ecriture_permise) = crate::incidents::lire_suivi().unwrap_or_default();
        let m = Moniteur {
            partage: partage.clone(),
            console,
            demarrage: commun::maintenant(),
            config: charger_config(),
            signatures: HashMap::new(),
            premieres_vues: HashMap::new(),
            preexistants: HashSet::new(),
            dernieres_alertes: HashMap::new(),
            apprentissage: exes.is_none(),
            executables_vus: exes.unwrap_or_default().into_iter().map(|e| e.to_lowercase()).collect(),
            alertes: commun::lire_alertes(),
            // Après lire_alertes : historique pas lu, relu ou mis de côté sans attendre une alerte neuve (R-1)
            alertes_a_ecrire: commun::alertes_en_attente(),
            dernier_essai_alertes: Instant::now(),
            ajoutees_depuis_essai: 0,
            suivis,
            suivi_modifie: false,
            suivi_ecriture_permise,
            dernier_essai_suivi: Instant::now(),
            retenues_siem: HashMap::new(),
            non_suivies: 0,
            blocages: commun::lire("blocages.json").unwrap_or_default(),
            dernieres_connexions: Vec::new(),
            empreinte_hosts: blocage::empreinte_hosts(),
            expiration: Instant::now(),
            derniere_signature_etat: String::new(),
            dernier_etat_ecrit: Instant::now().checked_sub(Duration::from_secs(60)).unwrap_or_else(Instant::now),
            derniere_sauvegarde_dns: Instant::now(),
            dernier_etat_filtrage: (Instant::now().checked_sub(Duration::from_secs(3600)).unwrap_or_else(Instant::now), Default::default()),
            premier_passage: true,
            numero_passage: 0,
            arbre: Arbre::default(),
            chaines: Vec::new(),
            origines: HashMap::new(),
            // Les leurres ne sont posés que par le service (pas lors d'un test en console)
            leurres: if console {
                collectes::desactivee(Collecte::Leurres, "mode console : leurres non posés");
                Vec::new()
            } else {
                hygiene::poser_leurres()
            },
            pose_leurres: if console { None } else { Some(Instant::now()) },
            balises: HashMap::new(),
            journal_parefeu: parefeu::LecteurJournal::nouveau(),
            udp_dynamique: parefeu::plage_dynamique_udp(),
            adresses_publiques: parefeu::adresses_publiques(),
            exposition: parefeu::Exposition::default(),
            surveillances: Surveillances::nouvelles(),
            processus,
            notre_dossier,
        };
        {
            let infos = &partage.menaces.read().unwrap().infos;
            commun::journal(&format!(
                "démarrage v{} (Rust ; journal DNS {}, processus : {}, {} IP et {} domaines malveillants connus)",
                commun::VERSION,
                if journal_dns_actif { "actif" } else { "inactif" },
                m.processus.source_publiee(),
                infos.total_ip,
                infos.total_domaines
            ));
        }
        crate::export::demarrer(&m.config.syslog);
        crate::notifications::demarrer(&m.config.notifications);
        if !console {
            // Filtrage activé (PR 7.4) : résolveur relancé, puis cartes réglées seulement s'il tient le port ; sinon cartes
            // rendues (contrôle au démarrage, préalable de l'audit de #161). Sonde de l'amont toutes les 5 minutes
            reprendre_filtrage(&partage, &m.config);
            demarrer_sonde_filtrage(&partage);
            // Capture des paquets : trafic, NDR local, DPI, IDS/IPS
            // Trafic, DPI et IDS sur l'interface de la route par défaut (le tunnel, avec un VPN) ;
            // NDR sur la carte du réseau local
            let analyseurs: Vec<Box<dyn crate::capture::Analyseur>> = vec![
                Box::new(crate::trafic::Trafic::nouveau(partage.clone())),
                Box::new(crate::dpi::Dpi::nouveau(partage.clone())),
                Box::new(crate::ids::Ids::nouveau(partage.alertes_externes.clone(), partage.blocages_ips.clone())),
            ];
            let p = partage.clone();
            crate::capture::demarrer("trafic", Collecte::CaptureTrafic, analyseurs, crate::capture::adresse_locale, move || p.arret.load(std::sync::atomic::Ordering::Relaxed));
            let ndr = crate::ndr::demarrer(partage.alertes_externes.clone());
            let p = partage.clone();
            crate::capture::demarrer("réseau local", Collecte::CaptureReseauLocal, vec![Box::new(ndr)], crate::ndr::adresse_lan, move || p.arret.load(std::sync::atomic::Ordering::Relaxed));
        } else {
            for c in [Collecte::CaptureTrafic, Collecte::CaptureReseauLocal] {
                collectes::desactivee(c, "mode console : capture des paquets non lancée");
            }
        }
        if !console {
            crate::api::demarrer(&m.config.api);
        }
        let mut m = m;
        let telemetrie: Vec<String> = m.blocages.iter().filter(|b| b.type_ == "hosts" && b.raison == "télémétrie").map(|b| b.cible.clone()).collect();
        if !telemetrie.is_empty() {
            m.blocages.retain(|b| !(b.type_ == "hosts" && b.raison == "télémétrie"));
            let domaines: Vec<String> = m.blocages.iter().filter(|b| b.type_ == "hosts").map(|b| b.cible.clone()).collect();
            if blocage::ecrire_bloc_hosts(&domaines).is_ok() {
                m.empreinte_hosts = blocage::empreinte_hosts();
                let _ = commun::ecrire("blocages.json", &m.blocages);
                commun::journal(&format!("blocage de la télémétrie retiré du fichier hosts ({} domaine(s))", telemetrie.len()));
            }
        }
        let m = Arc::new(Mutex::new(m));

        // Surveillance toutes les 3 s
        {
            let (m, p) = (m.clone(), partage.clone());
            std::thread::Builder::new().name("surveillance".into()).spawn(move || {
                let mut cycles = 0u64;
                while !p.arret.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    let mut g = m.lock().unwrap();
                    let t = mesure::noter("verrou.attente.surveillance", t);
                    g.passage();
                    drop(g);
                    mesure::noter("verrou.tenu.surveillance (cycle complet)", t);
                    cycles += 1;
                    if cycles.is_multiple_of(200) {
                        mesure::ecrire();
                    }
                    std::thread::sleep(Duration::from_secs(3));
                }
            }).unwrap();
        }
        // Démarrages automatiques toutes les minutes, dans leur propre fil (phase 1, mesure du cycle) : ce relevé, avec la
        // vérification de signature de chaque cible, tenait le verrou du Moniteur jusqu'à 6,3 s une fois par minute
        // (surveillance aveugle et commandes de l'interface en attente pendant ce temps). Le verrou n'est plus pris que par
        // le cycle, qui reprend les alertes produites ici
        {
            let p = partage.clone();
            // Arrière-plan (A-8-1) : relevé lourd (signatures), sans urgence
            std::thread::Builder::new().name("persistance".into()).spawn(move || {
                natif::fil_priorite(natif::Priorite::Arriere);
                let mut persistance = Persistance::nouvelle();
                let mut cache = HashMap::new();
                let notre = std::env::current_exe().ok().and_then(|x| x.parent().map(|d| d.to_string_lossy().to_lowercase())).unwrap_or_default();
                loop {
                    // « En cours » posé AVANT de regarder l'arrêt : l'arrêt, qui pose l'arrêt puis attend la fin du relevé,
                    // ne peut pas manquer un relevé commencé (ordre séquentiel des deux drapeaux)
                    p.persistance_en_cours.store(true, Ordering::SeqCst);
                    if p.arret.load(Ordering::SeqCst) {
                        p.persistance_en_cours.store(false, Ordering::SeqCst);
                        return;
                    }
                    let t = Instant::now();
                    let alertes = persistance.verifier(&mut |c| signataire_cache_releve(&mut cache, &notre, c));
                    p.entrees_persistance.store(persistance.entrees.len(), Ordering::Relaxed);
                    // Clé des empreintes neuve, en mémoire ou absente : dite dans la santé de la collecte (revue de #328, E1)
                    let (cle_degradee, detail_cle) = persistance::sante_cle(persistance::cle_empreintes().etat);
                    // Un relevé sans aucune entrée (aucun Windows n'en a zéro : services, pilotes) est une lecture impossible
                    if persistance.entrees.is_empty() {
                        collectes::echec(Collecte::Persistance, "relevé des démarrages automatiques vide");
                    } else if persistance.bloque_depuis_longtemps() {
                        collectes::echec(Collecte::Persistance, "relevé des tâches bloqué depuis plus de 30 min");
                    } else if persistance.incomplet {
                        collectes::partielle(Collecte::Persistance, "relevé des tâches incomplet : bornes atteintes ou délai dépassé");
                    } else if cle_degradee {
                        collectes::partielle(Collecte::Persistance, detail_cle);
                    } else {
                        collectes::succes(Collecte::Persistance);
                    }
                    collectes::detail(Collecte::Persistance, detail_cle);
                    p.alertes_persistance.lock().unwrap().extend(alertes);
                    p.persistance_en_cours.store(false, Ordering::SeqCst);
                    mesure::noter("controles.persistance (fil dédié, toutes les minutes)", t);
                    for _ in 0..60 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Contrôles toutes les 10 minutes : état de Defender et conformité de la baseline
        {
            let p = partage.clone();
            // Arrière-plan (A-8-1) : Defender, baseline, extensions et pilotes, toutes les 10 min
            std::thread::Builder::new().name("contrôles".into()).spawn(move || {
                natif::fil_priorite(natif::Priorite::Arriere);
                let _com = wmi::COMLibrary::without_security();
                let mut baseline_avant: Option<baseline::EtatBaseline> = None;
                let mut premier = true;
                // Première publication de l'état de Defender faite (même si WMI n'a jamais répondu) : plus d'attente
                let mut defender_publie = false;
                let mut tour_pilotes = 0u32;
                let mut pilotes_signales = HashSet::new();
                while !p.arret.load(Ordering::Relaxed) {
                    // Étape « Defender » : lecture WMI comprise (et ses relectures au démarrage du PC)
                    let t = Instant::now();
                    let mut etat = defender::etat();
                    // Démarrage du PC : Defender répond « Not running » quelques minutes ; relu toutes les 30 s
                    // (10 min au plus) avant le premier état publié, pour ne pas l'afficher désactivé à tort
                    // (une seule fois : si WMI ne répond jamais, l'attente ne revient pas à chaque relevé ; arrêt du service
                    // vu chaque seconde pendant l'attente)
                    let mut essais = 0;
                    while defender::relire_avant_publication(&etat, defender_publie) && essais < 20 && !p.arret.load(Ordering::Relaxed) {
                        for _ in 0..30 {
                            if p.arret.load(Ordering::Relaxed) {
                                break;
                            }
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        etat = defender::etat();
                        essais += 1;
                    }
                    defender_publie = true;
                    let ecarts = defender::ecarts(&p.defender.lock().unwrap(), &etat);
                    p.alertes_externes.lock().unwrap().extend(ecarts);
                    if etat.disponible {
                        collectes::succes(Collecte::EtatDefender);
                    } else {
                        collectes::echec(Collecte::EtatDefender, "état de Defender illisible (WMI)");
                    }
                    *p.defender.lock().unwrap() = etat;

                    // Extensions de navigateur toutes les 10 min ; pilotes vulnérables une fois par jour
                    let t = mesure::noter("controles.defender", t);
                    let (_, alertes_ext) = hygiene::verifier_extensions();
                    p.alertes_externes.lock().unwrap().extend(alertes_ext);
                    let t = mesure::noter("controles.extensions", t);
                    if tour_pilotes == 0 {
                        let liste = hygiene::liste_loldrivers();
                        let a = hygiene::verifier_pilotes(&liste, &mut pilotes_signales);
                        p.alertes_externes.lock().unwrap().extend(a);
                        mesure::noter("controles.pilotes", t);
                    }
                    let t = Instant::now();
                    tour_pilotes = (tour_pilotes + 1) % 144;

                    // Drapeau pris (et non seulement lu) : une opération lancée par l'interface ne tourne jamais en
                    // même temps que l'évaluation ou l'application automatique (audit de #215, S215-02)
                    if p.baseline_occupee.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                        let b = baseline::evaluer();
                        let inconnues = b.regles.iter().filter(|r| r.etat == "inconnu").count();
                        collectes::noter_comptes(Collecte::Baseline, b.regles.len() - inconnues, inconnues, "réglages de la baseline");
                        // Le service applique lui-même le profil « journalisation » (demandé par l'utilisateur),
                        // une fois au démarrage, s'il n'est pas conforme
                        if premier && !console && !p.baseline_commande_recue.load(Ordering::Acquire) && baseline::gestion().is_none() && b.regles.iter().any(|r| r.profil == "journalisation" && r.etat == "non conforme") {
                            let r = baseline::appliquer(&baseline::selection("journalisation"), true);
                            commun::journal(&format!("baseline « journalisation » : {}", r.unwrap_or_else(|e| format!("échec : {e}"))));
                            premier = false;
                            p.baseline_occupee.store(false, Ordering::Release);
                            continue; // réévalue tout de suite pour publier l'état après application
                        }
                        if let Some(avant) = &baseline_avant {
                            p.alertes_externes.lock().unwrap().extend(baseline::derives(avant, &b));
                        }
                        let _ = commun::ecrire("baseline.json", &b);
                        // Dernier état connu retenu pour une règle illisible à ce relevé (audit de #217, S217-05)
                        baseline_avant = Some(baseline::retenir(baseline_avant.as_ref(), &b));
                        mesure::noter("controles.baseline", t);
                        p.baseline_occupee.store(false, Ordering::Release);
                        // Consommé seulement si le bloc a tourné : une opération de l'interface au premier tour ne
                        // fait pas sauter l'application automatique jusqu'au prochain démarrage (audit de #215, S215-09)
                        premier = false;
                    }
                    for _ in 0..600 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Chronologies des incidents (phase 4, PR 4.3) : toutes les minutes, HORS du verrou (copie du suivi, puis lecture des
        // fichiers du SIEM et écriture de chronologies\<id>.json)
        {
            let (m, p) = (m.clone(), partage.clone());
            // Priorité normale : ce fil prend le verrou du Moniteur, qu'un fil en arrière-plan retiendrait sous charge
            std::thread::Builder::new().name("chronologies".into()).spawn(move || {
                let mut calcules = std::collections::HashMap::new();
                let mut connus = std::collections::HashSet::new();
                while !p.arret.load(Ordering::Relaxed) {
                    // Sous le verrou : seulement les incidents à recalculer (50 au plus) et les identifiants suivis
                    let (a_faire, ids, charge) = {
                        let g = m.lock().unwrap();
                        (crate::incidents::a_recalculer(&g.suivis, &calcules, 50), g.suivis.iter().map(|i| i.id.clone()).collect(), g.suivi_ecriture_permise)
                    };
                    crate::incidents::calculer_chronologies(&a_faire, &ids, charge, &mut connus, &mut calcules);
                    for _ in 0..60 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Serveurs DNS des cartes (phase 7, PR 7.1, DNS-002) : relevé toutes les 60 s, hors du verrou ; le premier relevé
        // sert de référence, sans alerte ; une lecture impossible rend la collecte indisponible et garde la référence.
        // Réglages du filtrage de domaines (filtrage_cartes) : comparés à l'origine enregistrée, et à celle du relevé
        // précédent, car la remise des cartes efface le fichier juste après les avoir rendues
        {
            let p = partage.clone();
            std::thread::Builder::new().name("dns".into()).spawn(move || {
                let mut precedent: Option<Vec<crate::dns_surveillance::CarteDns>> = None;
                let mut origine_precedente: Vec<crate::filtrage_cartes::OrigineCarte> = Vec::new();
                while !p.arret.load(Ordering::Relaxed) {
                    match crate::dns_surveillance::releve() {
                        Ok(cartes) => {
                            collectes::succes(Collecte::ConfigDns);
                            let origine = crate::filtrage_cartes::lire_origine().unwrap_or_default();
                            let filtrage: Vec<crate::filtrage_cartes::OrigineCarte> = origine.iter().chain(origine_precedente.iter()).cloned().collect();
                            if let Some(avant) = &precedent {
                                for c in crate::dns_surveillance::changements_dns(avant, &cartes, &filtrage) {
                                    match c {
                                        crate::dns_surveillance::Constat::Alerte(a) => p.alertes_externes.lock().unwrap().push(a),
                                        crate::dns_surveillance::Constat::Evenement(texte) => crate::siem::enregistrer(crate::siem::Evenement {
                                            heure: commun::maintenant(), source: "dns".into(), type_: "serveur-dns".into(), niveau: "Info".into(),
                                            message: collectes::borner(&texte), ..Default::default()
                                        }),
                                    }
                                }
                            }
                            precedent = Some(cartes);
                            origine_precedente = origine;
                        }
                        Err(e) => collectes::echec(Collecte::ConfigDns, &e),
                    }
                    for _ in 0..60 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Avant toute publication, un état provisoire tiré du seul drapeau, sans requête au pare-feu : le service doit se
        // déclarer démarré en 30 s, et le pare-feu peut tarder juste après le démarrage de Windows (deux installations en
        // échec 1920 en VM depuis la PR 6.5). Le fil « sante » lit l'état effectif dès son premier tour
        crate::reponse::etat_provisoire_panique();
        // Santé des collectes (phase 4, PR 4.4a) et de la remontée (PR 4.4b) : historique, constats SAN-* et compteurs du
        // battement, toutes les 30 s, hors du verrou (pris seulement pour lire deux compteurs)
        {
            let (m, p) = (m.clone(), partage.clone());
            std::thread::Builder::new().name("sante".into()).spawn(move || {
                let mut sante = crate::sante::Sante::default();
                let mut interfaces = crate::sante::Interfaces::default();
                let chemin_interface = crate::sante::chemin_interface();
                // Dans son propre fil : schtasks peut mettre 60 s à répondre, le fil « sante » n'attend pas (relecture de #101, O2)
                std::thread::spawn(crate::relance::signaler_etat);
                let mut lancement_avant = None;
                let mut tours = 0u32;
                let mut premier_releve = true;
                let mut pare_feu_muet = 0u32;
                let mut detournees_signalees: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
                let mut illisibles: HashMap<String, u32> = HashMap::new();
                while !p.arret.load(Ordering::Relaxed) {
                    // Isolations revérifiées toutes les 5 min, hors du verrou (audit de #118, S118-01). Une isolation
                    // détournée est signalée une fois (REP-004), jamais levée : la décision reste humaine (relecture de
                    // #118, D2)
                    if tours % 10 == 0 {
                        let isoles: Vec<String> = m.lock().unwrap().blocages.iter().filter(|b| b.type_ == "programme").map(|b| b.cible.clone()).collect();
                        detournees_signalees.retain(|(c, _)| isoles.contains(c));
                        illisibles.retain(|c, _| isoles.contains(c));
                        for cible in isoles {
                            let etat = reponse::verifier_isolation(&cible);
                            // Illisible plusieurs relevés de suite : un dossier fermé à SYSTEM peut cacher un détournement
                            // (audit de #119). Dit une fois, la règle reste
                            let (n, alerter) = compter_illisible(illisibles.get(&cible).copied().unwrap_or(0), etat == reponse::EtatIsolation::Illisible);
                            if n == 0 { illisibles.remove(&cible); } else { illisibles.insert(cible.clone(), n); }
                            if alerter {
                                commun::journal(&format!("isolation non vérifiable : {cible} illisible à {n} relevés de suite ; règles gardées"));
                                m.lock().unwrap().ajouter_alerte_brute(alerte_isolation_non_verifiable(&cible), None);
                            }
                            match etat {
                                reponse::EtatIsolation::Detournee(vers) => {
                                    if detournees_signalees.insert((cible.clone(), vers.clone())) {
                                        commun::journal(&format!("isolation détournée : {cible} mène à {vers} ; règles gardées"));
                                        m.lock().unwrap().ajouter_alerte_brute(alerte_isolation_detournee(&cible, &vers), None);
                                    }
                                }
                                reponse::EtatIsolation::Valable => detournees_signalees.retain(|(c, _)| c != &cible),
                                _ => {}
                            }
                        }
                    }
                    tours = tours.wrapping_add(1);
                    // État effectif du mode panique, lu sur les règles hors du verrou (PR 6.5) ; devenu incertain hors d'une
                    // commande (règle retirée par un tiers) : REP-003 (relecture de #117, P1)
                    // Pendant une commande du mode panique, l'état est un instant incertain : rien n'est conclu (audit de #117)
                    if !crate::reponse::commande_panique_en_cours() {
                        let generation = crate::reponse::generation_panique();
                        // Premier relevé : l'état provisoire du démarrage ne compte pas, un état incertain hérité alerte
                        // (audit de #118)
                        let avant = etat_avant_releve(premier_releve, crate::reponse::etat_panique());
                        // Seule une lecture réelle conclut : un pare-feu muet ne fait ni alerte ni fin du premier relevé
                        // (audit de #122, S122-03)
                        let lu = crate::reponse::rafraichir_etat_panique();
                        // Pare-feu muet 5 min de suite : dit une fois par panne (audit de #122)
                        let (n, alerter) = compter_suite(pare_feu_muet, lu.is_none(), RELEVES_PARE_FEU_MUET);
                        pare_feu_muet = n;
                        if alerter {
                            m.lock().unwrap().ajouter_alerte_brute(alerte_pare_feu_muet(), None);
                        }
                        if let Some(apres) = lu {
                            if panique_devenue_incertaine(avant, apres)
                                && crate::reponse::lecture_publiable(generation, crate::reponse::generation_panique(), crate::reponse::commande_panique_en_cours())
                            {
                                m.lock().unwrap().ajouter_alerte_brute(alerte_panique_incertaine(), None);
                            }
                            premier_releve = false;
                        }
                    }
                    let (non_suivies, non_clos) = {
                        let g = m.lock().unwrap();
                        (g.non_suivies, g.suivis.iter().filter(|i| i.etat != crate::incidents::EtatIncident::Clos).count())
                    };
                    let (t, etats) = (crate::sante::secondes(), collectes::instantane());
                    let (changements, mut constats) = sante.observer(&etats, non_suivies, t);
                    constats.extend(sante.observer_remontee(crate::notifications::echec_depuis(), t));
                    // SAN-013 : historique du SIEM incomplet (audit du 2026-11-23, A-6-3)
                    constats.extend(sante.observer_siem(crate::siem::compteurs(), t));
                    // SAN-013 : journal du service incomplet (audit du 2026-11-29, D-22)
                    constats.extend(sante.observer_journal(commun::lignes_non_ecrites(), t));
                    // SAN-013 : historique des alertes mis de côté (lot A2)
                    constats.extend(sante.observer_historique(&commun::historiques_mis_de_cote()));
                    // SAN-013 : alertes gardées seulement en mémoire, alertes.json pas écrit (R-4) ; dit aussi au journal Application,
                    // l'interface ne voyant pas ces alertes
                    if let Some(a) = sante.observer_alertes(commun::alertes_non_ecrites(), t) {
                        natif::journal_evenements(&format!("deR4Tizer : {}", a.raisons), false);
                        constats.push(a);
                    }
                    // SAN-014 : configuration présente mais non chargée (audit du 2026-11-23, C-3)
                    constats.extend(sante.observer_config(configuration_non_chargee(), t));
                    // SAN-014 : comptes autorisés mal formés, plus aucun lecteur (lot A2) ; dit aussi hors du dossier de données
                    let (mal_formes, non_lus) = commun::etat_lecture("lecteurs.json");
                    if let Some(a) = sante.observer_lecteurs(mal_formes, non_lus, t) {
                        natif::journal_evenements(crate::sante::LECTEURS_MAL_FORMES, true);
                        constats.push(a);
                    }
                    // SAN-016 : sous-catégories d'audit coupées par une version précédente (DL-3)
                    constats.extend(sante.observer_audit(&baseline::sous_categories_notees()));
                    crate::notifications::publier_compteurs(crate::sante::compteurs(&etats, non_clos));
                    for c in &changements {
                        crate::siem::enregistrer(crate::sante::evenement(c));
                    }
                    // Interface de chaque session active (PR 4.5a) : énumération impossible, collecte « Sessions »
                    // indisponible, jamais « interface présente »
                    match (crate::natif::sessions_actives().and_then(|a| crate::relance::lancement_pose().map(|l| (a, l))), chemin_interface.as_deref().map(crate::natif::sessions_du_programme)) {
                        (Ok((actives, lancement)), Some(Ok(avec))) => {
                            collectes::succes(Collecte::Sessions);
                            // Valeur Run retirée pendant que le service tourne : plus de SAN-010 ni de SAN-011, écrit au journal
                            // (audit de #101, S101-14)
                            if lancement_avant == Some(true) && !lancement {
                                commun::journal("lancement de l'interface à l'ouverture de session retiré : son absence n'est plus signalée");
                            }
                            lancement_avant = Some(lancement);
                            let actives = crate::sante::sessions_attendues(lancement, actives);
                            let (evenements, c) = interfaces.observer(&actives, &avec, t);
                            for e in &evenements {
                                crate::siem::enregistrer(crate::sante::evenement_interface(e));
                            }
                            constats.extend(c);
                        }
                        (Err(e), _) | (_, Some(Err(e))) => collectes::echec(Collecte::Sessions, &e),
                        (_, None) => collectes::echec(Collecte::Sessions, "chemin de l'interface introuvable"),
                    }
                    if !constats.is_empty() {
                        p.alertes_externes.lock().unwrap().extend(constats);
                    }
                    for _ in 0..crate::sante::PERIODE_S {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Listes du filtrage (phase 7, PR 7.2) : toutes les heures, pour les catégories actives seulement ; rien sans
        // catégorie active ; bilan journalisé quand il change. Aucun effet réseau : rien ne consulte encore ces listes
        {
            let p = partage.clone();
            std::thread::Builder::new().name("filtrage".into()).spawn(move || {
                let mut dernier = String::new();
                while !p.arret.load(Ordering::Relaxed) {
                    mettre_a_jour_filtrage(&p, &mut dernier);
                    for _ in 0..3600 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        // Listes de menaces : vérifie toutes les heures, télécharge ce qui a plus de 12 h
        {
            let p = partage.clone();
            // Arrière-plan (A-8-1) : téléchargement et chargement des listes
            std::thread::Builder::new().name("listes de menaces".into()).spawn(move || {
                natif::fil_priorite(natif::Priorite::Arriere);
                while !p.arret.load(Ordering::Relaxed) {
                    mettre_a_jour_menaces(&p, false);
                    for _ in 0..3600 {
                        if p.arret.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }).unwrap();
        }
        (m, partage)
    }

    pub fn arreter(&mut self) {
        self.partage.arret.store(true, Ordering::SeqCst);
        // Filtrage activé : cartes rendues à leur état d'origine AVANT que le résolveur relâche le port 53 (préalable de
        // l'audit de #161) ; repris au prochain démarrage (Config.filtrage.actif et filtrage-origine.json gardés)
        // Remise ratée : seconde tentative, puis repli qui retire au moins la boucle locale (audit de #164, S164-02) ; le
        // processus ne peut pas garder le port après sa fin
        let _verrou = verrou_cartes();
        if crate::dns_local::permanent_actif() {
            if let Some(o) = crate::filtrage_cartes::lire_origine() {
                let rendu = crate::filtrage_cartes::restaurer_toutes(&o).or_else(|_| crate::filtrage_cartes::restaurer_toutes(&o));
                if let Err(e) = rendu {
                    let repli: Vec<String> = o.iter().filter_map(|c| crate::filtrage_cartes::retirer_boucle(c).err()).collect();
                    commun::journal(&format!("filtrage : cartes non rendues à l'identique à l'arrêt ({e}) ; repli (serveurs d'origine en statique, sans la boucle locale) : {}",
                        if repli.is_empty() { "fait".to_string() } else { format!("en échec ({})", repli.join(" ; ")) }));
                }
            }
            crate::dns_local::arreter_permanent();
        }
        // Alertes pas encore reprises par le cycle, enregistrées avant l'arrêt : persistance, relevé en cours compris
        // (relecture de #61), puis files des autres fils et détections de processus (phase 1). Relevé attendu 8 s au plus,
        // sous les 10 s annoncées à Windows (wait_hint) ; au-delà, ou si Windows tue le service à l'extinction, l'alerte
        // d'un relevé en cours peut encore être perdue, comme celle qu'un autre fil produit après la reprise
        let (sans_cle, avec_cle) = vider_a_l_arret(&self.partage.persistance_en_cours, &self.partage.alertes_persistance,
            &[&self.partage.alertes_externes, &self.processus.detections], Duration::from_secs(8));
        let mut modifiees = false;
        for a in sans_cle {
            modifiees |= self.ajouter_alerte_brute(a, None);
        }
        for a in avec_cle {
            let cle = cle_alerte(&a);
            modifiees |= self.ajouter_alerte_brute(a, Some(cle));
        }
        if modifiees || self.alertes_a_ecrire {
            self.ecrire_alertes();
        }
        // Suivi relu après coup, ou dont l'écriture précédente a échoué
        self.reprendre_suivi(true);
        self.ecrire_suivi();
        let _ = commun::ecrire("dns.json", &*self.partage.dns.lock().unwrap());
        commun::journal("arrêt");
    }

    /// alertes.json, borné aux 1000 dernières (cycle et arrêt)
    fn ecrire_alertes(&mut self) {
        // Mise de côté d'un historique illisible encore en attente : rien n'est réécrit (relecture de #72, S72-02). Le suivi
        // des incidents, lui, s'écrit : un compte qui tient alertes.json ouvert ne doit pas l'empêcher (D-3)
        self.alertes_a_ecrire = !commun::ecrire_alertes(&mut self.alertes);
        self.dernier_essai_alertes = Instant::now();
        commun::noter_ecriture_alertes(!self.alertes_a_ecrire, std::mem::take(&mut self.ajoutees_depuis_essai), self.alertes.len());
        self.ecrire_suivi();
    }

    // ------------------------------------------------------------ signatures

    fn signataire(&mut self, chemin: &str) -> String {
        signataire_cache(&mut self.signatures, &self.notre_dossier, chemin)
    }

    // ------------------------------------------------------------ surveillance

    fn passage(&mut self) {
        self.numero_passage += 1;
        let t = Instant::now();
        let (toutes, lecture) = natif::lister_tcp_lu();
        let lecture_tcp_ok = lecture.is_ok();
        match lecture {
            Ok(()) => collectes::succes(Collecte::Connexions),
            Err(e) => collectes::echec(Collecte::Connexions, &e),
        }
        let liste = match natif::processus_lu() {
            Ok(l) => {
                collectes::succes(Collecte::Processus);
                l
            }
            Err(e) => {
                collectes::echec(Collecte::Processus, &e);
                // Liste vide : l'arbre des chaînes la tient pour illisible et ne termine personne (D-14, `Arbre::maj_avec`)
                HashMap::new()
            }
        };
        // Créations vues par l'audit (4688) : un processus déjà terminé garde son parent dans l'arbre des chaînes
        let creations: std::collections::VecDeque<crate::processus::Creation4688> = std::mem::take(&mut *self.processus.creations.lock().unwrap());
        for c in &creations {
            self.arbre.creation_a(c.pid, c.ppid, &c.image, c.ligne_commande.as_deref(), c.heure);
        }
        self.arbre.maj(&liste);
        let t = mesure::noter("cycle.connexions_et_processus", t);
        let connexions: Vec<Connexion> = toutes.iter().filter(|c| (c.etat == 5 || c.etat == 3) && !est_locale(&c.ip)).cloned().collect();
        let mut groupes: HashMap<(u32, String, u16), Vec<&Connexion>> = HashMap::new();
        for c in &connexions {
            groupes.entry((c.pid, c.ip.clone(), c.port)).or_default().push(c);
        }
        let mut chemins: HashMap<u32, String> = HashMap::new();
        let mut flux: Vec<FluxInfo> = Vec::new();
        let mut cles_vues = HashSet::new();
        let (mut alertes_modifiees, mut exes_modifies) = (false, false);

        // Indice « IP directe » : seulement si le journal DNS a été lu récemment (sinon toute connexion sans nom le
        // prendrait) ; un échec passager (lecture lente) ne le retire pas
        let dns_lu = collectes::lue_recemment(Collecte::JournalDns);
        for ((pid, ip, port), groupe) in &groupes {
            let chemin = chemins.entry(*pid).or_insert_with(|| natif::chemin_processus(*pid)).clone();
            let nom_processus = if !chemin.is_empty() {
                Path::new(&chemin).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()
            } else if *pid == 4 {
                "System".into()
            } else {
                liste.get(pid).map(|p| p.nom.clone()).unwrap_or_else(|| format!("PID {pid}"))
            };
            let signataire = self.signataire(&chemin);
            let nom = self.partage.dns.lock().unwrap().get(ip).cloned();
            let cle = format!("{}|{ip}|{port}", if chemin.is_empty() { &nom_processus } else { &chemin });
            cles_vues.insert(cle.clone());
            let nouveau = !self.premieres_vues.contains_key(&cle);
            if nouveau {
                self.premieres_vues.insert(cle.clone(), commun::maintenant());
                if !self.premier_passage {
                    crate::siem::connexion(&nom_processus, *pid, ip, *port, nom.as_deref());
                }
                if self.premier_passage {
                    self.preexistants.insert(cle.clone());
                }
            }
            let origine = if *pid > 4 { self.processus.infos(*pid, &chemin) } else { None };

            let menace = {
                let m = self.partage.menaces.read().unwrap();
                m.chercher_ip(ip).or_else(|| nom.as_deref().and_then(|n| m.chercher_domaine(n)))
            };
            // Origine du fichier : téléchargé depuis Internet, récent, non signé
            // Une origine lue hors délai n'est pas gardée : relue au prochain passage (audit de #175, S175-02)
            let origine_fichier = match self.origines.get(&chemin) {
                Some(o) => o.clone(),
                None => {
                    let o = reponse::origine(&chemin);
                    if reponse::origine_a_garder(&o) {
                        self.origines.insert(chemin.clone(), o.clone());
                    }
                    o
                }
            };
            let texte_origine = origine_fichier.as_ref().and_then(|o| o.texte());
            let bloque = self.est_bloque(ip, nom.as_deref());
            let indices = IndicesFlux {
                menace: menace.as_ref().map(|m| m.source.as_str()),
                // Chemin vide : signataire « ? », jamais vide
                non_signe: signataire.is_empty(),
                dossier_temporaire: dossier_suspect(&chemin),
                origine: origine_fichier.as_ref().zip(texte_origine.as_deref()).map(|(o, t)| (t, o.age_jours)),
                suspicion_ligne: origine.as_ref().and_then(|o| o.ligne_commande.as_deref()).and_then(processus::suspicion),
                nom_dns_connu: nom.is_some(),
                navigateur_doh: NAVIGATEURS_DOH.contains(&nom_processus.to_lowercase().as_str()),
                application_ip_directe: ip_directe_normale(&signataire),
                dns_lu,
                preexistant: self.preexistants.contains(&cle),
                balise: self.balise(*pid, ip, *port, groupe),
                port: *port,
                telemetrie: nom.as_deref().map(est_telemetrie).unwrap_or(false),
                bloque,
            };
            let (score, raisons) = score_flux(&indices);
            let codes = codes_flux(&indices);

            let f = FluxInfo {
                cle: cle.clone(),
                codes,
                score,
                processus: nom_processus.clone(),
                pid: *pid,
                chemin: chemin.clone(),
                signataire: if signataire.is_empty() { "-".into() } else { signataire },
                ip: ip.clone(),
                nom_dns: nom.clone(),
                port: *port,
                raisons: raisons.join(", "),
                premiere_vue: self.premieres_vues[&cle].clone(),
                connexions: groupe.len(),
                parent: origine.as_ref().and_then(|o| o.parent.clone()).or_else(|| liste.get(pid).and_then(|p| liste.get(&p.parent)).map(|p| p.nom.clone())),
                // Publiée dans etat.json : secrets masqués (audit du 2026-11-23, A-6-1), sur la ligne entière avant toute
                // coupe (`ligne_publiee`) ; l'indice « ligne suspecte » a lu la ligne non masquée plus haut
                ligne_commande: origine.as_ref().and_then(processus::InfoProcessus::ligne_publiee),
                origine: texte_origine,
            };

            let regle = regle_flux(menace.is_some(), nouveau, self.premier_passage, score);
            if let (Some(crate::regles::RES_001), Some(m)) = (regle, &menace) {
                // Une menace connue alerte même si la connexion existait au démarrage du service
                let mut action = String::new();
                let mut bloquee = false;
                if let (false, Decision::Autorisee(a)) = (bloque, decision_blocage_liste(m, self.config.blocage_auto_menaces, commun::echec_protection().is_some())) {
                    match politique::passer(Genre::BlocageListe, ip, &mut || None) {
                        Passage::Passe => {
                            self.bloquer_ip_auto(&a, Genre::BlocageListe, ip, &format!("blocage automatique : {} ({nom_processus})", m.source));
                            action = " ; IP BLOQUÉE automatiquement et connexion coupée".into();
                            bloquee = true;
                        }
                        Passage::Retenue { raison, alerte } => {
                            action = format!(" ; blocage automatique retenu ({raison})");
                            if politique::retenue_a_journaliser(&mut self.retenues_siem, &format!("{ip}|{raison}"), maintenant_s()) {
                                crate::siem::reponse("bloquerIp", ip, false, &format!("retenu : {raison}"), &format!("automatique : {}", m.source));
                            }
                            if let Some(t) = alerte {
                                alertes_modifiees |= self.ajouter_alerte_brute(politique::alerte_garde(&t), None);
                            }
                        }
                    }
                }
                alertes_modifiees |= self.ajouter_alerte_action(crate::regles::RES_001, "Critique", &f, format!("{}{action}", f.raisons), bloquee);
            } else if regle == Some(crate::regles::RES_002) {
                alertes_modifiees |= self.ajouter_alerte(crate::regles::RES_002, "Alerte", &f, f.raisons.clone());
            }

            let exe = if chemin.is_empty() { nom_processus.to_lowercase() } else { chemin.to_lowercase() };
            if self.executables_vus.insert(exe) {
                exes_modifies = true;
                if premiere_connexion_signalee(self.apprentissage, self.premier_passage) {
                    let texte = format!("première connexion à Internet de ce programme{}",
                        f.parent.as_ref().map(|p| format!(" (lancé par {p})")).unwrap_or_default());
                    alertes_modifiees |= self.ajouter_alerte(crate::regles::RES_003, "Info", &f, texte);
                }
            }
            // Arbre des processus : les signaux réseau de poids (≥ 2) comptent dans la chaîne
            self.arbre.completer(f.pid, &f.chemin, f.ligne_commande.as_deref());
            if f.score >= 2 {
                self.arbre.signaler_code(f.pid, f.score, &format!("réseau : {}", f.raisons), &mitre::identifiants_de_regle(crate::regles::RES_002, ""),
                    &format!("{}#{}", crate::regles::RES_002, f.codes));
            }
            flux.push(f);
        }

        // Connexions signalées (T-19) : leurs adresses, pour les pays publiés par trafic.json
        *self.partage.ips_signalees.lock().unwrap() = ips_signalees(&flux);
        let t = mesure::noter("cycle.flux", t);
        // Oublie les flux fermés pour que leur réapparition soit considérée comme nouvelle
        self.premieres_vues.retain(|k, _| cles_vues.contains(k));
        purger_preexistants(&mut self.preexistants, &cles_vues, lecture_tcp_ok);
        self.dernieres_connexions = connexions.clone();

        // Exposition à Internet : paquets entrants venus d'Internet (pfirewall.log), adresses publiques
        let noms: HashMap<u32, String> = liste.iter().map(|(p, i)| (*p, i.nom.clone())).collect();
        let contexte = parefeu::ContexteExposition {
            ecoute_tcp: toutes.iter().filter(|c| c.etat == 2).map(|c| c.port_local).collect(),
            udp_dynamique: self.udp_dynamique,
            pid_service: std::process::id(),
            // Adresses du poste, toutes cartes : ses propres diffusions relues par le journal ne sont pas venues d'Internet
            propres: parefeu::adresses_du_poste(),
        };
        for a in self.journal_parefeu.lire(&|pid| noms.get(&pid).cloned().unwrap_or_default(), &contexte) {
            alertes_modifiees |= self.ajouter_alerte_brute(a, None);
        }
        if self.numero_passage % 100 == 0 {
            let apres = parefeu::adresses_publiques();
            let alerte = alerte_adresses_publiques(&self.adresses_publiques, &apres);
            self.adresses_publiques = apres;
            if let Some(a) = alerte {
                alertes_modifiees |= self.ajouter_alerte_brute(a, Some("adresse-publique".into()));
            }
        }
        // État du pare-feu de Windows : lecture COM lancée sur un fil, jamais attendue sous le verrou du moniteur (préalable
        // de la relecture de #148), au premier passage puis dès que la dernière a plus de 5 min (S150-01) ; jamais au
        // démarrage (D1, échecs 1920) ; le diagnostic prend le dernier état terminé s'il est frais, sinon « non vérifié »
        if parefeu::lecture_a_relancer() {
            parefeu::relancer_lecture_parefeu();
        }
        let reseau: crate::ndr::EtatReseau = commun::lire("reseau.json").unwrap_or_default();
        self.exposition = self.journal_parefeu.bilan(&self.adresses_publiques, &reseau);
        // Diagnostic par contrôle (U5c-1) ; Exposee suit son verdict (U5c-2, décision du mainteneur, Q2)
        let (acceptees, bloquees) = self.journal_parefeu.recentes_24h();
        let il_y_a_30_min = commun::heure(std::time::SystemTime::now() - Duration::from_secs(1800));
        self.exposition.diagnostic = parefeu::diagnostiquer(&parefeu::EntreesDiagnostic {
            adresses: self.adresses_publiques.clone(),
            journal_actif: self.exposition.journal_paquets,
            acceptees,
            bloquees,
            upnp_texte: reseau.upnp.clone(),
            reseau_frais: !reseau.mis_a_jour.is_empty() && reseau.mis_a_jour >= il_y_a_30_min,
            redirections_vers_pc: reseau.redirections.iter().filter(|r| r.active && r.client == reseau.interface).count(),
            parefeu: parefeu::etat_parefeu_courant(),
        });
        self.exposition.exposee = parefeu::exposee_selon(&self.exposition.diagnostic);

        let t = mesure::noter("cycle.exposition", t);
        // Leurres anti-rançongiciel : pose reprise toutes les 15 min (nouvelles sessions), leurres déjà suivis gardés
        if self.pose_leurres.is_some_and(|t| t.elapsed() >= Duration::from_secs(900)) {
            self.pose_leurres = Some(Instant::now());
            for l in hygiene::poser_leurres() {
                if !self.leurres.iter().any(|x| x.chemin == l.chemin) {
                    self.leurres.push(l);
                }
            }
        }
        // Vérification par empreinte, en plus de l'audit d'écriture
        for a in hygiene::verifier_leurres(&mut self.leurres) {
            alertes_modifiees |= self.ajouter_alerte_brute(a, None);
        }
        if self.pose_leurres.is_some() {
            // Aucun leurre suivi (pose refusée partout, ou leurres déjà signalés et pas encore reposés) : LEU-001 muette
            // Création en échec dans un profil ouvert : partielle (A-7-2) ; le bilan « n posés sur m attendus » est publié
            // dans tous les cas (champ Detail de la collecte)
            let bilan = hygiene::bilan_leurres();
            if self.leurres.is_empty() {
                collectes::echec(Collecte::Leurres, "aucun leurre posé");
            } else if bilan.note(self.leurres.len()) == collectes::Note::Partielle {
                collectes::partielle(Collecte::Leurres, &bilan.texte());
            } else {
                collectes::succes(Collecte::Leurres);
            }
            collectes::detail(Collecte::Leurres, &bilan.texte());
        }
        self.balises.retain(|_, (_, t)| t.last().map(|x| x.elapsed() < Duration::from_secs(3600)).unwrap_or(false));

        // Lecture hors délai : pas de comparaison à ce tour, sinon une empreinte vide passerait pour un changement
        if let Some(a) = blocage::empreinte_hosts_lue().and_then(|e| relever_hosts(&mut self.empreinte_hosts, e)) {
            alertes_modifiees |= self.ajouter_alerte_brute(a, None);
        }

        let t = mesure::noter("cycle.leurres_et_hosts", t);
        // Modules : vie privée et accès distant à chaque passage ; persistance dans son propre fil (alertes reprises ici)
        let mut cache = std::mem::take(&mut self.signatures);
        let notre = self.notre_dossier.clone();
        let mut signer = |c: &str| signataire_cache(&mut cache, &notre, c);
        let alertes_surv = self.surveillances.verifier(&toutes, &liste, &mut signer);
        let t = mesure::noter("cycle.surveillances", t);
        let alertes_pers: Vec<Alerte> = std::mem::take(&mut *self.partage.alertes_persistance.lock().unwrap());
        self.signatures = cache;
        for a in alertes_surv {
            let cle = cle_alerte(&a);
            alertes_modifiees |= self.ajouter_alerte_brute(a, Some(cle));
        }
        for a in alertes_pers {
            alertes_modifiees |= self.ajouter_alerte_brute(a, None);
        }
        let detections: Vec<Alerte> = std::mem::take(&mut *self.processus.detections.lock().unwrap());
        let dns: Vec<Alerte> = std::mem::take(&mut *self.partage.alertes_externes.lock().unwrap());
        let a_bloquer: Vec<(String, String)> = std::mem::take(&mut *self.partage.blocages_ips.lock().unwrap());
        // La politique s'applique ici, en aval de l'IDS (D6-1). Échec de la protection du dossier : aucune réponse
        // automatique alimentée par ses fichiers (règles IDS)
        let contexte = Contexte { echec_protection: commun::echec_protection().is_some(), ips: self.config.ips, ..Default::default() };
        for (ip, raison) in a_bloquer {
            // Déjà bloquée : ni action, ni trace pour la garde
            if self.blocages.iter().any(|b| b.type_ == "parefeu" && b.cible == ip) {
                continue;
            }
            let Decision::Autorisee(a) = politique::decider(Action::BloquerIp, Declencheur::Automatique(SourceAuto::Ips), &contexte) else { continue };
            match politique::passer(Genre::BlocageIps, &ip, &mut || None) {
                Passage::Passe => {
                    let r = self.bloquer_ip_auto(&a, Genre::BlocageIps, &ip, &raison);
                    commun::journal(&format!("IPS : {}", r.message));
                }
                Passage::Retenue { raison: motif, alerte } => {
                    if politique::retenue_a_journaliser(&mut self.retenues_siem, &format!("{ip}|{motif}"), maintenant_s()) {
                        commun::journal(&format!("IPS : blocage de {ip} retenu ({motif})"));
                        crate::siem::reponse("bloquerIp", &ip, false, &format!("retenu : {motif}"), "automatique : IPS");
                    }
                    if let Some(t) = alerte {
                        alertes_modifiees |= self.ajouter_alerte_brute(politique::alerte_garde(&t), None);
                    }
                }
            }
        }
        if self.expiration.elapsed() > Duration::from_secs(60) {
            self.expiration = Instant::now();
            self.expirer_blocages();
            // Échéances des actions qui durent : relance, jamais levée (phase 6, PR 6.4)
            for a in politique::echeances(&natif::processus_actif) {
                alertes_modifiees |= self.ajouter_alerte_brute(a, None);
            }
        }
        for a in detections.into_iter().chain(dns) {
            if let Some(pid) = a.pid {
                // Raison publiée avec la chaîne (etat.json) : secrets masqués avant d'être bornée (A-6-1)
                let raison: String = commun::masquer_secrets(&a.raisons).chars().take(90).collect();
                let code = if a.comportement.is_empty() { a.regle.clone() } else { format!("{}#{}", a.regle, a.comportement) };
                self.arbre.signaler_code(pid, a.score, &raison, &mitre::identifiants(&a), &code);
            }
            let cle = cle_alerte(&a);
            alertes_modifiees |= self.ajouter_alerte_brute(a, Some(cle));
        }
        let t = mesure::noter("cycle.reponses_et_detections", t);
        // Chaînes de processus : score cumulé, alerte au-delà du seuil
        self.chaines = self.arbre.chaines();
        for a in self.arbre.alertes(&self.chaines) {
            alertes_modifiees |= self.ajouter_alerte_brute(a, None);
        }
        if self.numero_passage % 200 == 0 {
            self.processus.nettoyer();
        }

        let t = mesure::noter("cycle.chaines", t);
        if essai_alertes_du(alertes_modifiees, self.alertes_a_ecrire, self.dernier_essai_alertes.elapsed()) {
            self.ecrire_alertes();
        }
        if essai_suivi_du(self.suivi_ecriture_permise, self.suivi_modifie, self.dernier_essai_suivi.elapsed()) {
            self.ecrire_suivi();
            self.dernier_essai_suivi = Instant::now();
        }
        if exes_modifies {
            let _ = commun::ecrire("executables.json", &self.executables_vus.iter().collect::<Vec<_>>());
        }
        if self.apprentissage && !self.premier_passage {
            self.apprentissage = false;
        }

        flux.sort_by(|a, b| b.score.cmp(&a.score).then(a.processus.to_lowercase().cmp(&b.processus.to_lowercase())));
        let s = &self.surveillances;
        let signature_etat = format!(
            "{}|{}|{}|{}|{}",
            flux.iter().map(|f| format!("{}{}", f.cle, f.raisons)).collect::<Vec<_>>().join(";"),
            s.usages.iter().map(|u| format!("{}{}{}", u.chemin, u.en_cours, u.dernier_debut)).collect::<Vec<_>>().join(";"),
            s.outils.iter().map(|o| o.pid.to_string()).collect::<Vec<_>>().join(";"),
            s.rdp,
            s.ecoutes.iter().map(|e| format!("{}:{}", e.pid, e.port)).collect::<Vec<_>>().join(";")
        );
        // État du filtrage (PR 7.5a) : fichier à part, jamais dans etat.json ni dans l'API (données de navigation)
        if self.dernier_etat_filtrage.0.elapsed() >= Duration::from_secs(10) {
            let e = etat_filtrage(&self.partage, &self.config);
            if e != self.dernier_etat_filtrage.1 || self.dernier_etat_filtrage.0.elapsed() >= Duration::from_secs(300) {
                let mut publie = e.clone();
                publie.mis_a_jour = commun::maintenant();
                let _ = commun::ecrire("filtrage-etat.json", &publie);
                self.dernier_etat_filtrage = (Instant::now(), e);
            }
        }
        if signature_etat != self.derniere_signature_etat || self.dernier_etat_ecrit.elapsed() >= Duration::from_secs(30) {
            let ip_connues = self.partage.dns.lock().unwrap().len();
            let n = flux.len();
            let (etats_collectes, regles_sans_collecte, regles_degradees, causes_sans_collecte) = collectes::publier();
            // Registre des réponses : écriture en échec ou lecture initiale refusée, dit dans la page Santé (point 1 de
            // la revue de l'auditeur du 2026-11-21)
            let registre = politique::etat_registre();
            let reponses_auto = etat_reponses_auto(&self.config, commun::echec_protection().is_some(), politique::registre_illisible(registre.0),
                crate::baseline::etat_audit_fichiers(),
                crate::menaces::niveau3_charges(&self.partage.menaces.read().unwrap().infos.sources), &collectes::instantane());
            let (chaines, chaines_tronquees) = chaines_publiees_et_troncature(&self.chaines);
            let _ = commun::ecrire("etat.json", &Etat {
                mis_a_jour: commun::maintenant(),
                demarrage: self.demarrage.clone(),
                version: commun::VERSION.into(),
                // Même critère que l'indice « IP directe » : dernière lecture réussie il y a moins de trois intervalles
                journal_dns_actif: collectes::lue_recemment(Collecte::JournalDns),
                ip_connues,
                source_processus: self.processus.source_publiee(),
                bureau_a_distance: s.rdp,
                flux,
                peripheriques: s.usages.clone(),
                outils_distants: s.outils.clone(),
                ecoutes: s.ecoutes.clone(),
                defender: self.partage.defender.lock().unwrap().clone(),
                chaines,
                chaines_tronquees,
                panique: reponse::etat_panique() != reponse::EtatPanique::Inactive,
                panique_etat: reponse::etat_panique().texte().into(),
                exposition: self.exposition.clone(),
                protection_donnees: commun::echec_protection().unwrap_or_default(),
                registre_reponses: registre.0.into(),
                registre_reponses_depuis: registre.1.map(|s| commun::heure_filetime(s * 10_000_000 + 116_444_736_000_000_000)).unwrap_or_default(),
                exceptions_perimees: crate::apprentissage::perimes().0,
                appris_perimes: crate::apprentissage::perimes().1,
                apprentissage_non_charge: crate::apprentissage::non_charge(),
                configuration_non_chargee: configuration_non_chargee(),
                collectes: etats_collectes,
                regles_sans_collecte,
                regles_degradees,
                causes_sans_collecte,
                reponses_auto,
                syslog: crate::export::etat_publie(self.config.syslog.actif),
                api: crate::api::etat_publie(self.config.api.actif),
                alertes_non_ecrites: commun::publier_alertes_non_ecrites(commun::alertes_non_ecrites()),
            });
            self.derniere_signature_etat = signature_etat;
            self.dernier_etat_ecrit = Instant::now();
            if self.console {
                println!("{}  {} flux, {} alertes, {} IP connues par le DNS, {} entrées de démarrage, {} ports en écoute",
                    commun::maintenant(), n, self.alertes.len(), ip_connues, self.partage.entrees_persistance.load(Ordering::Relaxed), s.ecoutes.len());
            }
        }
        if self.derniere_sauvegarde_dns.elapsed() >= Duration::from_secs(300) {
            let _ = commun::ecrire("dns.json", &*self.partage.dns.lock().unwrap());
            self.derniere_sauvegarde_dns = Instant::now();
        }
        mesure::noter("cycle.ecritures", t);
        self.premier_passage = false;
    }

    fn est_bloque(&self, ip: &str, nom: Option<&str>) -> bool {
        self.blocages.iter().any(|b| (b.type_ == "parefeu" && b.cible == ip)
            || (b.type_ == "hosts" && nom.map(|n| b.cible.eq_ignore_ascii_case(n)).unwrap_or(false)))
    }

    fn ajouter_alerte(&mut self, regle: &str, niveau: &str, f: &FluxInfo, raisons: String) -> bool {
        self.ajouter_alerte_action(regle, niveau, f, raisons, false)
    }

    /// `bloquee` : l'alerte annonce une action, jamais tue par une alerte précédente de la même connexion
    fn ajouter_alerte_action(&mut self, regle: &str, niveau: &str, f: &FluxInfo, raisons: String, bloquee: bool) -> bool {
        let cle = cle_flux(niveau, &f.chemin, &f.processus, &f.ip, bloquee);
        self.ajouter_alerte_brute(Alerte {
            regle: regle.into(),
            id: commun::nouvel_id(),
            heure: commun::maintenant(),
            niveau: niveau.into(),
            score: f.score,
            processus: f.processus.clone(),
            chemin: f.chemin.clone(),
            destination: f.nom_dns.clone().unwrap_or_else(|| f.ip.clone()),
            ip: Some(f.ip.clone()),
            nom_dns: f.nom_dns.clone(),
            port: f.port,
            raisons,
            pid: Some(f.pid),
            comportement: f.codes.clone(),
            ..Default::default()
        }, Some(cle))
    }

    /// Ajoute une alerte ; avec une clé, la même alerte n'est levée qu'une fois par 24 h
    /// Note les nouvelles connexions d'un flux (nouveau port local) ; renvoie l'intervalle moyen en secondes
    /// si elles reviennent à un rythme régulier (au moins 6 dans l'heure, écart-type < 25 % de la moyenne)
    fn balise(&mut self, pid: u32, ip: &str, port: u16, groupe: &[&Connexion]) -> Option<u64> {
        let (ports, instants) = self.balises.entry((pid, ip.to_string(), port)).or_default();
        let premier = ports.is_empty();
        for c in groupe {
            if ports.insert(c.port_local) && !premier {
                instants.push(Instant::now());
            }
        }
        if ports.len() > 500 {
            ports.clear();
        }
        instants.retain(|t| t.elapsed() < Duration::from_secs(3600));
        if instants.len() < 6 {
            return None;
        }
        let ecarts: Vec<f64> = instants.windows(2).map(|w| (w[1] - w[0]).as_secs_f64()).collect();
        let moyenne = ecarts.iter().sum::<f64>() / ecarts.len() as f64;
        let variance = ecarts.iter().map(|e| (e - moyenne).powi(2)).sum::<f64>() / ecarts.len() as f64;
        (moyenne >= 10.0 && moyenne <= 1800.0 && variance.sqrt() < 0.25 * moyenne).then_some(moyenne.round() as u64)
    }

    fn ajouter_alerte_brute(&mut self, mut a: Alerte, cle: Option<String>) -> bool {
        commun::marquer_modele(&mut a);
        // Décisions sur le texte entier (MITRE, signal fort, apprentissage), puis bornage avant tout usage (S72-06)
        mitre::enrichir(&mut a);
        // Empreinte du comportement, sur le texte entier, pour les exceptions posées plus tard depuis cette alerte
        // (S72-10) ; seulement là où une exception peut s'appliquer (ni Critique ni Info)
        let empreinte = if a.niveau != "Critique" && a.niveau != "Info" { commun::empreinte_signature(&crate::apprentissage::signature(&a)) } else { String::new() };
        crate::apprentissage::filtrer(&mut a);
        a.signature = empreinte;
        // Collecte d'origine (phase 3.3c), hors de la signature : les exceptions et l'apprentissage n'en dépendent pas
        if a.collecte.is_empty() {
            a.collecte = collectes::collecte_de_l_alerte(&a.regle).to_string();
        }
        commun::borner_alerte(&mut a);
        if let Some(cle) = cle {
            if let Some(t) = self.dernieres_alertes.get(&cle) {
                if t.elapsed() < Duration::from_secs(24 * 3600) {
                    return false;
                }
            }
            // Table bornée : des clés venues du réseau (adresses usurpées) la faisaient grossir sans fin (audit AUD4-03)
            if self.dernieres_alertes.len() >= 20_000 {
                commun::purger_anciens(&mut self.dernieres_alertes, Duration::from_secs(24 * 3600), 10_000);
            }
            self.dernieres_alertes.insert(cle, Instant::now());
        }
        commun::journal(&format!("{} : {} -> {}{} ({})", a.niveau, a.processus, a.destination,
            if a.port > 0 { format!(":{}", a.port) } else { String::new() }, a.raisons));
        crate::export::alerte(&a);
        crate::notifications::alerte(&a);
        crate::siem::depuis_alerte(&a);
        self.suivre(&a);
        self.ajoutees_depuis_essai += 1;
        self.alertes.push(a);
        true
    }

    /// Rattache une alerte au suivi des incidents (décision : incidents::appliquer)
    fn suivre(&mut self, a: &Alerte) {
        let maintenant = commun::secondes_utc(&a.heure_utc).unwrap_or(0);
        match crate::incidents::appliquer(&mut self.suivis, a, maintenant) {
            crate::incidents::Effet::Rien => {}
            crate::incidents::Effet::Suivi => self.suivi_modifie = true,
            crate::incidents::Effet::NonSuivi => {
                self.non_suivies += 1;
                if self.non_suivies == 1 {
                    commun::journal("suivi des incidents plein (500 incidents non clos) : de nouvelles alertes ne sont plus suivies");
                }
            }
        }
    }

    /// Suivi pas lu, ou pas mis de côté, au démarrage : relu (un essai), puis les incidents ouverts en mémoire entre-temps
    /// ajoutés. `aussitot` : commande d'administrateur et arrêt ; sinon pas plus souvent que CADENCE_ALERTES (lecture sous
    /// le verrou du moniteur). Tant que l'écriture n'est pas permise, rien n'est conclu ni écrit (A-2)
    fn reprendre_suivi(&mut self, aussitot: bool) {
        if self.suivi_ecriture_permise || !(aussitot || self.dernier_essai_suivi.elapsed() >= CADENCE_ALERTES) {
            return;
        }
        self.dernier_essai_suivi = Instant::now();
        let Some((lus, true)) = crate::incidents::relire_suivi() else { return };
        self.suivi_ecriture_permise = true;
        commun::journal(&format!("suivi des incidents repris : {} incident(s) relu(s)", lus.len()));
        let (suivis, perdus) = crate::incidents::fusionner_suivi(lus, std::mem::take(&mut self.suivis));
        self.suivis = suivis;
        self.non_suivies += perdus;
        self.suivi_modifie |= !self.suivis.is_empty();
    }

    /// Écrit le suivi s'il a changé et que l'écriture est permise
    fn ecrire_suivi(&mut self) {
        self.reprendre_suivi(false);
        if self.suivi_modifie && self.suivi_ecriture_permise {
            if commun::ecrire(crate::incidents::FICHIER_SUIVI, &self.suivis).is_ok() {
                self.suivi_modifie = false;
            }
        }
    }

    // ------------------------------------------------------------ commandes de l'interface

    pub fn executer(&mut self, c: Commande, partage: &Arc<Partage>, prealable: Prealable) -> Reponse {
        let debut = Instant::now();
        let action = c.action.clone().unwrap_or_default();
        let cible = [c.nom_dns.as_deref(), c.ip.as_deref(), c.cible.as_deref(), c.valeur.as_deref()].into_iter().flatten()
            .find(|s| !s.is_empty()).unwrap_or("").to_string();
        let r = self.executer_action(c, partage, &action, prealable);
        // Actions de réponse dans le SIEM (phase 4, PR 4.1), pour la chronologie des incidents ; la logique des actions
        // n'est pas touchée
        if crate::siem::ACTIONS_DE_REPONSE.contains(&action.as_str()) {
            crate::siem::reponse(&action, &cible, r.ok, &r.message, "commande d'administrateur");
        }
        mesure::duree(&format!("commande.{}", action.chars().filter(|x| x.is_ascii_alphanumeric()).take(32).collect::<String>()), debut.elapsed());
        r
    }

    fn executer_action(&mut self, c: Commande, partage: &Arc<Partage>, action: &str, prealable: Prealable) -> Reponse {
        let action = action.to_string();
        commun::journal(&format!("commande : {action} {}", c.nom_dns.as_deref().or(c.ip.as_deref()).or(c.cible.as_deref()).unwrap_or("")));
        let raison = c.raison.clone().unwrap_or_default();
        match action.as_str() {
            // Contrôle de bon fonctionnement après une mise à jour (maj.rs) : le service répond et dit sa version
            "verification" => Reponse::ok(format!("deR4Tizer {}", commun::VERSION)),
            "bloquer" => match c.nom_dns.as_deref().filter(|n| !n.is_empty()) {
                Some(n) => {
                    let r = self.bloquer_domaines(&[n.to_string()], &raison, c.ip.as_deref());
                    if r.ok {
                        politique::ouvrir(politique::Sorte::BlocageManuel, n, None, None);
                    }
                    r
                }
                None => match autorisation_humaine(Action::BloquerIp) {
                    Ok(a) => {
                        let r = self.bloquer_ip(&a, c.ip.as_deref().unwrap_or(""), &raison);
                        if r.ok {
                            politique::ouvrir(politique::Sorte::BlocageManuel, c.ip.as_deref().unwrap_or(""), None, None);
                        }
                        r
                    }
                    Err(r) => r,
                },
            },
            "bloquerIp" => match autorisation_humaine(Action::BloquerIp) {
                Ok(a) => {
                    let r = self.bloquer_ip(&a, c.ip.as_deref().unwrap_or(""), &raison);
                    if r.ok {
                        politique::ouvrir(politique::Sorte::BlocageManuel, c.ip.as_deref().unwrap_or(""), None, None);
                    }
                    r
                }
                Err(r) => r,
            },
            "debloquer" => {
                let (t, cible) = (c.type_.as_deref().unwrap_or(""), c.cible.as_deref().unwrap_or(""));
                let humaine = self.blocages.iter().any(|b| b.type_ == t && b.cible == cible && blocage_pose_automatiquement(b));
                let r = self.debloquer(t, cible, true);
                if r.ok && humaine {
                    politique::decision_humaine(cible, None);
                }
                r
            }
            "toutDebloquer" => {
                let humaines: Vec<String> = self.blocages.iter().filter(|b| blocage_pose_automatiquement(b)).map(|b| b.cible.clone()).collect();
                let r = self.tout_debloquer();
                if r.ok {
                    for cible in humaines {
                        politique::decision_humaine(&cible, None);
                    }
                }
                r
            }
            // Commandes qui réécrivent config.json : refusées en échec de la protection du dossier (audit du
            // 2026-11-14, B8), comme les commandes filtrage*
            "config" => {
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : réglages non enregistrés (la configuration en mémoire est celle par défaut).");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let actif = c.valeur.as_deref() == Some("true");
                let quoi = match c.cible.as_deref() {
                    Some("BlocageAutoMenaces") => {
                        self.config.blocage_auto_menaces = actif;
                        "Blocage automatique des menaces"
                    }
                    Some("ListesRestreintes") => {
                        self.config.listes_restreintes = actif;
                        let _ = ecrire_config(&self.config);
                        let p = partage.clone();
                        std::thread::spawn(move || mettre_a_jour_menaces(&p, true));
                        "Listes non commerciales ou non vérifiées"
                    }
                    Some("Ips") => {
                        self.config.ips = actif;
                        "Prévention d'intrusion (IPS)"
                    }
                    Some("ReponseAutoRancongiciel") => {
                        self.config.reponse_auto_rancongiciel = actif;
                        "Suspension automatique des rançongiciels"
                    }
                    _ => return Reponse::erreur("réglage inconnu"),
                };
                let _ = ecrire_config(&self.config);
                Reponse::ok(format!("{quoi} {}.", if actif { "activé(e)" } else { "désactivé(e)" }))
            }
            // ---------------- réglages (langue, syslog, API d'export) : Valeur = Config en JSON
            "reglages" => {
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : réglages non enregistrés (la configuration en mémoire est celle par défaut).");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let n = match commun::lire_reglages(c.valeur.as_deref().unwrap_or("")) {
                    Ok(n) => n,
                    Err(e) => return Reponse::erreur(e),
                };
                if n.syslog.actif && n.syslog.hote.trim().is_empty() {
                    return Reponse::erreur("Indiquez le serveur syslog.");
                }
                if n.api.actif && n.api.port < 1024 {
                    return Reponse::erreur("Choisissez un port d'API entre 1024 et 65535.");
                }
                if n.api.actif && n.api.reseau && n.api.adresses.trim().is_empty() {
                    return Reponse::erreur("Indiquez l'adresse du SIEM autorisé à interroger l'API depuis le réseau.");
                }
                let invalides = crate::api::adresses_invalides(&n.api.adresses);
                if !invalides.is_empty() {
                    return Reponse::erreur(format!("Adresses autorisées invalides (adresse IPv4, ou réseau IPv4 de /8 à /32) : {}",
                        invalides.iter().map(|a| a.chars().filter(|x| !x.is_control()).take(40).collect::<String>()).collect::<Vec<_>>().join(", ")));
                }
                self.config.langue = n.langue.clone();
                if n.syslog != self.config.syslog {
                    self.config.syslog = n.syslog;
                    crate::export::configurer(&self.config.syslog);
                }
                if n.api != self.config.api {
                    self.config.api = n.api;
                    crate::api::demarrer(&self.config.api);
                }
                let _ = ecrire_config(&self.config);
                Reponse::ok("Réglages enregistrés.")
            }
            "testerSyslog" => {
                // Mêmes contrôles que les réglages (S58-01, S58-02) ; la confirmation affiche la destination
                let cfg = match c.valeur.as_deref() {
                    Some(v) => match commun::lire_syslog_test(v) { Ok(s) => s, Err(e) => return Reponse::erreur(e) },
                    None => self.config.syslog.clone(),
                };
                match crate::export::tester(&cfg) {
                    Ok(()) => Reponse::ok(format!("Message de test envoyé à {}:{} ({}).", cfg.hote, cfg.port, cfg.protocole)),
                    Err(e) => Reponse::erreur(format!("Échec de l'envoi : {e}")),
                }
            }
            // ---------------- remontée des alertes : Valeur = { Config, NtfyUrl, NtfyJeton, TeamsUrl, SmtpMotDePasse }
            "notifications" | "testerNotifications" => {
                #[derive(serde::Deserialize, Default)]
                #[serde(rename_all = "PascalCase", default)]
                struct Demande {
                    // absente ou nulle : réglages par défaut (tout désactivé)
                    config: Option<commun::ConfigNotifications>,
                    #[serde(flatten)]
                    secrets: crate::notifications::Secrets,
                }
                // Les deux réécrivent config.json (audit de #173, S173-02)
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : réglages non enregistrés (la configuration en mémoire est celle par défaut).");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                if let Err(e) = crate::notifications::controler_demande(c.valeur.as_deref().unwrap_or("")) {
                    return Reponse::erreur(e);
                }
                let Some(mut d) = c.valeur.as_deref().and_then(|v| serde_json::from_str::<Demande>(v).ok()) else {
                    return Reponse::erreur("réglages des notifications illisibles");
                };
                let nouvelle = d.config.clone().unwrap_or_default();
                if let Err(e) = crate::notifications::preparer(&self.config.notifications, &nouvelle,
                    &crate::notifications::lire_secrets(), &mut d.secrets) {
                    return Reponse::erreur(format!("Réglages des notifications refusés : {e}"));
                }
                if let Err(e) = crate::notifications::enregistrer_secrets(&d.secrets) {
                    return Reponse::erreur(format!("Secrets non enregistrés : {e}"));
                }
                self.config.notifications = d.config.unwrap_or_default();
                let _ = ecrire_config(&self.config);
                crate::notifications::configurer(&self.config.notifications);
                if action == "testerNotifications" {
                    match crate::notifications::tester(&self.config.notifications) {
                        Ok(m) => Reponse::ok(m),
                        Err(e) => Reponse::erreur(format!("Échec : {e}")),
                    }
                } else {
                    Reponse::ok("Réglages des notifications enregistrés.")
                }
            }
            // ---------------- bruit : « ne plus alerter pour ce comportement » (Cible : identifiant de l'alerte)
            "exception" => match self.alertes.iter().find(|a| Some(a.id.as_str()) == c.cible.as_deref()).cloned() {
                Some(a) => match crate::apprentissage::ajouter_exception(&a) {
                    Ok(d) => Reponse::ok(format!("Ce comportement ne déclenchera plus qu'une information : {d}")),
                    Err(e) => Reponse::erreur(e),
                },
                None => Reponse::erreur("Alerte introuvable."),
            },
            "incident" => {
                let id = c.cible.clone().unwrap_or_default();
                let Some(vers) = crate::incidents::etat_de(c.valeur.as_deref().unwrap_or("")) else { return Reponse::erreur("état inconnu.") };
                self.reprendre_suivi(true);
                if !self.suivi_ecriture_permise {
                    return Reponse::erreur("Suivi des incidents illisible au démarrage : aucune transition n'est enregistrée tant qu'il n'a pas été relu ou mis de côté.");
                }
                let Some(i) = self.suivis.iter_mut().find(|i| i.id == id) else { return Reponse::erreur("Incident inconnu.") };
                // Auteur vide (jeton du client illisible) : refusé par incidents::transition (S95-03)
                let maintenant = std::time::SystemTime::now();
                match crate::incidents::transition(i, vers, c.type_.as_deref().unwrap_or(""), c.raison.as_deref().unwrap_or(""), &c.auteur,
                    &commun::heure(maintenant), &commun::heure_utc_de(maintenant)) {
                    Ok(()) => {
                        self.suivi_modifie = true;
                        self.ecrire_suivi();
                        Reponse::ok(format!("Incident {id} : {vers:?}."))
                    }
                    Err(e) => Reponse::erreur(format!("Incident {id} : {e}.")),
                }
            }
            "apprentissage" => match crate::apprentissage::commande(c.valeur.as_deref().unwrap_or("")) {
                Ok(m) => Reponse::ok(m),
                Err(e) => Reponse::erreur(e),
            },
            "majVerifier" => {
                crate::maj::verifier_maintenant(self.config.maj.clone());
                Reponse::ok("Recherche de mise à jour lancée : le résultat s'affichera dans les Réglages.")
            }
            "majConfig" => {
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : réglages non enregistrés (la configuration en mémoire est celle par défaut).");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let m = match commun::lire_config_maj(c.valeur.as_deref().unwrap_or("")) {
                    Ok(m) => m,
                    Err(e) => return Reponse::erreur(e),
                };
                self.config.maj = m;
                let _ = ecrire_config(&self.config);
                Reponse::ok("Réglages de mise à jour enregistrés.")
            }
            // Filtrage (phase 7, PR 7.2) : domaine jamais bloqué, et ses sous-domaines. Refusé en échec de la protection
            // du dossier : la configuration en mémoire est alors celle par défaut, l'enregistrer écraserait la légitime
            // Essai du résolveur local (phase 7, PR 7.3) : boucle locale seulement, non branché sur les cartes, 10 minutes
            // au plus. Amont : serveurs DNS actuels des cartes physiques. Filtrage d'après les catégories actives
            "filtrageEssai" => {
                if c.valeur.as_deref() == Some("off") {
                    return Reponse::ok(crate::dns_local::arreter_essai());
                }
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : aucun essai du résolveur local.");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let amonts = match crate::dns_surveillance::releve() {
                    Ok(cartes) => crate::dns_local::amonts(&cartes),
                    Err(e) => return Reponse::erreur(format!("Cartes réseau illisibles : {e}")),
                };
                let actives = crate::filtrage::categories_actives(&self.config);
                let (p, a) = (partage.clone(), actives.clone());
                let juge: crate::dns_local::Juge = Arc::new(move |nom: &str| {
                    matches!(p.filtrage.read().unwrap().decider(nom, &a), crate::filtrage::Verdict::Bloque { .. })
                });
                match crate::dns_local::demarrer_essai(!actives.is_empty(), juge, amonts) {
                    Ok(m) => {
                        commun::journal(&format!("résolveur local : {m}"));
                        Reponse::ok(m)
                    }
                    Err(e) => Reponse::erreur(e),
                }
            }
            // Activation du filtrage sur les cartes (PR 7.4, accord explicite du mainteneur)
            "filtrage" => {
                if c.valeur.as_deref() == Some("off") {
                    return match desactiver_filtrage() {
                        Ok(m) => {
                            self.config.filtrage.actif = false;
                            // Cartes toujours rendues ; en échec de la protection, ecrire_config n'écrit rien (audit de
                            // #173, S173-03) : dit dans la réponse et au journal (S173-05, relecture R1 : l'état d'origine
                            // est effacé, le filtrage ne reprend pas, mais la configuration le dit encore actif)
                            let m = match ecrire_config(&self.config) {
                                Ok(()) => m,
                                Err(e) => format!("{m} ; désactivation non enregistrée ({e}) : la configuration indique encore le filtrage actif, le désactiver de nouveau une fois la protection rétablie"),
                            };
                            commun::journal(&format!("filtrage : {m}"));
                            Reponse::ok(m)
                        }
                        Err(e) => Reponse::erreur(e),
                    };
                }
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : le filtrage n'est pas activé.");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                match activer_filtrage(partage, &self.config) {
                    Ok(m) => {
                        self.config.filtrage.actif = true;
                        if let Err(e) = ecrire_config(&self.config) {
                            commun::journal(&format!("filtrage : activé, mais configuration non enregistrée ({e}) : non repris au prochain démarrage"));
                        }
                        commun::journal(&format!("filtrage : {m}"));
                        Reponse::ok(m)
                    }
                    Err(e) => {
                        commun::journal(&format!("filtrage : activation refusée : {e}"));
                        Reponse::erreur(e)
                    }
                }
            }
            // Catégories du filtrage (PR 7.5a) : « securite », « publicite », séparées par des virgules ; vide : aucune.
            // Appliquées sans relancer le résolveur ; listes téléchargées et rechargées hors du verrou
            "filtrageCategories" => {
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : la configuration n'est pas modifiée.");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let noms: Vec<String> = c.valeur.as_deref().unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
                self.config.filtrage.categories = noms;
                if let Err(e) = ecrire_config(&self.config) {
                    return Reponse::erreur(format!("Configuration non enregistrée : {e}"));
                }
                let actives = crate::filtrage::categories_actives(&self.config);
                *partage.categories_filtrage.write().unwrap() = actives.clone();
                crate::dns_local::regler_filtrage_actif(!actives.is_empty());
                let p = partage.clone();
                let _ = std::thread::Builder::new().name("filtrage rechargement".into()).spawn(move || mettre_a_jour_filtrage(&p, &mut String::new()));
                let m = if actives.is_empty() { "Filtrage : aucune catégorie active, rien n'est bloqué.".to_string() }
                    else { format!("Filtrage : catégories actives : {}.", actives.iter().map(|c| c.libelle()).collect::<Vec<_>>().join(", ")) };
                commun::journal(&m);
                Reponse::ok(m)
            }
            // Résolveur d'amont (PR 7.6 ; D7-8 tranchée : Quad9). Jamais par défaut ; appliqué sans relancer le résolveur
            "filtrageAmont" => {
                // Sous le verrou des cartes : la sonde relit la configuration sous ce même verrou avant toute bascule
                // (relecture de #167, D1)
                let _verrou = verrou_cartes();
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : la configuration n'est pas modifiée.");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let v = c.valeur.as_deref().unwrap_or("reseau");
                self.config.filtrage.amont = if v == "reseau" { String::new() } else { v.to_string() };
                if let Err(e) = ecrire_config(&self.config) {
                    return Reponse::erreur(format!("Configuration non enregistrée : {e}"));
                }
                REPLI_TIERS.store(false, Ordering::Release);
                if crate::dns_local::permanent_actif() {
                    let origine = crate::filtrage_cartes::lire_origine().unwrap_or_default();
                    crate::dns_local::regler_amonts(amonts_voulus(&self.config, &origine));
                }
                let m = match crate::filtrage::amont_tiers(&self.config.filtrage.amont) {
                    Some(t) => format!("Résolveur d'amont : {} ({} ; {}). Les requêtes DNS non bloquées lui sont envoyées ; repli sur le DNS du réseau s'il ne répond pas.", t.nom, t.exploitant, t.filtre),
                    None => "Résolveur d'amont : celui de votre réseau.".to_string(),
                };
                commun::journal(&format!("filtrage : {m}"));
                Reponse::ok(m)
            }
            "filtrageAutoriser" | "filtrageRetirer" => {
                if commun::echec_protection().is_some() {
                    return Reponse::erreur("Protection du dossier de données en échec : la configuration n'est pas modifiée.");
                }
                if let Some(r) = refus_config_non_chargee() {
                    return r;
                }
                let Some(nom) = c.nom_dns.as_deref().and_then(crate::filtrage::normaliser) else {
                    return Reponse::erreur("Nom de domaine invalide.");
                };
                let mut l = self.config.filtrage.autorises.clone();
                let message = if action == "filtrageAutoriser" {
                    if l.contains(&nom) {
                        return Reponse::ok(format!("{nom} est déjà autorisé."));
                    }
                    if l.len() >= crate::filtrage::MAX_AUTORISES {
                        return Reponse::erreur(format!("{} domaines autorisés au plus : retirez-en d'abord.", crate::filtrage::MAX_AUTORISES));
                    }
                    l.push(nom.clone());
                    format!("{nom} et ses sous-domaines ne seront jamais bloqués par le filtrage.")
                } else {
                    let avant = l.len();
                    l.retain(|x| x != &nom);
                    if l.len() == avant {
                        return Reponse::erreur(format!("{nom} n'est pas dans les domaines autorisés."));
                    }
                    format!("{nom} n'est plus dans les domaines autorisés.")
                };
                let ancienne = std::mem::replace(&mut self.config.filtrage.autorises, l);
                if let Err(e) = ecrire_config(&self.config) {
                    self.config.filtrage.autorises = ancienne;
                    return Reponse::erreur(format!("Configuration non enregistrée : {e}"));
                }
                partage.filtrage.write().unwrap().autoriser(&self.config.filtrage.autorises);
                commun::journal(&format!("filtrage : {message}"));
                Reponse::ok(message)
            }
            "autoriserLecteur" => match crate::protection::autoriser(c.valeur.as_deref().unwrap_or("")) {
                Ok(nom) => Reponse::ok(format!("Le compte {nom} peut maintenant lire les données de deR4Tizer.")),
                Err(e) => Reponse::erreur(e),
            },
            "jetonApi" | "nouveauJeton" => {
                let j = if action == "nouveauJeton" {
                    let j = crate::api::regenerer_jeton();
                    crate::api::demarrer(&self.config.api);
                    j
                } else {
                    crate::api::jeton().ok_or_else(|| "jeton impossible à créer avec ses droits".to_string())
                };
                let j = match j {
                    Ok(j) => j,
                    Err(e) => return Reponse::erreur(format!("Jeton de l'API indisponible : {e}")),
                };
                Reponse::ok(format!("Jeton de l'API (Ctrl+C pour copier ce message) :

{j}

En-tête : Authorization: Bearer {j}"))
            }
            "majMenaces" => {
                let p = partage.clone();
                std::thread::spawn(move || {
                    mettre_a_jour_menaces(&p, true);
                    commun::journal("listes de menaces mises à jour à la demande");
                });
                Reponse::ok("Mise à jour des listes de menaces lancée (1 à 2 minutes).")
            }
            // ---------------- actions de réponse (Cible : PID, chemin ou identifiant)
            "tuer" | "suspendre" | "reprendre" => {
                let Some(pid) = c.cible.as_deref().and_then(|p| p.parse::<u32>().ok()) else { return Reponse::erreur("PID invalide.") };
                let decidee = match action.as_str() {
                    "tuer" => Action::Tuer,
                    "suspendre" => Action::Suspendre,
                    _ => Action::Reprendre,
                };
                let a = match autorisation_humaine(decidee) {
                    Ok(a) => a,
                    Err(r) => return r,
                };
                // La validation exige l'identité : l'action porte sur le processus montré à l'administrateur
                let chemin = c.chemin.clone().unwrap_or_default();
                let creation = c.creation.unwrap_or(0);
                let attendu = reponse::Attendu::Exacte { creation };
                let r = match decidee {
                    Action::Tuer => execution::tuer(&a, pid, &attendu),
                    Action::Suspendre => execution::suspendre(&a, pid, &attendu, true),
                    _ => execution::suspendre(&a, pid, &attendu, false),
                };
                let mut sans_exception = false;
                if r.is_ok() && decidee == Action::Reprendre && politique::suspendu_automatiquement(&chemin) {
                    // L'empreinte notée à la suspension : le fichier a pu changer au même chemin depuis (audit de #110, S110-05).
                    // Sans empreinte, aucune exception : le programme reste sous la réponse automatique. Un interpréteur ou
                    // un programme de Windows n'en a jamais (audit de #110, S110-06)
                    let empreinte = if politique::exception_permise(&chemin, &crate::natif::dossier_windows()) {
                        politique::empreinte_suspension(&chemin, creation)
                    } else {
                        sans_exception = true;
                        commun::journal(&format!("reprise de {} : interpréteur ou programme de Windows, pas d'exception de 7 jours", crate::siem::texte_sur(&chemin, 300)));
                        None
                    };
                    match empreinte {
                        Some(e) => politique::decision_humaine(&chemin, Some(e)),
                        None if sans_exception => {}
                        None => commun::journal(&format!("reprise de {} : empreinte inconnue, décision humaine non retenue", crate::siem::texte_sur(&chemin, 300))),
                    }
                }
                // Registre des actions en cours (PR 6.4)
                if r.is_ok() {
                    let suspensions = [politique::Sorte::Suspension, politique::Sorte::SuspensionAuto];
                    match decidee {
                        Action::Suspendre => politique::ouvrir(politique::Sorte::Suspension, &chemin, Some(pid), Some(creation)),
                        Action::Reprendre => politique::clore(&suspensions, None, Some((pid, creation)), politique::EtatAction::Levee),
                        _ => politique::clore(&suspensions, None, Some((pid, creation)), politique::EtatAction::Terminee),
                    }
                }
                match r {
                    Ok(()) if sans_exception => Reponse::ok(format!("Processus {pid} : {action} fait. Interpréteur ou programme de Windows : il reste sous la suspension automatique.")),
                    Ok(()) => Reponse::ok(format!("Processus {pid} : {} fait.", action)),
                    Err(e) => Reponse::erreur(format!("Processus {pid} : {e}")),
                }
            }
            "tuerChaine" => {
                // Tue un processus et tous ses descendants (une chaîne d'attaque entière)
                let Some(pid) = c.cible.as_deref().and_then(|p| p.parse::<u32>().ok()) else { return Reponse::erreur("PID invalide.") };
                // La racine doit être le processus montré, jusqu'à l'action ; chaque descendant est relevé en une fois, à la décision
                let racine = reponse::Attendu::Exacte { creation: c.creation.unwrap_or(0) };
                if !reponse::meme_processus(&racine, natif::creation_processus(pid), "") {
                    return Reponse::erreur(reponse::IDENTITE_CHANGEE);
                }
                let liste = natif::processus();
                let mut a_tuer = vec![pid];
                let mut i = 0;
                while i < a_tuer.len() {
                    let parent = a_tuer[i];
                    // Windows ne remet pas à zéro le PID parent des orphelins : un « enfant » créé avant son parent
                    // appartient à un ancien processus qui portait le même PID, il n'est pas de la chaîne
                    let naissance_parent = natif::creation_processus(parent).unwrap_or(0);
                    a_tuer.extend(liste.iter()
                        .filter(|(p, x)| x.parent == parent && !a_tuer.contains(p))
                        .filter(|(p, _)| natif::creation_processus(**p).map(|n| n >= naissance_parent).unwrap_or(false))
                        .map(|(p, _)| *p).collect::<Vec<_>>());
                    i += 1;
                }
                let a = match autorisation_humaine(Action::TuerChaine) {
                    Ok(a) => a,
                    Err(r) => return r,
                };
                let identites: Vec<(u32, reponse::Attendu)> = a_tuer.iter().filter_map(|p| {
                    if *p == pid { Some((pid, racine.clone())) } else { natif::creation_processus(*p).map(|creation| (*p, reponse::Attendu::Exacte { creation })) }
                }).collect();
                // Le motif du premier refus : critique, droits, identité (relecture de #113, P5)
                let mut premiere_erreur = None;
                let n = identites.iter().rev().filter(|(p, i)| match execution::tuer(&a, *p, i) {
                    Ok(()) => true,
                    Err(e) => {
                        premiere_erreur.get_or_insert(e);
                        false
                    }
                }).count();
                if n == 0 {
                    return Reponse::erreur(premiere_erreur.unwrap_or_else(|| reponse::IDENTITE_CHANGEE.into()));
                }
                Reponse::ok(format!("{n} processus arrêté(s)."))
            }
            "quarantaine" => match reponse::mettre_en_quarantaine(c.cible.as_deref().unwrap_or(""), &raison) {
                Ok(m) => {
                    politique::ouvrir(politique::Sorte::Quarantaine, c.cible.as_deref().unwrap_or(""), None, None);
                    Reponse::ok(m)
                }
                Err(e) => Reponse::erreur(e),
            },
            "restaurer" => {
                let origine = reponse::origine_quarantaine(c.cible.as_deref().unwrap_or(""));
                match reponse::restaurer(c.cible.as_deref().unwrap_or("")) {
                    Ok(m) => {
                        if let Some(o) = origine {
                            politique::clore(&[politique::Sorte::Quarantaine], Some(&o), None, politique::EtatAction::Levee);
                        }
                        Reponse::ok(m)
                    }
                    Err(e) => Reponse::erreur(e),
                }
            }
            // Repli quand la restauration à l'emplacement d'origine est refusée (pas de session du propriétaire,
            // emplacement système) : dossier créé par le service
            "restaurerRepli" => {
                let origine = reponse::origine_quarantaine(c.cible.as_deref().unwrap_or(""));
                match reponse::restaurer_repli(c.cible.as_deref().unwrap_or("")) {
                    Ok(m) => {
                        if let Some(o) = origine {
                            politique::clore(&[politique::Sorte::Quarantaine], Some(&o), None, politique::EtatAction::Levee);
                        }
                        Reponse::ok(m)
                    }
                    Err(e) => Reponse::erreur(e),
                }
            }
            "isolerProgramme" => {
                let a = match autorisation_humaine(Action::Isoler) {
                    Ok(a) => a,
                    Err(r) => return r,
                };
                // Chemin final par handle : le refus du dossier Windows et les règles portent sur lui (PR 6.6)
                let chemin = match reponse::chemin_final_a_isoler(c.cible.as_deref().unwrap_or("")) {
                    Ok(c) => c,
                    Err(e) => return Reponse::erreur(e),
                };
                match execution::isoler_programme(&a, &chemin) {
                    Ok(()) => {
                        politique::ouvrir(politique::Sorte::Isolation, &chemin, None, None);
                        self.blocages.push(Blocage { type_: "programme".into(), cible: chemin.clone(), raison, date: commun::maintenant(), expire: String::new() });
                        let _ = commun::ecrire("blocages.json", &self.blocages);
                        Reponse::ok(format!("{chemin} est coupé du réseau (entrant et sortant)."))
                    }
                    Err(e) => Reponse::erreur(format!("Pare-feu : {e}")),
                }
            }
            "panique" => {
                let activer = c.valeur.as_deref() != Some("off");
                match autorisation_humaine(if activer { Action::Panique } else { Action::FinPanique }) {
                    Err(r) => r,
                    Ok(a) => {
                        let epargnees = if activer { prealable.epargnees.unwrap_or_else(reponse::epargnees) } else { Vec::new() };
                        match execution::panique(&a, activer, &epargnees) {
                            Ok(m) => {
                                commun::journal(&m);
                                if activer {
                                    politique::ouvrir(politique::Sorte::Panique, "poste", None, None);
                                } else {
                                    politique::clore(&[politique::Sorte::Panique], None, None, politique::EtatAction::Levee);
                                }
                                Reponse::ok(m)
                            }
                            Err(e) => {
                                commun::journal(&format!("mode panique : {e}"));
                                self.ajouter_alerte_brute(alerte_panique(activer, &e, reponse::etat_panique()), None);
                                Reponse::erreur(format!("Pare-feu : {e}"))
                            }
                        }
                    }
                }
            }
            "baseline" => {
                // Valeur : appliquer / annuler / evaluer ; Cible : profil(s) ou identifiants de règles séparés par des virgules.
                // R-5 : defautsApercu (liste relue par `preparer`, rien n'est posé) puis defautsAppliquer (Cible : la liste montrée)
                if c.valeur.as_deref() == Some("defautsApercu") {
                    return match prealable.defauts {
                        Some(Ok(l)) if l.is_empty() => Reponse::ok("Aucune sous-catégorie à remettre aux valeurs par défaut de Windows : rien ne sera posé."),
                        Some(Ok(l)) => {
                            let lignes: Vec<String> = l.iter().map(|d| format!("{} : {} → {}", d.nom, baseline::texte_audit(d.lue), baseline::texte_audit(d.posee))).collect();
                            Reponse { liste: l, ..Reponse::ok(format!("Valeurs par défaut de Windows à poser : {}.", lignes.join(" ; "))) }
                        }
                        Some(Err(e)) => Reponse::erreur(format!("Refusé : {e}")),
                        None => Reponse::erreur("Aperçu non préparé : rien ne sera posé."),
                    };
                }
                if matches!(c.valeur.as_deref(), Some("appliquer") | Some("annuler")) {
                    partage.baseline_commande_recue.store(true, Ordering::Release);
                }
                if partage.baseline_occupee.swap(true, Ordering::Relaxed) {
                    return Reponse::erreur("Une opération sur la baseline est déjà en cours.");
                }
                let (operation, cible) = (c.valeur.unwrap_or_default(), c.cible.unwrap_or_default());
                let lancee = if operation == "defautsAppliquer" {
                    "Opération lancée : les sous-catégories sont posées par auditpol puis relues. Le compte rendu s'affichera dans l'onglet Baseline."
                } else {
                    "Opération lancée : la GPO locale est mise à jour (environ 30 secondes). Le résultat s'affichera dans l'onglet Baseline."
                };
                let p = partage.clone();
                std::thread::spawn(move || {
                    let regles = baseline::selection(&cible);
                    let resultat = match operation.as_str() {
                        "appliquer" => baseline::appliquer(&regles, false),
                        "annuler" => baseline::annuler(&regles).map(|(m, _)| m),
                        "defautsAppliquer" => {
                            let r = baseline::remettre_defauts(&cible);
                            let texte = match &r { Ok(m) | Err(m) => m.as_str() };
                            crate::siem::reponse("baseline", &format!("valeurs par défaut de Windows : {cible}"), r.is_ok(), texte, "commande d'administrateur");
                            r
                        }
                        _ => Ok("Conformité réévaluée.".into()),
                    };
                    let message = resultat.unwrap_or_else(|e| format!("Échec : {e}"));
                    commun::journal(&format!("baseline {operation} {cible} : {message}"));
                    let mut b = baseline::evaluer();
                    b.message = message;
                    let _ = commun::ecrire("baseline.json", &b);
                    p.baseline_occupee.store(false, Ordering::Relaxed);
                });
                Reponse::ok(lancee)
            }
            autre => Reponse::erreur(format!("commande inconnue : {autre}")),
        }
    }

    fn bloquer_domaines(&mut self, domaines: &[String], raison: &str, ip_a_couper: Option<&str>) -> Reponse {
        let nouveaux: Vec<String> = domaines.iter()
            .filter(|d| !d.is_empty() && !self.blocages.iter().any(|b| b.type_ == "hosts" && b.cible.eq_ignore_ascii_case(d)))
            .cloned()
            .collect();
        if nouveaux.is_empty() {
            return Reponse::ok("Déjà bloqué.");
        }
        let tous: Vec<String> = self.blocages.iter().filter(|b| b.type_ == "hosts").map(|b| b.cible.clone()).chain(nouveaux.iter().cloned()).collect();
        if let Err(e) = blocage::ecrire_bloc_hosts(&tous) {
            return Reponse::erreur(format!("Écriture du fichier hosts refusée : {e}"));
        }
        self.empreinte_hosts = blocage::empreinte_hosts(); // notre propre écriture ne doit pas déclencher d'alerte
        for d in &nouveaux {
            self.blocages.push(Blocage { type_: "hosts".into(), cible: d.clone(), raison: raison.into(), date: commun::maintenant(), expire: String::new() });
        }
        let _ = commun::ecrire("blocages.json", &self.blocages);
        let coupees = ip_a_couper.map(|ip| self.couper(ip)).unwrap_or(0);
        Reponse::ok(format!("{} domaine(s) redirigé(s) vers 127.0.0.1{}", nouveaux.len(), message_coupure(coupees)))
    }

    fn bloquer_ip(&mut self, a: &Autorisation, ip: &str, raison: &str) -> Reponse {
        if ip.parse::<IpAddr>().is_err() {
            return Reponse::erreur("Adresse IP invalide.");
        }
        if est_locale(ip) || ip.parse::<IpAddr>().map(|a| !crate::parefeu::publique(&a)).unwrap_or(true) {
            return Reponse::erreur(format!("Refusé : {ip} n'est pas une adresse publique (réseau local, CGNAT, multicast…)."));
        }
        if !self.blocages.iter().any(|b| b.type_ == "parefeu" && b.cible == ip) {
            if let Err(e) = execution::ajouter_regle(a, ip, raison) {
                return Reponse::erreur(format!("Pare-feu : {e}"));
            }
            self.blocages.push(Blocage { type_: "parefeu".into(), cible: ip.into(), raison: raison.into(), date: commun::maintenant(), expire: String::new() });
            let _ = commun::ecrire("blocages.json", &self.blocages);
        }
        let coupees = self.couper(ip);
        Reponse::ok(format!("Connexions sortantes vers {ip} bloquées par le pare-feu{}", message_coupure(coupees)))
    }

    /// Blocage automatique (liste de menaces, IPS) : levé au bout de 7 jours, ou plus tôt si l'adresse sort des
    /// listes (adresse réattribuée, CDN…)
    fn bloquer_ip_auto(&mut self, a: &Autorisation, genre: Genre, ip: &str, raison: &str) -> Reponse {
        let r = self.bloquer_ip(a, ip, raison);
        crate::siem::reponse("bloquerIp", ip, r.ok, &r.message, &format!("automatique : {raison}"));
        if r.ok {
            politique::noter(genre, ip);
            let fin = commun::heure(std::time::SystemTime::now() + Duration::from_secs(duree_blocage_auto(genre)));
            if let Some(b) = self.blocages.iter_mut().find(|b| b.type_ == "parefeu" && b.cible == ip && b.expire.is_empty() && b.raison == raison) {
                b.expire = fin;
                let _ = commun::ecrire("blocages.json", &self.blocages);
            }
        }
        r
    }

    fn expirer_blocages(&mut self) {
        let maintenant = commun::maintenant();
        // Audit de #109, S109-04 : un blocage automatique dont l'échéance n'a pas été écrite (arrêt entre les deux écritures,
        // fichier tenu ouvert, ancienne version) en reçoit une, au lieu de rester sans limite
        let echeance = |g| commun::heure(std::time::SystemTime::now() + Duration::from_secs(duree_blocage_auto(g)));
        if poser_echeances_manquantes(&mut self.blocages, &echeance(Genre::BlocageListe), &echeance(Genre::BlocageIps)) > 0 {
            let _ = commun::ecrire("blocages.json", &self.blocages);
        }
        let a_retirer = {
            let menaces = self.partage.menaces.read().unwrap();
            // Une liste du niveau 3 non lue ou rejetée ne dit rien de ses adresses : ses blocages attendent leur échéance (audit de #109, S109-02)
            let chargees = menaces.niveau3_complet;
            blocages_a_lever(&self.blocages, &maintenant, chargees, |ip| menaces.permet_blocage_auto(ip))
        };
        for (t, c, pourquoi) in a_retirer {
            // Levée faite par le cycle : jamais d'attente du disque (audit de #230, S230-05)
            let r = self.debloquer(&t, &c, false);
            crate::siem::reponse("debloquer", &c, r.ok, &r.message, &format!("automatique : {pourquoi}"));
            commun::journal(&format!("blocage automatique levé : {c} ({pourquoi})"));
        }
    }

    fn couper(&self, ip: &str) -> usize {
        self.dernieres_connexions.iter().filter(|c| c.ip == ip).filter(|c| natif::couper(c)).count()
    }

    /// `commande` : levée demandée par un administrateur (la réponse attend l'écriture du registre) ; sinon le cycle
    fn debloquer(&mut self, type_: &str, cible: &str, commande: bool) -> Reponse {
        let clore = if commande { politique::clore } else { politique::clore_sans_attente };
        if type_ == "parefeu" {
            blocage::supprimer_regle(cible);
        }
        if type_ == "programme" {
            clore(&[politique::Sorte::Isolation], Some(cible), None, politique::EtatAction::Levee);
            reponse::liberer_programme(cible);
        }
        // La liste en mémoire ne perd le blocage qu'une fois le fichier hosts réécrit (relecture de #116)
        let restants: Vec<Blocage> = self.blocages.iter().filter(|b| !(b.type_ == type_ && b.cible == cible)).cloned().collect();
        if type_ == "hosts" {
            let domaines: Vec<String> = restants.iter().filter(|b| b.type_ == "hosts").map(|b| b.cible.clone()).collect();
            if let Err(e) = blocage::ecrire_bloc_hosts(&domaines) {
                return Reponse::erreur(format!("Écriture du fichier hosts refusée : {e}"));
            }
            self.empreinte_hosts = blocage::empreinte_hosts();
        }
        self.blocages = restants;
        let _ = commun::ecrire("blocages.json", &self.blocages);
        // Clos seulement une fois le déblocage fait : un fichier hosts refusé laisse le rappel en place (audit de #116, S116-03)
        clore(&[politique::Sorte::BlocageManuel], Some(cible), None, politique::EtatAction::Levee);
        Reponse::ok(format!("{cible} débloqué."))
    }

    fn tout_debloquer(&mut self) -> Reponse {
        let ips: Vec<String> = self.blocages.iter().filter(|b| b.type_ == "parefeu").map(|b| b.cible.clone()).collect();
        let mut regles: usize = ips.iter().map(|ip| blocage::supprimer_regle(ip)).sum();
        politique::clore(&[politique::Sorte::Isolation], None, None, politique::EtatAction::Levee);
        for b in self.blocages.iter().filter(|b| b.type_ == "programme") {
            regles += reponse::liberer_programme(&b.cible);
        }
        blocage::supprimer_groupe(true); // règles orphelines éventuelles, sauf celles du mode panique
        if let Err(e) = blocage::ecrire_bloc_hosts(&[]) {
            return Reponse::erreur(format!("Écriture du fichier hosts refusée : {e}"));
        }
        self.empreinte_hosts = blocage::empreinte_hosts();
        self.blocages.clear();
        let _ = commun::ecrire("blocages.json", &self.blocages);
        // Après le fichier hosts : un refus laisse les rappels des blocages manuels (audit de #116, suite de S116-03)
        politique::clore(&[politique::Sorte::BlocageManuel], None, None, politique::EtatAction::Levee);
        Reponse::ok(format!("Tous les blocages retirés ({regles} règle(s) de pare-feu)."))
    }
}

/// Préparé hors du verrou du moniteur, avant `executer` : le PowerShell et les résolutions DNS du mode panique
/// (dossier de la phase 6, § 4.8 ; PR 6.5)
#[derive(Default)]
pub struct Prealable {
    pub epargnees: Option<Vec<std::net::Ipv4Addr>>,
    /// Aperçu des valeurs par défaut de Windows (R-5) : relu hors du verrou (PowerShell de la gestion du poste), rien n'est posé
    pub defauts: Option<Result<Vec<baseline::DefautAudit>, String>>,
}

pub fn preparer(c: &Commande) -> Prealable {
    Prealable {
        epargnees: (c.action.as_deref() == Some("panique") && c.valeur.as_deref() != Some("off")).then(reponse::epargnees),
        defauts: (c.action.as_deref() == Some("baseline") && c.valeur.as_deref() == Some("defautsApercu")).then(baseline::apercu_defauts),
    }
}

/// État de référence d'un relevé du mode panique : au premier, l'état provisoire du démarrage ne compte pas, et un état
/// incertain hérité lève REP-003 (audit de #118 ; relecture de #119, B1) (pur, testé)
pub fn etat_avant_releve(premier: bool, publie: reponse::EtatPanique) -> reponse::EtatPanique {
    if premier { reponse::EtatPanique::Inactive } else { publie }
}

/// Passage à « incertaine » vu par le fil « sante » ; un échec de commande a déjà son alerte et rafraîchit l'état avant
/// (pur, testé)
pub fn panique_devenue_incertaine(avant: reponse::EtatPanique, apres: reponse::EtatPanique) -> bool {
    avant != reponse::EtatPanique::Incertaine && apres == reponse::EtatPanique::Incertaine
}

/// Relevés « illisible » de suite avant de le dire (5 min chacun)
pub const RELEVES_ILLISIBLES: u32 = 3;

/// Compteur de relevés illisibles d'une isolation, et s'il faut alerter maintenant : une fois, au 3e de suite (pur, testé)
pub fn compter_illisible(avant: u32, illisible: bool) -> (u32, bool) {
    compter_suite(avant, illisible, RELEVES_ILLISIBLES)
}

/// Compteur d'un fait vu à des relevés successifs, et s'il faut le dire maintenant : une fois, au `seuil` (pur, testé)
pub fn compter_suite(avant: u32, vu: bool, seuil: u32) -> (u32, bool) {
    if !vu {
        return (0, false);
    }
    let n = avant.saturating_add(1);
    (n, n == seuil)
}

/// Relevés de suite sans réponse du pare-feu avant de le dire (30 s chacun : 5 min)
pub const RELEVES_PARE_FEU_MUET: u32 = 10;

/// Retrait du mode panique pendant la désinstallation, à échéance
static NETTOYAGE_PANIQUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Chaînes publiées dans etat.json (30 au plus) : ligne de commande et raisons de chaque nœud secrets masqués (pur, testé ;
/// audit du 2026-11-23, A-6-1). La ligne gardée par l'arbre (qui ne sert qu'à être publiée) est déjà masquée avant d'être
/// coupée (`chaines::ligne_gardee`, prérelecture de #323) ; ce second masquage ne change rien à un texte masqué. T-20 : 300 processus
/// au plus par chaîne (`chaines::chaine_publiee`, heures mises en forme), raison de chaque signal masquée comme `Raisons`.
/// Audit de #323, S323-01 : raisons jointes bornées à 1000 caractères, budget de `chaines::BUDGET_CHAINES` octets
pub(crate) fn chaines_publiees(chaines: &[Chaine]) -> Vec<Chaine> {
    chaines_publiees_et_troncature(chaines).0
}

/// `chaines_publiees`, et vrai si le budget a fait retirer quelque chose (`ChainesTronquees` d'etat.json)
pub(crate) fn chaines_publiees_et_troncature(chaines: &[Chaine]) -> (Vec<Chaine>, bool) {
    let mut publiees: Vec<Chaine> = chaines.iter().take(30).map(|c| crate::chaines::chaine_publiee(c, &crate::chaines::heure_locale_ms)).map(|mut c| {
        for n in &mut c.noeuds {
            n.ligne_commande = commun::masquer_secrets(&n.ligne_commande);
            n.raisons = crate::chaines::raisons_publiees(&commun::masquer_secrets(&n.raisons));
            for s in &mut n.signaux {
                s.raison = commun::masquer_secrets(&s.raison).chars().take(90).collect();
            }
        }
        c
    }).collect();
    let tronquees = crate::chaines::appliquer_budget(&mut publiees, crate::chaines::BUDGET_CHAINES);
    (publiees, tronquees)
}

/// Compte rendu de la désinstallation dans %SystemRoot%\Temp, nom unique, sans écraser ni suivre de lien (audit de #124,
/// S124-02 ; relecture, R2)
fn compte_rendu_nettoyage(texte: &str) {
    natif::compte_rendu_systeme("deR4Tizer-nettoyage", &format!("{} {texte}\r\n", commun::maintenant()));
}

/// Texte du retrait des règles : nombre retiré, code de PowerShell, règles restées, erreur (pur, testé)
pub fn texte_retrait_regles(n: usize, detail: &(Option<i32>, String, Option<u32>)) -> String {
    let (code, erreur, restantes) = detail;
    let erreur = erreur.trim();
    match (code, restantes) {
        (Some(0), Some(0)) => format!("Règles de pare-feu supprimées : {n} (et règles orphelines du groupe deR4Tizer)."),
        _ => format!("Règles de pare-feu supprimées : {n} ; retrait du groupe deR4Tizer : code {}, {} règle(s) restée(s){}. À retirer à la main (Pare-feu Windows avancé).",
            code.map_or("inconnu".into(), |c| c.to_string()),
            restantes.map_or("?".into(), |r| r.to_string()),
            if erreur.is_empty() { String::new() } else { format!(", erreur : {erreur}") }),
    }
}

/// Retrait des règles de pare-feu pendant la désinstallation, à échéance
static NETTOYAGE_REGLES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// REP-003, pare-feu muet : l'état du mode panique publié peut être ancien (audit de #122) (pur, testé)
pub fn alerte_pare_feu_muet() -> Alerte {
    Alerte {
        regle: crate::regles::REP_003.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Alerte".into(),
        processus: "deR4Tizer".into(),
        chemin: "poste".into(),
        destination: "mode panique".into(),
        raisons: format!("Le pare-feu de Windows ne répond plus depuis {} min : l'état du mode panique affiché peut être ancien, et une \
            règle retirée ou ajoutée ne serait pas vue. Vérifier le service « Pare-feu Windows Defender » (MpsSvc).", RELEVES_PARE_FEU_MUET / 2),
        ..Default::default()
    }
}

/// REP-004, isolation qui ne peut plus être vérifiée (pur, testé)
pub fn alerte_isolation_non_verifiable(cible: &str) -> Alerte {
    Alerte {
        regle: crate::regles::REP_004.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Alerte".into(),
        processus: "deR4Tizer".into(),
        chemin: cible.into(),
        destination: "isolation d'un programme".into(),
        raisons: format!("Isolation non vérifiable : le chemin isolé ({cible}) est illisible depuis {} relevés de 5 min (un dossier peut avoir été fermé au \
            service). Un détournement ne peut pas être exclu. Les règles de pare-feu sont gardées. Décision humaine : vérifier les droits du dossier \
            et le programme, puis « Libérer » ou garder l'isolation.", RELEVES_ILLISIBLES),
        ..Default::default()
    }
}

/// REP-004 (pur, testé)
pub fn alerte_isolation_detournee(cible: &str, vers: &str) -> Alerte {
    Alerte {
        regle: crate::regles::REP_004.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        processus: "deR4Tizer".into(),
        chemin: cible.into(),
        destination: "isolation d'un programme".into(),
        raisons: format!("Isolation détournée : le chemin isolé ({cible}) mène maintenant à {vers} (dossier remplacé par une jonction, \
            ou fichier par un lien). Les règles de pare-feu sont gardées, jamais levées automatiquement : elles peuvent couper le \
            réseau de {vers}. Décision humaine : « Libérer » si ce programme ne doit pas être coupé, puis retrouver le programme \
            isolé et l'isoler de nouveau."),
        ..Default::default()
    }
}

pub fn alerte_panique_incertaine() -> Alerte {
    Alerte {
        regle: crate::regles::REP_003.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        processus: "deR4Tizer".into(),
        chemin: "poste".into(),
        destination: "mode panique".into(),
        raisons: "Mode panique : état incertain, hors d'une commande de deR4Tizer (une règle « deR4Tizer PANIQUE » ou le drapeau manque). \
            Internet n'est peut-être plus coupé. Récupération : « Rétablir Internet » dans deR4Tizer, puis réactiver si besoin ; service arrêté : \
            supprimer les règles « deR4Tizer PANIQUE » du pare-feu".into(),
        ..Default::default()
    }
}

/// REP-003 : le mode panique n'a pas été posé, ou pas retiré ; jamais un état moitié posé passé sous silence (pur, testé)
pub fn alerte_panique(activer: bool, erreur: &str, etat: reponse::EtatPanique) -> Alerte {
    Alerte {
        regle: crate::regles::REP_003.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        processus: "deR4Tizer".into(),
        chemin: "poste".into(),
        pid: None,
        destination: "mode panique".into(),
        raisons: format!("{} ({erreur}). État effectif : {}. {}",
            if activer { "Mode panique NON activé : Internet n'est pas coupé" } else { "Mode panique NON désactivé" },
            etat.texte(),
            if etat == reponse::EtatPanique::Incertaine {
                "Récupération : « Rétablir Internet » dans deR4Tizer ; service arrêté : supprimer les règles « deR4Tizer PANIQUE » du pare-feu"
            } else if activer {
                "Aucune règle n'est restée : le poste est dans l'état d'avant"
            } else {
                ""
            }),
        ..Default::default()
    }
}

/// Signataire d'un exécutable, mis en cache par chemin et date de modification ; un échec est gardé tant que le fichier
/// ne change pas (cycle de surveillance, sous le verrou : pas de nouvelle vérification à chaque tour)
pub(crate) fn signataire_cache(cache: &mut HashMap<String, String>, notre: &str, chemin: &str) -> String {
    signataire_cache_a(cache, notre, chemin, maintenant_s(), u64::MAX)
}

/// Comme `signataire_cache`, mais un échec n'est gardé que 30 s (relevé des démarrages automatiques, relecture de #83,
/// R4-D1 : une vérification passagèrement impossible, au démarrage du PC par exemple, est refaite au relevé suivant au
/// lieu d'être confirmée par le cache ; limité à ce fil, la mesure du cycle ayant montré le coût d'une nouvelle
/// vérification toutes les 30 s sous le verrou)
pub(crate) fn signataire_cache_releve(cache: &mut HashMap<String, String>, notre: &str, chemin: &str) -> String {
    signataire_cache_a(cache, notre, chemin, maintenant_s(), 30)
}

fn maintenant_s() -> u64 {
    SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `signataire_cache` à une heure donnée (secondes), un échec gardé `duree_echec` secondes, pour les tests
pub(crate) fn signataire_cache_a(cache: &mut HashMap<String, String>, notre: &str, chemin: &str, maintenant: u64, duree_echec: u64) -> String {
    signataire_cache_avec(cache, notre, chemin, maintenant, duree_echec, &natif::signataire_a_echeance, &natif::catalogue_a_echeance)
}

type LectureSignature<'a> = &'a dyn Fn(&str) -> Result<Option<String>, natif::HorsDelai>;
type LectureCatalogue<'a> = &'a dyn Fn(&str) -> Result<bool, natif::HorsDelai>;

pub(crate) fn signataire_cache_avec(cache: &mut HashMap<String, String>, notre: &str, chemin: &str, maintenant: u64, duree_echec: u64,
                                    signature: LectureSignature, catalogue: LectureCatalogue) -> String {
    if chemin.is_empty() {
        return "?".into();
    }
    // Nos propres exécutables (non signés tant qu'il n'y a pas de certificat de signature de code) : reconnus
    // par leur empreinte SHA-256, pas par leur dossier, pour qu'un autre fichier posé à côté ne soit pas approuvé
    let _ = notre;
    let nom = Path::new(chemin).file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if nom == "der4tizersvc.exe" || nom == "der4tizer.exe" {
        static NOS: OnceLock<HashSet<String>> = OnceLock::new();
        let nos = NOS.get_or_init(|| {
            let exe = std::env::current_exe().unwrap_or_default();
            [exe.clone(), exe.with_file_name("deR4Tizer.exe")].iter().filter_map(|p| crate::hygiene::empreinte_fichier(p)).collect()
        });
        // Le nom ne prouve rien : un programme peut le prendre et verrouiller son fichier
        if natif::empreinte_a_echeance(chemin).ok().flatten().is_some_and(|h| nos.contains(&h)) {
            return "deR4Tizer (empreinte vérifiée)".into();
        }
    }
    // Clé qu'un compte standard ne forge pas (identité par handle avec USN, à défaut empreinte), plus la date de
    // modification qu'il remet à l'identique après avoir remplacé le fichier (audit du 2026-11-23, B-2-01). Illisible :
    // vérification refaite à chaque appel, rien en cache
    let cle_sure = natif::cle_signature(chemin);
    let date = cle_sure.as_deref().map(natif::estampille).unwrap_or(0);
    let cle = cle_sure.clone().unwrap_or_default();
    if let Some(s) = cle_sure.as_ref().and_then(|_| cache.get(&cle)) {
        return s.clone();
    }
    // Un échec (signataire vide) n'est gardé que `duree_echec` secondes et tant que le fichier ne change pas. Une seule
    // clé d'échec par chemin, réécrite à chaque échec (relecture de #83, R5-D1 : pas d'accumulation dans le service)
    let cle_echec = format!("{chemin}|échec");
    if cle_sure.is_some() && cache.get(&cle_echec).is_some_and(|v| echec_recent(v, date, maintenant, duree_echec)) {
        return String::new();
    }
    // Lecture bloquée (S103-07) : pas de confiance, rien en cache, une seule ligne au journal ; le résultat tardif sera pris au prochain appel
    let cle_delai = format!("{chemin}|délai");
    let hors_delai = |cache: &mut HashMap<String, String>| {
        if cache.insert(cle_delai.clone(), String::new()).is_none() {
            commun::journal(&format!("signature de {chemin} : lecture hors délai, traitée comme non signée tant qu'elle ne répond pas"));
        }
        String::new()
    };
    let windows = natif::dossier_windows().to_lowercase();
    let lue = match signature(chemin) {
        Ok(l) => l,
        Err(_) => return hors_delai(cache),
    };
    let s = match lue {
        Some(nom) if nom.is_empty() => "signé".to_string(),
        Some(nom) => nom,
        // Fichiers système signés par catalogue, pas dans le fichier lui-même : empreinte vérifiée dans les
        // catalogues installés (C:\Windows\Tasks ou spool\drivers\color sont inscriptibles par tous)
        None if chemin.to_lowercase().starts_with(&windows) || dossier_microsoft(chemin) => match catalogue(chemin) {
            Ok(true) => "Windows (catalogue)".into(),
            Ok(false) => String::new(),
            Err(_) => return hors_delai(cache),
        },
        None => String::new(),
    };
    cache.remove(&cle_delai);
    // Gardé seulement si le fichier vérifié est encore celui de la clé (pas remplacé pendant la vérification)
    if cle_sure.is_none() || natif::cle_signature(chemin) != cle_sure {
        return s;
    }
    if s.is_empty() {
        cache.insert(cle_echec, format!("{date}|{maintenant}"));
    } else {
        cache.remove(&cle_echec);
        cache.insert(cle, s.clone());
    }
    s
}

/// Décision pure (testée) : l'échec noté (« date du fichier|heure de la vérification ») vaut-il encore pour ce fichier ?
/// Même date de modification, et vérifié il y a moins de `duree` secondes ; une horloge qui a reculé depuis la
/// vérification la fait refaire (relecture de #83, R6-D1)
pub(crate) fn echec_recent(valeur: &str, date: u64, maintenant: u64, duree: u64) -> bool {
    let Some((d, t)) = valeur.split_once('|') else { return false };
    d.parse() == Ok(date) && t.parse::<u64>().is_ok_and(|t| maintenant >= t && maintenant - t < duree)
}

/// Clé de déduplication d'une alerte de flux (pure, relecture de #110, F1) : un blocage différé par la garde part avec sa
/// propre alerte, après celle qui disait « retenu »
pub(crate) fn cle_flux(niveau: &str, chemin: &str, processus: &str, ip: &str, bloquee: bool) -> String {
    format!("{niveau}|{chemin}|{processus}|{ip}{}", if bloquee { "|bloquee" } else { "" })
}

pub(crate) fn cle_alerte(a: &Alerte) -> String {
    format!("{}|{}|{}|{}", a.niveau, a.chemin, a.destination, a.raisons.chars().take(40).collect::<String>())
}

fn message_coupure(n: usize) -> String {
    if n > 0 { format!(" ; {n} connexion(s) en cours coupée(s).") } else { ".".into() }
}

fn est_telemetrie(nom: &str) -> bool {
    commun::telemetrie().iter().flat_map(|(_, d)| d.iter()).any(|d| nom.eq_ignore_ascii_case(d) || nom.to_lowercase().ends_with(&format!(".{d}")))
}

/// Juge du résolveur : verdict du filtrage pour les catégories actives (verrou du filtrage seulement)
fn juge_filtrage(partage: &Arc<Partage>, actives: Vec<crate::filtrage::Categorie>) -> crate::dns_local::Juge {
    *partage.categories_filtrage.write().unwrap() = actives;
    let p = partage.clone();
    Arc::new(move |nom: &str| {
        let actives = p.categories_filtrage.read().unwrap().clone();
        match p.filtrage.read().unwrap().decider(nom, &actives) {
            crate::filtrage::Verdict::Bloque { categorie, liste } => {
                p.stats_filtrage.lock().unwrap().noter(maintenant_s(), commun::maintenant(), nom, categorie, &liste);
                true
            }
            _ => false,
        }
    })
}

/// États effectifs des réponses automatiques publiés dans etat.json (T-18), pur et testé : réglages en vigueur, échec de
/// la protection du dossier de données, registre des réponses mal formé (S308-01), dernier état de l'audit « Système de
/// fichiers » (`baseline::etat_audit_fichiers`, D1), listes du niveau 3 chargées (`menaces::niveau3_charges`) et état des collectes
/// (`collectes::instantane`, sans effet). Une collecte absente de l'instantané compte comme « Inconnue »
pub(crate) fn etat_reponses_auto(config: &commun::Config, echec_protection: bool, registre_illisible: bool, audit_fichiers: &str, niveau3: (usize, usize),
    etats: &[(Collecte, collectes::EtatPublie, bool)]) -> commun::EtatReponsesAuto {
    let etat = |c: Collecte| etats.iter().find(|(x, _, _)| *x == c).map(|(_, e, _)| e.clone()).unwrap_or(collectes::EtatPublie::Inconnue);
    commun::EtatReponsesAuto {
        rancongiciel: politique::etat_rancongiciel(config.reponse_auto_rancongiciel, registre_illisible, audit_fichiers, &etat(Collecte::Leurres), &etat(Collecte::JournalSecurite)).into(),
        blocage_listes: politique::etat_blocage_listes(config.blocage_auto_menaces, echec_protection, registre_illisible, niveau3, &etat(Collecte::Connexions)).into(),
    }
}

/// État du filtrage publié (PR 7.5a), sans l'heure ; l'appelant compare puis horodate
fn etat_filtrage(partage: &Arc<Partage>, config: &commun::Config) -> crate::filtrage::EtatFiltrage {
    use crate::filtrage_cartes as fc;
    let origine = fc::lire_origine().unwrap_or_default();
    let cartes: Vec<crate::filtrage::CartePubliee> = origine.iter()
        .map(|o| crate::filtrage::CartePubliee { nom: o.nom.clone(), reglee: fc::encore_sur_la_boucle(std::slice::from_ref(o)) }).collect();
    let resolveur = crate::dns_local::permanent_actif();
    let silence = crate::dns_local::en_silence();
    let contournees: Vec<String> = if resolveur && !silence { cartes.iter().filter(|c| !c.reglee).map(|c| c.nom.clone()).collect() } else { Vec::new() };
    // Cartes que l'activation réglerait (T-9), par le même relevé qu'elle : publiées tant que le résolveur ne tourne pas
    let cartes_a_regler: Vec<String> = if resolveur { Vec::new() } else { fc::releve_origine().map(|l| l.into_iter().map(|o| o.nom).collect()).unwrap_or_default() };
    let f = partage.filtrage.read().unwrap();
    let mut st = partage.stats_filtrage.lock().unwrap();
    let remise = RESTAURATION_EN_ATTENTE.load(Ordering::Acquire);
    let categories: Vec<String> = crate::filtrage::categories_actives(config).iter().map(|c| c.libelle().to_string()).collect();
    crate::filtrage::EtatFiltrage {
        mis_a_jour: String::new(),
        etat: crate::filtrage::libelle_etat(config.filtrage.actif, remise, resolveur, silence, &contournees),
        etat_code: crate::filtrage::code_etat(config.filtrage.actif, remise, resolveur, silence, &contournees, categories.is_empty()).into(),
        categories,
        cartes,
        cartes_a_regler,
        amonts: crate::dns_local::amonts_en_cours().iter().map(|a| a.to_string()).collect(),
        listes: crate::filtrage::listes_publiees(&f),
        par_categorie: st.par_categorie.clone(),
        par_liste: st.par_liste.clone(),
        derniers: st.derniers(maintenant_s()),
        autorises: config.filtrage.autorises.clone(),
        amont_choisi: crate::filtrage::amont_tiers(&config.filtrage.amont).map(|t| t.cle.to_string()).unwrap_or_default(),
        repli_tiers: REPLI_TIERS.load(Ordering::Acquire),
    }
}

/// Collecte FiltrageDns (PR 7.5a) : active quand le filtrage tourne, indisponible quand il est suspendu, désactivée sinon
fn noter_collecte_filtrage(config_actif: bool) {
    if !config_actif {
        collectes::desactivee(Collecte::FiltrageDns, "filtrage par nom de domaine non activé");
    } else if RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) {
        collectes::echec(Collecte::FiltrageDns, "remise des cartes en attente");
    } else if !crate::dns_local::permanent_actif() {
        collectes::echec(Collecte::FiltrageDns, "filtrage suspendu : résolveur local non lancé");
    } else if crate::dns_local::en_silence() {
        collectes::echec(Collecte::FiltrageDns, "filtrage suspendu : amont injoignable");
    } else {
        collectes::succes(Collecte::FiltrageDns);
    }
}

/// Alerte DNS-003 (audit de #164, S164-05) : une carte pointe sur la boucle locale mais un autre programme tient le port
/// 53 ; il répondrait aux résolutions du poste (pure, testée)
pub(crate) fn alerte_port_dns_tenu(pid: Option<u32>, chemin: &str, cartes: &[String]) -> Alerte {
    let qui = match pid {
        // PID lu sur le port 53, quelle que soit l'adresse (audit de #165, S165-01) : à confirmer avant d'arrêter le programme
        Some(p) if !chemin.is_empty() => format!("probablement le processus {p} ({chemin} ; adresse non vérifiée)"),
        Some(p) => format!("probablement le processus {p} (adresse non vérifiée)"),
        None => "un programme inconnu".into(),
    };
    Alerte {
        regle: crate::regles::DNS_003.into(), id: commun::nouvel_id(), heure: commun::maintenant(), niveau: "Critique".into(), score: 10,
        processus: if chemin.is_empty() { "inconnu".into() } else { chemin.to_string() }, pid, chemin: chemin.to_string(),
        destination: "127.0.0.1:53".into(),
        raisons: format!("Le port DNS de la boucle locale est tenu par {qui} alors que la carte {} pointe encore sur le résolveur de deR4Tizer : ce programme peut répondre à toutes les résolutions de noms du poste. Arrêtez-le, puis rendez la carte (README, procédure manuelle) ou réactivez le filtrage.", cartes.join(", ")),
        ..Default::default()
    }
}

/// Seul point d'écriture de config.json par le service (relecture de #173, D3) : en échec de la protection du
/// dossier, la configuration en mémoire est celle par défaut ; l'écrire écraserait la configuration légitime. Les
/// commandes refusent en amont, avec un message clair ; cette garde couvre toute écriture, présente et future. De même
/// pour une configuration présente mais non chargée (C-3)
fn ecrire_config(config: &commun::Config) -> Result<(), String> {
    if commun::echec_protection().is_some() {
        return Err("protection du dossier de données en échec : configuration non enregistrée".into());
    }
    if configuration_non_chargee() {
        return Err(CONFIG_NON_CHARGEE.into());
    }
    commun::ecrire("config.json", config)
}

/// config.json présent mais non chargé au démarrage (C-3) : la configuration en mémoire est celle par défaut jusqu'au
/// prochain démarrage, même si le fichier redevient lisible entre-temps (l'écrire alors remplacerait la vraie)
static CONFIG_NON_CHARGEE_AU_DEMARRAGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Configuration au démarrage (C-3) : absente, valeurs par défaut ; présente mais non chargée après les essais bornés de
/// commun::lire_etat, valeurs par défaut ET aucune réécriture jusqu'au prochain démarrage (page Santé, SAN-014)
fn charger_config() -> commun::Config {
    match commun::lire_etat::<commun::Config>("config.json") {
        commun::Lu::Valeur(c) => c,
        commun::Lu::Absent => Default::default(),
        commun::Lu::NonCharge(raison) => {
            CONFIG_NON_CHARGEE_AU_DEMARRAGE.store(true, std::sync::atomic::Ordering::Relaxed);
            commun::journal(&format!("configuration présente mais non chargée ({raison}) : valeurs par défaut, config.json jamais réécrit jusqu'au prochain démarrage"));
            Default::default()
        }
    }
}

/// Configuration présente mais non chargée (C-3), protection du dossier vérifiée (en échec de la protection, la
/// configuration n'est jamais chargée : INT-001 le dit déjà)
pub(crate) fn configuration_non_chargee() -> bool {
    configuration_non_chargee_selon(CONFIG_NON_CHARGEE_AU_DEMARRAGE.load(std::sync::atomic::Ordering::Relaxed) || commun::non_charge("config.json"),
        commun::echec_protection().is_some())
}

/// Décision pure (C-3)
pub(crate) fn configuration_non_chargee_selon(non_charge: bool, echec_protection: bool) -> bool {
    non_charge && !echec_protection
}

const CONFIG_NON_CHARGEE: &str = "Configuration présente mais non chargée (illisible ou mal formée, voir le journal et la page Santé) : \
    réglages non enregistrés, pour ne pas remplacer la configuration par celle par défaut. Corrigez ou retirez config.json, puis redémarrez le service.";

/// Commande qui réécrit config.json : refusée tant que la configuration présente n'a pas été chargée (C-3)
fn refus_config_non_chargee() -> Option<Reponse> {
    configuration_non_chargee().then(|| Reponse::erreur(CONFIG_NON_CHARGEE))
}

/// Repli au portail captif en cours (résolveur tiers choisi mais injoignable, PR 7.6)
static REPLI_TIERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Amonts voulus : le résolveur tiers choisi (hors repli), sinon les serveurs d'origine des cartes
fn amonts_voulus(config: &commun::Config, origine: &[crate::filtrage_cartes::OrigineCarte]) -> Vec<std::net::IpAddr> {
    match crate::filtrage::amont_tiers(&config.filtrage.amont) {
        Some(t) if !REPLI_TIERS.load(Ordering::Acquire) => crate::filtrage::adresses_tiers(t),
        _ => amonts_origine(origine),
    }
}

/// Amonts du résolveur permanent : serveurs d'origine des cartes (boucle locale exclue), sans doublon, 4 au plus
fn amonts_origine(o: &[crate::filtrage_cartes::OrigineCarte]) -> Vec<std::net::IpAddr> {
    let mut l: Vec<std::net::IpAddr> = Vec::new();
    for ip in o.iter().flat_map(|c| c.dns4.iter().chain(c.dns6.iter())).filter_map(|s| s.parse().ok()).filter(crate::filtrage_cartes::amont_utilisable) {
        if !l.contains(&ip) && l.len() < 4 {
            l.push(ip);
        }
    }
    l
}

/// Silence de l'amont (mode permanent) : cartes rendues, port gardé ; la sonde les rebranchera
fn rappel_silence() -> Arc<dyn Fn() + Send + Sync> {
    Arc::new(|| {
        if let Some(o) = crate::filtrage_cartes::lire_origine() {
            if let Err(e) = crate::filtrage_cartes::restaurer_toutes(&o) {
                commun::journal(&format!("filtrage : cartes non rendues pendant le silence de l'amont ({e})"));
            }
        }
    })
}

/// Activation (PR 7.4) : refus (D7-5), origine relevée et enregistrée AVANT toute modification (échec fermé),
/// résolveur lancé et contrôlé, puis cartes réglées et vérifiées ; au moindre écart, tout est rendu
fn activer_filtrage(partage: &Arc<Partage>, config: &commun::Config) -> Result<String, String> {
    use crate::filtrage_cartes as fc;
    let _verrou = verrou_cartes();
    if RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) {
        return Err("Une remise des cartes est en attente (résolveur en simple relais) : désactivez d'abord le filtrage.".into());
    }
    if crate::dns_local::permanent_actif() {
        return Err("Le filtrage est déjà activé.".into());
    }
    if let Some(r) = fc::refus(&fc::suffixe_dns(), fc::strategie_dns()) {
        return Err(format!("Activation refusée : {r}"));
    }
    let origine = fc::releve_origine().map_err(|e| format!("Cartes réseau illisibles : {e}"))?;
    if origine.is_empty() {
        return Err("Aucune carte Ethernet ou Wi-Fi matérielle active (les cartes virtuelles, Hyper-V, WSL, Docker ou VPN, ne sont jamais réglées) : rien à régler.".into());
    }
    if let Some(o) = origine.iter().find(|o| fc::deja_reglee(o)) {
        return Err(format!("La carte « {} » est déjà réglée sur le résolveur local (activation précédente non rendue) : désactivez d'abord, ou rendez-la à la main (voir le README).", o.nom));
    }
    let amonts = amonts_origine(&origine);
    if amonts.is_empty() {
        return Err("Aucun serveur DNS d'origine sur les cartes : rien vers quoi relayer.".into());
    }
    commun::ecrire(fc::FICHIER, &origine).map_err(|e| format!("État d'origine des cartes non enregistré ({e}) : rien n'est modifié."))?;
    let actives = crate::filtrage::categories_actives(config);
    REPLI_TIERS.store(false, Ordering::Release);
    if let Err(e) = crate::dns_local::demarrer_permanent(!actives.is_empty(), juge_filtrage(partage, actives.clone()), amonts_voulus(config, &origine), rappel_silence()) {
        fc::effacer_origine();
        return Err(e);
    }
    if !crate::dns_local::repond_localement() {
        crate::dns_local::arreter_permanent();
        fc::effacer_origine();
        let tiers = crate::filtrage::amont_tiers(&config.filtrage.amont).map(|t| format!(" (amont choisi : {}, injoignable ? portail captif ? choisissez « résolveur de votre réseau » puis réactivez)", t.nom)).unwrap_or_default();
        return Err(format!("Le résolveur local ne répond pas au contrôle{tiers} : rien n'est modifié."));
    }
    if let Err(e) = fc::appliquer_toutes(&origine) {
        // Remise ratée elle aussi (B-3-01) : port et origine gardés tant qu'une carte pointe sur la boucle locale
        let sur_la_boucle: Vec<String> = origine.iter().filter(|o| fc::encore_sur_la_boucle(std::slice::from_ref(o))).map(|o| o.nom.clone()).collect();
        let (garder, m) = fc::apres_echec_reglage(&sur_la_boucle, &e);
        if garder {
            crate::dns_local::regler_filtrage_actif(false);
            RESTAURATION_EN_ATTENTE.store(true, Ordering::Release);
        } else {
            crate::dns_local::arreter_permanent();
            fc::effacer_origine();
        }
        return Err(m);
    }
    let noms: Vec<&str> = origine.iter().map(|o| o.nom.as_str()).collect();
    let amont = match crate::filtrage::amont_tiers(&config.filtrage.amont) {
        Some(t) => format!(" ; amont : {} (requêtes non bloquées envoyées à {})", t.nom, t.nom),
        None => " ; amont : le résolveur de votre réseau".into(),
    };
    Ok(format!("Filtrage activé : carte(s) {} réglée(s) sur le résolveur de deR4Tizer, serveurs actuels en secours ({}){amont} ; {}.",
        noms.join(", "), amonts.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "),
        if actives.is_empty() { "aucune catégorie active : rien n'est bloqué" } else { "catégories : listes chargées" }))
}

/// Désactivation : cartes rendues et vérifiées, PUIS résolveur arrêté ; si une carte n'est pas rendue, le résolveur
/// garde le port (préalable de l'audit de #161) et l'erreur est rendue
fn desactiver_filtrage() -> Result<String, String> {
    use crate::filtrage_cartes as fc;
    let _verrou = verrou_cartes();
    if let Some(o) = fc::lire_origine() {
        fc::restaurer_toutes(&o).map_err(|e| format!("Cartes non rendues, filtrage gardé (le résolveur garde le port 53) : {e}"))?;
    }
    crate::dns_local::arreter_permanent();
    fc::effacer_origine();
    RESTAURATION_EN_ATTENTE.store(false, Ordering::Release);
    Ok("Filtrage désactivé : cartes rendues à leur état d'origine, résolveur local arrêté.".into())
}

/// Démarrage du service : filtrage activé et origine enregistrée → résolveur relancé ; cartes réglées seulement s'il
/// tient le port et répond, sinon cartes rendues
fn reprendre_filtrage(partage: &Arc<Partage>, config: &commun::Config) {
    use crate::filtrage_cartes as fc;
    let _verrou = verrou_cartes();
    let Some(origine) = fc::lire_origine() else {
        if config.filtrage.actif {
            commun::journal("filtrage : activé mais état d'origine des cartes absent ; non repris (réactiver)");
        }
        return;
    };
    // Le port est pris AVANT toute remise ou tout réglage, et n'est relâché que lorsqu'aucune carte ne pointe plus sur la
    // boucle locale (audit de #164, S164-01). Filtrage non actif ou protection en échec : simple relais pendant la remise
    let reprendre = config.filtrage.actif && commun::echec_protection().is_none();
    let actives = if reprendre { crate::filtrage::categories_actives(config) } else { Vec::new() };
    let amonts = if reprendre { amonts_voulus(config, &origine) } else { amonts_origine(&origine) };
    let lie = crate::dns_local::demarrer_permanent(!actives.is_empty(), juge_filtrage(partage, actives), amonts, rappel_silence());
    if let Err(e) = &lie {
        // Port déjà pris par un autre programme : rien ne peut le tenir ; cartes rendues au mieux, origine gardée si une
        // carte reste sur la boucle locale
        let r = fc::restaurer_toutes(&origine);
        if r.is_ok() && !fc::encore_sur_la_boucle(&origine) && !reprendre {
            fc::effacer_origine();
        }
        let sur_la_boucle: Vec<String> = origine.iter().filter(|o| fc::encore_sur_la_boucle(std::slice::from_ref(o))).map(|o| o.nom.clone()).collect();
        if !sur_la_boucle.is_empty() {
            let moi = std::process::id();
            let pid = crate::natif::lister_udp().into_iter().find(|(port, p)| *port == 53 && *p != moi).map(|(_, p)| p);
            let chemin = pid.map(crate::natif::chemin_processus).unwrap_or_default();
            partage.alertes_externes.lock().unwrap().push(alerte_port_dns_tenu(pid, &chemin, &sur_la_boucle));
        }
        commun::journal(&format!("filtrage : résolveur local impossible à lancer au démarrage ({e}) ; cartes rendues : {}",
            r.err().unwrap_or_else(|| "faites".into())));
        return;
    }
    if !reprendre {
        match fc::restaurer_toutes(&origine) {
            Ok(()) if !fc::encore_sur_la_boucle(&origine) => {
                crate::dns_local::arreter_permanent();
                fc::effacer_origine();
                commun::journal("filtrage : non repris au démarrage ; cartes rendues à leur état d'origine");
            }
            r => {
                RESTAURATION_EN_ATTENTE.store(true, Ordering::Release);
                commun::journal(&format!("filtrage : cartes non rendues au démarrage ({}) ; le résolveur garde le port, nouvel essai par la sonde",
                    r.err().unwrap_or_else(|| "une carte pointe encore sur la boucle locale".into())));
            }
        }
        return;
    }
    let repris = if crate::dns_local::repond_localement() { fc::appliquer_toutes(&origine) } else { Err("l'amont ne répond pas encore".into()) };
    match repris {
        Ok(()) => commun::journal("filtrage : repris au démarrage, cartes réglées sur le résolveur local"),
        Err(e) => {
            // Cartes rendues EN TENANT le port ; la sonde les rebranchera quand l'amont répondra (S164-01, S164-03)
            let r = fc::restaurer_toutes(&origine);
            crate::dns_local::marquer_silence();
            commun::journal(&format!("filtrage : suspendu au démarrage ({e}) ; cartes rendues ({}), port gardé, nouvel essai par la sonde toutes les 5 minutes",
                r.err().unwrap_or_else(|| "faites".into())));
        }
    }
}

/// Remise des cartes en attente (démarrage sans filtrage actif, remise ratée) : le résolveur garde le port, la sonde
/// réessaie, et le relâche seulement quand aucune carte ne pointe plus sur la boucle locale
static RESTAURATION_EN_ATTENTE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Verrou des opérations sur les cartes (audit de #164, S164-04) : pris par l'activation, la désactivation, la reprise au
/// démarrage, l'arrêt et la sonde ; sous ce verrou, l'état est revérifié avant tout réglage
static CARTES: Mutex<()> = Mutex::new(());

fn verrou_cartes() -> std::sync::MutexGuard<'static, ()> {
    CARTES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sonde de l'amont : silence constaté → toutes les 5 minutes, un amont répond-il ? Si oui, cartes rebranchées
fn demarrer_sonde_filtrage(partage: &Arc<Partage>) {
    let p = partage.clone();
    let _ = std::thread::Builder::new().name("filtrage sonde".into()).spawn(move || {
        while !p.arret.load(Ordering::Relaxed) {
            noter_collecte_filtrage(commun::lire::<commun::Config>("config.json").is_some_and(|c| c.filtrage.actif) && commun::echec_protection().is_none());
            for _ in 0..300 {
                if p.arret.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) {
                let _verrou = verrou_cartes();
                if !RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) {
                    continue;
                }
                if let Some(o) = crate::filtrage_cartes::lire_origine() {
                    if crate::filtrage_cartes::restaurer_toutes(&o).is_ok() && !crate::filtrage_cartes::encore_sur_la_boucle(&o) {
                        crate::dns_local::arreter_permanent();
                        crate::filtrage_cartes::effacer_origine();
                        RESTAURATION_EN_ATTENTE.store(false, Ordering::Release);
                        commun::journal("filtrage : cartes enfin rendues à leur état d'origine ; résolveur local arrêté");
                    }
                }
                continue;
            }
            // Repli au portail captif (PR 7.6) : sondes hors du verrou, décision pure, bascule sous le verrou des cartes
            if crate::dns_local::permanent_actif() {
                if let (Some(config), Some(origine)) = (commun::lire::<commun::Config>("config.json"), crate::filtrage_cartes::lire_origine()) {
                    let tiers = crate::filtrage::amont_tiers(&config.filtrage.amont);
                    let en_repli = REPLI_TIERS.load(Ordering::Acquire);
                    let tiers_repond = tiers.is_some_and(|t| (!en_repli && !crate::dns_local::en_silence()) || crate::dns_local::sonder(&crate::filtrage::adresses_tiers(t)));
                    let reseau_repond = tiers.is_some() && !tiers_repond && crate::dns_local::sonder(&amonts_origine(&origine));
                    let decision = crate::filtrage::amont_tiers_repli(tiers.is_some(), en_repli, tiers_repond, reseau_repond);
                    if decision != crate::filtrage::Repli::Garder {
                        let _verrou = verrou_cartes();
                        // Relecture sous le verrou : configuration, origine et état peuvent avoir changé pendant les sondes
                        // (commande filtrageAmont, désactivation). Décision prise sur un autre amont : abandonnée (D1)
                        let (Some(config), Some(origine)) = (commun::lire::<commun::Config>("config.json"), crate::filtrage_cartes::lire_origine()) else { continue };
                        let toujours = crate::filtrage::amont_tiers(&config.filtrage.amont).map(|t| t.cle) == tiers.map(|t| t.cle);
                        if !toujours || !crate::dns_local::permanent_actif() || RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) || REPLI_TIERS.load(Ordering::Acquire) != en_repli {
                            continue;
                        }
                        // Tiers retiré de config.json à la main pendant un repli : l'amont est déjà le réseau. Oublier le repli
                        // suffit : ni rebranchement sans sonde, ni journal « tiers injoignable » (audit de #167, R-v2-1)
                        if tiers.is_none() {
                            REPLI_TIERS.store(false, Ordering::Release);
                            commun::journal("filtrage : résolveur tiers retiré de la configuration pendant un repli ; amont : DNS du réseau");
                            continue;
                        }
                        // Repli seulement avec un tiers choisi : sans tiers, l'amont est déjà le réseau (S167-02, boucle évitée)
                        REPLI_TIERS.store(decision == crate::filtrage::Repli::VersReseau && tiers.is_some(), Ordering::Release);
                        crate::dns_local::regler_amonts(amonts_voulus(&config, &origine));
                        if crate::dns_local::en_silence() && crate::filtrage_cartes::appliquer_toutes(&origine).is_ok() {
                            crate::dns_local::fin_silence();
                        }
                        commun::journal(if decision == crate::filtrage::Repli::VersReseau {
                            "filtrage : résolveur tiers injoignable (portail captif ?) ; repli sur le DNS du réseau"
                        } else {
                            "filtrage : le résolveur tiers répond de nouveau ; il redevient l'amont"
                        });
                        continue;
                    }
                }
            }
            if crate::dns_local::permanent_actif() && crate::dns_local::en_silence() && crate::dns_local::sonder(&crate::dns_local::amonts_en_cours()) {
                // Sonde (lente) hors du verrou ; état revérifié sous le verrou avant de rebrancher (S164-04)
                let _verrou = verrou_cartes();
                if !(crate::dns_local::permanent_actif() && crate::dns_local::en_silence()) || RESTAURATION_EN_ATTENTE.load(Ordering::Acquire) {
                    continue;
                }
                if let Some(o) = crate::filtrage_cartes::lire_origine() {
                    match crate::filtrage_cartes::appliquer_toutes(&o) {
                        Ok(()) => {
                            crate::dns_local::fin_silence();
                            commun::journal("filtrage : l'amont répond de nouveau ; cartes rebranchées sur le résolveur local");
                        }
                        Err(e) => commun::journal(&format!("filtrage : cartes non rebranchées après le silence ({e})")),
                    }
                }
            }
        }
    });
}

/// Filtrage : téléchargement puis chargement, hors du verrou du moniteur. En échec de la protection du dossier de
/// données : configuration ignorée, rien téléchargé ni chargé
fn mettre_a_jour_filtrage(p: &Arc<Partage>, dernier: &mut String) {
    // Un seul rechargement à la fois : passage horaire et commande filtrageCategories ne se croisent pas (audit de #165,
    // S165-02 : deux curl sur le même fichier temporaire)
    static RECHARGEMENT: Mutex<()> = Mutex::new(());
    let _un_seul = RECHARGEMENT.lock().unwrap_or_else(|e| e.into_inner());
    let echec = commun::echec_protection().is_some();
    let config: commun::Config = if echec { Default::default() } else { commun::lire("config.json").unwrap_or_default() };
    let actives = crate::filtrage::categories_actives(&config);
    if !echec {
        let base = crate::filtrage::Filtrage::nouveau(&crate::filtrage::hotes_proteges(&config));
        let _ = crate::filtrage::telecharger(&actives, base.protection());
    }
    let mut f = crate::filtrage::charger(&config, echec);
    let r = crate::filtrage::resume(&actives, &f);
    if r != *dernier {
        commun::journal(&r);
        *dernier = r;
    }
    // Autorisations relues sous le verrou du filtrage, au moment du remplacement : une commande filtrageAutoriser ou
    // filtrageRetirer passée pendant le téléchargement (jusqu'à 180 s par liste) n'est pas écrasée par la configuration
    // lue au début (audit de #160, S160-02). La commande écrit config.json avant de prendre ce verrou
    let mut g = p.filtrage.write().unwrap();
    // Relecture ratée : les autorisations posées par `charger` restent (audit de #160, S160-03 ; relecture, R50)
    if let Some(c) = (!echec).then(|| commun::lire::<commun::Config>("config.json")).flatten() {
        f.autoriser(&c.filtrage.autorises);
    }
    *g = f;
}

fn mettre_a_jour_menaces(p: &Arc<Partage>, forcer: bool) {
    let statuts = Menaces::telecharger(forcer);
    let nouvelles = Menaces::charger(&statuts);
    let i = &nouvelles.infos;
    let actives = |t: &str| i.sources.iter().filter(|s| s.type_ == t && !s.statut.starts_with("désactivée")).count();
    collectes::noter_listes(actives("IP"), i.total_ip + i.total_reseaux, actives("Domaines"), i.total_domaines);
    // Anciennes listes libérées hors du verrou d'écriture (le fil des listes tourne en arrière-plan, A-8-1 : il ne
    // retient pas les lecteurs pendant la libération)
    let anciennes = std::mem::replace(&mut *p.menaces.write().unwrap(), nouvelles);
    drop(anciennes);
}

// ------------------------------------------------------------ DNS

/// Active le journal DNS de Windows (s'il ne l'était pas), lit les 24 dernières heures puis s'abonne
fn demarrer_dns(partage: &Arc<Partage>) -> bool {
    let mut actif = evenements::journal_actif(JOURNAL_DNS).unwrap_or(false);
    if !actif && evenements::activer_journal(JOURNAL_DNS, true) {
        let _ = crate::commun::ecrire_fichier(commun::dossier().join(MARQUEUR_DNS), commun::maintenant());
        actif = true;
    }
    if !actif {
        commun::journal("impossible d'activer le journal DNS");
        collectes::echec(Collecte::JournalDns, "journal DNS-Client inactif et impossible à activer");
        return false;
    }
    let p = partage.clone();
    evenements::historique(JOURNAL_DNS, "*[System[EventID=3008 and TimeCreated[timediff(@SystemTime) <= 86400000]]]", &mut |xml| {
        let d = evenements::donnees(&xml);
        if let (Some(n), Some(r)) = (d.get("QueryName"), d.get("QueryResults")) {
            noter_dns(&p, n, r);
        }
    });
    let p = partage.clone();
    evenements::abonner(JOURNAL_DNS, "*[System[EventID=3008]]", Collecte::JournalDns, move |xml| {
        let d = evenements::donnees(&xml);
        if let Some(n) = d.get("QueryName") {
            traiter_dns(&p, n, d.get("QueryResults").map(|s| s.as_str()).unwrap_or(""));
        }
    })
}

/// Requête DNS vue en direct (journal DNS de Windows ou Sysmon) : vérifie le nom puis note les IP
fn traiter_dns(p: &Arc<Partage>, nom: &str, resultats: &str) {
    if nom.is_empty() {
        return;
    }
    let nom = nom.trim_end_matches('.');
    let alerte = alerte_dns(&p.menaces.read().unwrap(), nom);
    if let Some(a) = alerte {
        p.alertes_externes.lock().unwrap().push(a);
    }
    noter_dns(p, nom, resultats);
}

/// Décision pure (testée, DNS-001) : requête DNS vers un domaine des listes de menaces
pub(crate) fn alerte_dns(menaces: &crate::menaces::Menaces, nom: &str) -> Option<Alerte> {
    let m = menaces.chercher_domaine(nom)?;
    Some(Alerte {
        regle: crate::regles::DNS_001.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: "Critique".into(),
        score: 10,
        processus: "?".into(),
        destination: nom.into(),
        nom_dns: Some(nom.into()),
        raisons: format!("requête DNS vers un domaine MALVEILLANT connu ({})", m.source),
        ..Default::default()
    })
}

/// Indices d'une connexion, lus dans le cycle de surveillance (`score_flux`)
pub(crate) struct IndicesFlux<'a> {
    /// Source de la liste de menaces qui contient l'adresse ou le nom
    pub menace: Option<&'a str>,
    pub non_signe: bool,
    pub dossier_temporaire: bool,
    /// Texte « téléchargé depuis Internet… » et âge du fichier en jours
    pub origine: Option<(&'a str, u64)>,
    /// Motif suspect de la ligne de commande du processus
    pub suspicion_ligne: Option<&'a str>,
    pub nom_dns_connu: bool,
    pub navigateur_doh: bool,
    /// Éditeur connu pour joindre des adresses sans requête DNS (VPN, messagerie, jeu…)
    pub application_ip_directe: bool,
    /// Journal DNS lu récemment : l'absence de nom a un sens
    pub dns_lu: bool,
    /// Connexion déjà ouverte au démarrage du service
    pub preexistant: bool,
    /// Intervalle de la balise régulière, en secondes
    pub balise: Option<u64>,
    pub port: u16,
    pub telemetrie: bool,
    pub bloque: bool,
}

/// Décision pure (testée) : codes stables des indices d'une connexion, triés, pour le code de comportement des alertes de
/// connexion (empreinte des exceptions) ; jamais les textes des raisons, qui peuvent être retouchés
pub(crate) fn codes_flux(i: &IndicesFlux) -> String {
    let mut c: Vec<&str> = Vec::new();
    if i.menace.is_some() { c.push("menace"); }
    if i.non_signe { c.push("non-signe"); }
    if i.dossier_temporaire { c.push("dossier-temporaire"); }
    if i.origine.is_some() && i.non_signe { c.push("telecharge"); }
    if i.suspicion_ligne.is_some() { c.push("ligne-commande"); }
    if !i.nom_dns_connu && !i.navigateur_doh && !i.application_ip_directe && i.dns_lu && !i.preexistant { c.push("ip-directe"); }
    if i.balise.is_some() { c.push("balise"); }
    if !PORTS_COURANTS.contains(&i.port) { c.push("port-inhabituel"); }
    if i.telemetrie { c.push("telemetrie"); }
    c.sort_unstable();
    c.join("+")
}

/// Décision pure (testée, RES-001 et RES-002) : score et raisons d'une connexion, dans l'ordre affiché
pub(crate) fn score_flux(i: &IndicesFlux) -> (i32, Vec<String>) {
    let mut raisons: Vec<String> = Vec::new();
    let mut score = 0;
    if let Some(source) = i.menace {
        raisons.push(format!("MENACE CONNUE ({source})"));
        score += 10;
    }
    if i.non_signe {
        raisons.push("NON SIGNÉ".into());
        score += 3;
    }
    if i.dossier_temporaire {
        raisons.push("lancé depuis un dossier temporaire".into());
        score += 3;
    }
    if let Some((texte, age_jours)) = i.origine {
        if i.non_signe {
            raisons.push(texte.into());
            score += if age_jours < 2 { 3 } else { 2 };
        }
    }
    if let Some(s) = i.suspicion_ligne {
        raisons.push(s.into());
        score += 3;
    }
    if !i.nom_dns_connu {
        if i.navigateur_doh {
            raisons.push("IP sans DNS (navigateur, DoH probable)".into());
        } else if i.application_ip_directe {
            raisons.push("IP sans DNS (application connue : VPN, messagerie, notifications, jeu…)".into());
        } else if i.dns_lu && !i.preexistant {
            raisons.push("IP DIRECTE (aucune requête DNS)".into());
            score += 2;
        } else {
            raisons.push("nom DNS inconnu".into());
        }
    }
    if let Some(intervalle) = i.balise {
        let fort = i.non_signe || !i.nom_dns_connu;
        raisons.push(format!("balise régulière (nouvelle connexion toutes les ~{intervalle} s)"));
        score += if fort { 3 } else { 1 };
    }
    if !PORTS_COURANTS.contains(&i.port) {
        raisons.push(format!("port inhabituel {}", i.port));
        score += 1;
    }
    if i.telemetrie {
        raisons.push("télémétrie connue".into());
        score += 1;
    }
    if i.bloque {
        raisons.push("BLOQUÉ".into());
    }
    (score, raisons)
}

/// Décision pure (testée) : règle d'une connexion. Menace connue : RES-001, même pour une connexion déjà ouverte au
/// démarrage ; sinon nouvelle connexion au score suffisant, hors premier passage : RES-002
pub(crate) fn regle_flux(menace: bool, nouveau: bool, premier_passage: bool, score: i32) -> Option<&'static str> {
    if menace {
        Some(crate::regles::RES_001)
    } else if nouveau && !premier_passage && score >= commun::SEUIL_ALERTE {
        Some(crate::regles::RES_002)
    } else {
        None
    }
}

/// Nombre maximal d'adresses signalées partagées avec trafic.rs (T-19)
pub const MAX_IPS_SIGNALEES: usize = 500;

/// Décision pure (testée, T-19) : adresses IPv4 des connexions signalées, au même seuil que l'onglet « Suspectes » de la
/// page Connexions (score au seuil d'alerte, ou menace connue) ; sans doublon, MAX_IPS_SIGNALEES au plus. IPv6 et texte
/// qui n'est pas une adresse ignorés (la carte est en IPv4)
pub fn ips_signalees(flux: &[FluxInfo]) -> Vec<std::net::Ipv4Addr> {
    let mut vues = HashSet::new();
    flux.iter()
        .filter(|f| f.score >= commun::SEUIL_ALERTE || f.raisons.contains("MENACE"))
        .filter_map(|f| f.ip.parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| vues.insert(*ip))
        .take(MAX_IPS_SIGNALEES)
        .collect()
}

/// Décision pure (testée, audit du 2026-11-23, B-1-01) : une connexion ouverte au démarrage du service ne garde la marque
/// « préexistante » (sans indice « IP DIRECTE ») que tant qu'elle reste ouverte ; fermée puis rouverte, elle est nouvelle.
/// Table bornée par les connexions ouvertes ; une lecture de la table TCP en échec (liste vide) ne purge rien
pub(crate) fn purger_preexistants(preexistants: &mut HashSet<String>, ouvertes: &HashSet<String>, lecture_ok: bool) {
    if lecture_ok {
        preexistants.retain(|k| ouvertes.contains(k));
    }
}

/// Décision pure (testée, RES-003) : première connexion d'un programme signalée, sauf en apprentissage et au premier
/// passage (connexions déjà ouvertes au démarrage du service)
pub(crate) fn premiere_connexion_signalee(apprentissage: bool, premier_passage: bool) -> bool {
    !apprentissage && !premier_passage
}

/// Décision pure (testée, RES-004) : réseau public apparu sur une carte réseau depuis le relevé précédent. PR 3.8 :
/// comparé réseau par réseau ; avant, seul un nombre d'adresses en hausse alertait, et une adresse publique qui en
/// remplaçait une autre passait inaperçue. Une adresse IPv4 est son propre réseau ; une adresse IPv6 compte par son
/// préfixe /64 : les adresses temporaires que Windows renouvelle chaque jour dans le même préfixe ne sont pas une
/// exposition nouvelle (relecture de #87, D1)
pub(crate) fn alerte_adresses_publiques(avant: &[String], apres: &[String]) -> Option<Alerte> {
    let connus: Vec<String> = avant.iter().map(|a| reseau_public(a)).collect();
    if !apres.iter().any(|a| !connus.contains(&reseau_public(a))) {
        return None;
    }
    Some(Alerte {
        regle: crate::regles::RES_004.into(),
        id: commun::nouvel_id(), heure: commun::maintenant(), niveau: "Alerte".into(), score: 4, processus: "Windows".into(),
        destination: "carte réseau".into(),
        raisons: format!("PC EXPOSÉ À INTERNET : adresse publique directement sur le PC ({})", apres.join(", ")),
        ..Default::default()
    })
}

/// Décision pure (testée, SYS-001) : relevé de l'empreinte du fichier hosts, comparé à la dernière connue, qui est
/// mise à jour. Nos propres écritures (blocages par nom) mettent l'empreinte connue à jour aussitôt, et ne passent donc
/// pas ici. PR 3.10 : un relevé illisible (empreinte vide) ne déclenche rien et garde l'empreinte connue, pour qu'un
/// changement fait pendant la panne soit signalé dès le retour du fichier ; avant, l'alerte partait à tort à la panne
/// et au retour. Fichier illisible au démarrage : le premier relevé lisible devient la référence, sans alerte
pub(crate) fn relever_hosts(connue: &mut String, actuelle: String) -> Option<Alerte> {
    if actuelle.is_empty() {
        return None;
    }
    let a = alerte_hosts(connue, &actuelle);
    *connue = actuelle;
    a
}

/// Empreinte du fichier hosts changée depuis la dernière connue (référence inconnue : rien)
pub(crate) fn alerte_hosts(connue: &str, actuelle: &str) -> Option<Alerte> {
    if actuelle == connue || connue.is_empty() {
        return None;
    }
    Some(Alerte {
        regle: crate::regles::SYS_001.into(),
        id: commun::nouvel_id(), heure: commun::maintenant(), niveau: "Alerte".into(), score: 3,
        processus: "?".into(), destination: "fichier hosts".into(),
        raisons: "le fichier hosts a été modifié par un autre programme".into(), ..Default::default()
    })
}

/// Réseau d'une adresse publique relevée par `parefeu::adresses_publiques` (« adresse (carte) ») : l'adresse IPv4
/// elle-même, le préfixe /64 d'une adresse IPv6, sans le nom de la carte (relecture de #87, R2-D1 : l'adresse est lue
/// avant le premier espace) ; un texte illisible est gardé tel quel
fn reseau_public(releve: &str) -> String {
    let adresse = releve.split(' ').next().unwrap_or(releve);
    match adresse.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        _ => adresse.to_string(),
    }
}

fn noter_dns(p: &Arc<Partage>, nom: &str, resultats: &str) {
    let mut dns = p.dns.lock().unwrap();
    if dns.len() > 50_000 {
        dns.clear();
    }
    for jeton in resultats.split(';') {
        let j = jeton.trim();
        let j = j.strip_prefix("type:").map(|r| r.trim_start().trim_start_matches(|c: char| c.is_ascii_digit()).trim_start()).unwrap_or(j);
        let j = j.strip_prefix("::ffff:").unwrap_or(j);
        if let Ok(ip) = j.parse::<IpAddr>() {
            dns.insert(ip.to_string(), nom.trim_end_matches('.').to_string());
        }
    }
}

/// Désinstallation : retire tous les blocages et désactive le journal DNS s'il l'avait activé
pub fn nettoyer() {
    // Comptes rendus laissés dans %SystemRoot%\Temp par les versions et passages précédents (audit du 2026-11-23,
    // A-6-4) : les seuls à nous (nom, propriétaire SYSTEM, un lien physique, par handle) et vieux d'une heure au moins ;
    // ceux de cette désinstallation (arrêt du service juste avant, nettoyage écrit plus bas) restent à lire
    let (retires, laisses) = natif::retirer_comptes_rendus_systeme();
    println!("Comptes rendus deR4Tizer de %SystemRoot%\\Temp : {retires} retiré(s), {laisses} laissé(s) (récents, ou propriétaire ou nature non vérifiés).");
    // Dossier de données (N-01) : tenu jusqu'à la fin, avec la règle de S-05 ; refusé (ou lien) : rien n'y est lu ni supprimé, c'est
    // dit, et ce qui n'en dépend pas est fait quand même
    let tenue = crate::protection::tenir_racine_nettoyage();
    let permis = matches!(tenue, Ok(Some(_)));
    if !permis {
        reponse::ignorer_drapeau_panique();
    }
    // Filtrage (PR 7.4) : cartes rendues à leur état d'origine (le service est arrêté : il les a normalement déjà rendues)
    if let Some(o) = permis.then(crate::filtrage_cartes::lire_origine).flatten() {
        match crate::filtrage_cartes::restaurer_toutes(&o) {
            Ok(()) => {
                println!("Cartes réseau rendues à leur état d'origine (filtrage).");
                if let Err(e) = crate::filtrage_cartes::effacer_origine_dans(commun::dossier()) {
                    println!("Origine des cartes réseau : {e}");
                }
            }
            Err(e) => println!("Cartes réseau non rendues ({e}) : voir la procédure manuelle du README."),
        }
    }
    crate::relance::compte_rendu("retirée", crate::relance::retirer());
    // Dossier de travail de la mise à jour (Program Files) : inconnu du paquet MSI, retiré ici
    match fs::remove_dir_all(crate::maj::dossier_travail()) {
        Ok(()) => println!("Dossier de mise à jour supprimé."),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => println!("Dossier de mise à jour : {e}"),
    }
    let blocages: Vec<Blocage> = permis.then(|| commun::lire("blocages.json")).flatten().unwrap_or_default();
    let cibles: Vec<String> = blocages.iter().filter(|b| b.type_ == "parefeu").map(|b| b.cible.clone()).collect();
    // Retrait des règles à échéance : un pare-feu figé ne bloque pas la désinstallation (relecture de #123, D1)
    let texte = match reponse::avec_echeance(&NETTOYAGE_REGLES, Duration::from_secs(60), move || {
        let n: usize = cibles.iter().map(|c| blocage::supprimer_regle(c)).sum();
        (n, blocage::supprimer_groupe_detail())
    }) {
        Some((n, detail)) => texte_retrait_regles(n, &detail),
        None => "Règles de pare-feu : le pare-feu ne répond pas en 60 s ; les règles du groupe deR4Tizer sont à retirer à la main (Pare-feu Windows avancé).".into(),
    };
    println!("{texte}");
    // Audit de lecture posé dans les profils (A-6-4) : retiré par handle, nos seules entrées ; dit dans le même compte rendu
    let audit = crate::vol_donnees::retirer_audit();
    println!("{audit}");
    let texte = format!("{texte}\r\n{audit}");
    let texte = match &tenue {
        Err(e) => {
            let refus = texte_racine_refusee(e);
            println!("{refus}");
            format!("{texte}\r\n{refus}")
        }
        Ok(_) => texte,
    };
    // L'action du MSI ignore la sortie : une règle restée, peut-être celle du mode panique, est écrite là où elle se lit
    // (audit de #124, S124-02)
    compte_rendu_nettoyage(&texte);
    match blocage::lignes_hors_bloc() {
        Ok((_, bloc)) if !bloc.is_empty() => match blocage::ecrire_bloc_hosts(&[]) {
            Ok(()) => println!("Bloc deR4Tizer retiré du fichier hosts."),
            // Dit là où il se lit (N-02) : racine non vérifiée, la sauvegarde du fichier hosts ne s'écrit pas
            Err(e) => {
                println!("Fichier hosts : {e}");
                compte_rendu_nettoyage(&format!("Fichier hosts : bloc deR4Tizer laissé ({e}), domaines encore bloqués : à retirer à la main."));
            }
        },
        Ok(_) => println!("Aucun bloc deR4Tizer dans le fichier hosts."),
        Err(e) => {
            println!("Fichier hosts : {e}");
            compte_rendu_nettoyage(&format!("Fichier hosts illisible ({e}) : un bloc deR4Tizer peut y rester, à retirer à la main."));
        }
    }
    // Leurres anti-rançongiciel et mode panique
    let mut leurres: Vec<hygiene::Leurre> = permis.then(|| commun::lire(hygiene::FICHIER_LEURRES)).flatten().unwrap_or_default();
    leurres.extend(permis.then(|| commun::lire::<Vec<hygiene::Leurre>>("leurres.json")).flatten().unwrap_or_default());
    // Par handle, sans suivre de lien, sous l'identité du propriétaire du profil quand il a une session
    // Dossiers redirigés (OneDrive, A-7-2) compris : chaque leurre garde le SID de son propriétaire
    let n = hygiene::retirer_leurres(&leurres);
    println!("Fichiers leurres supprimés : {n}.");
    // Pare-feu muet : le retrait est tenté quand même, avec une échéance (D6-7 ; audit de #122). Avec le retrait des
    // règles plus haut, à échéance lui aussi, aucun appel au pare-feu ne bloque la désinstallation : 100 s au pire
    if reponse::rafraichir_etat_panique() != Some(reponse::EtatPanique::Inactive) {
        if let Ok(a) = autorisation_humaine(Action::FinPanique) {
            match reponse::avec_echeance(&NETTOYAGE_PANIQUE, Duration::from_secs(30), move || execution::panique(&a, false, &[])) {
                Some(Ok(_)) => println!("Mode panique désactivé."),
                Some(Err(e)) => println!("Mode panique : {e}"),
                None => println!("Mode panique : le pare-feu ne répond pas en 30 s ; le drapeau reste. Il part avec le dossier de données ; \
                    avec GARDER_DONNEES=1, il est gardé : après une réinstallation, l'état est « incertain » et l'interface offre « Rétablir Internet »"),
            }
        }
    }
    if let Some(ligne) = nettoyer_marqueur_dns(commun::dossier(), permis, &|| evenements::activer_journal(JOURNAL_DNS, false)) {
        println!("{ligne}");
    }
    drop(tenue);
}

/// Dossier de données refusé au nettoyage : ce qui n'a pas pu être fait (pur)
pub fn texte_racine_refusee(raison: &str) -> String {
    format!("Dossier de données : rien n'y a été lu ni supprimé par ce nettoyage ({raison}). Restent, s'il y en avait : fichiers leurres, réglages DNS des \
        cartes posés par le filtrage, journal DNS de Windows activé par deR4Tizer, marque du mode panique.")
}

const MARQUEUR_DNS: &str = "journal-dns-active-par-deR4Tizer";

/// Journal DNS de Windows rendu à son état d'avant deR4Tizer (`couper`) si `racine` a le marqueur, puis marqueur retiré ;
/// ligne à dire. `permis` : racine lisible par le nettoyage ; sinon rien n'est lu. Marqueur lu par la lecture contrôlée, retiré par
/// son handle vérifié (N-01)
pub fn nettoyer_marqueur_dns(racine: &Path, permis: bool, couper: &dyn Fn() -> bool) -> Option<String> {
    if !permis {
        return Some("Journal DNS de Windows : marqueur non lu, réglage laissé tel quel.".into());
    }
    let marqueur = racine.join(MARQUEUR_DNS);
    match crate::protection::marque_presente(&marqueur) {
        Ok(true) if couper() => Some(match crate::protection::supprimer_verifie(&marqueur) {
            Ok(()) => "Journal DNS de Windows désactivé (il l'était avant deR4Tizer).".into(),
            Err(e) => format!("Journal DNS de Windows désactivé (il l'était avant deR4Tizer) ; marqueur : {e}"),
        }),
        Ok(_) => None,
        Err(e) => Some(format!("Journal DNS de Windows : marqueur refusé ({e}), réglage laissé tel quel.")),
    }
}

/// Décision du blocage automatique d'une adresse des listes de menaces : source du niveau 3 (Spamhaus DROP, Feodo
/// Tracker, quel que soit le réglage « listes restreintes »), réglage actif, et jamais en échec de la protection du
/// dossier de données (les listes y sont rangées : aucune réponse automatique alimentée par des fichiers dont la
/// protection n'est pas vérifiée)
pub fn decision_blocage_liste(menace: &crate::menaces::Correspondance, actif: bool, echec_protection: bool) -> Decision {
    let contexte = Contexte { echec_protection, blocage_menaces: actif, ..Default::default() };
    politique::decider(Action::BloquerIp, Declencheur::Automatique(SourceAuto::Liste { niveau3: menace.auto }), &contexte)
}

/// Durée d'un blocage automatique : 7 jours pour les listes, 24 h pour l'IPS, plus sujet aux faux positifs (D6-4)
pub fn duree_blocage_auto(genre: Genre) -> u64 {
    if genre == Genre::BlocageIps { 86_400 } else { 7 * 86_400 }
}

/// Décision pure : pose `fin` sur les blocages automatiques sans échéance ; renvoie leur nombre
/// `fin` : 7 jours ; `fin_ips` : 24 h, pour un blocage de l'IPS (audit de #115, S115-05)
pub fn poser_echeances_manquantes(blocages: &mut [Blocage], fin: &str, fin_ips: &str) -> usize {
    let mut n = 0;
    for b in blocages.iter_mut().filter(|b| b.expire.is_empty() && blocage_pose_automatiquement(b)) {
        b.expire = if b.raison.starts_with("IPS : ") { fin_ips } else { fin }.to_string();
        n += 1;
    }
    n
}

/// Commande d'un administrateur : l'action passe par la décision, comme les autres
fn autorisation_humaine(action: Action) -> Result<Autorisation, Reponse> {
    match politique::decider(action, Declencheur::Humain, &Contexte::default()) {
        Decision::Autorisee(a) => Ok(a),
        Decision::Refusee(r) | Decision::AlerteSeulement(r) => Err(Reponse::erreur(r)),
    }
}

/// Blocage posé par le service (listes, IPS) : le lever à la main est une décision humaine contraire. Un blocage manuel
/// n'a pas d'échéance ni ce motif
pub fn blocage_pose_automatiquement(b: &Blocage) -> bool {
    b.type_ == "parefeu" && (!b.expire.is_empty() || b.raison.starts_with("blocage automatique") || b.raison.starts_with("IPS : "))
}

/// Blocages automatiques à lever : durée écoulée, ou adresse hors des listes du niveau 3 (si elles sont toutes chargées)
pub fn blocages_a_lever(blocages: &[Blocage], maintenant: &str, listes_chargees: bool, listee: impl Fn(&str) -> bool) -> Vec<(String, String, &'static str)> {
    blocages.iter().filter_map(|b| {
        if !b.expire.is_empty() && b.expire.as_str() < maintenant {
            Some((b.type_.clone(), b.cible.clone(), "durée écoulée"))
        } else if listes_chargees && b.raison.starts_with("blocage automatique") && !listee(&b.cible) {
            Some((b.type_.clone(), b.cible.clone(), "adresse hors des listes du niveau 3"))
        } else {
            None
        }
    }).collect()
}

/// Éditeurs dont les applications contactent normalement des adresses IP sans requête DNS (VPN, messageries,
/// canaux de notification, jeux) : le critère « IP directe » ne les pénalise pas. Nom EXACT du signataire
/// (sans casse ni ponctuation) ; pas d'outils de prise en main à distance (TeamViewer, AnyDesk : arnaques au
/// faux support technique)
pub fn ip_directe_normale(signataire: &str) -> bool {
    const EDITEURS: &[&str] = &[
        "Proton AG", "Proton Technologies AG", "WireGuard LLC", "OpenVPN Inc.", "Tefincom S.A.", "Nord Security", "Tailscale Inc.",
        "Mullvad VPN AB", "Express Technologies Ltd.", "Private Internet Access, Inc.", "Cloudflare, Inc.",
        "Microsoft Corporation", "Microsoft Windows", "Google LLC", "Apple Inc.", "Mozilla Corporation", "Brave Software, Inc.",
        "Valve Corp.", "Blizzard Entertainment, Inc.", "Riot Games, Inc.", "Epic Games Inc.", "Electronic Arts, Inc.",
        "Discord Inc.", "Zoom Video Communications, Inc.", "Spotify AB", "WhatsApp LLC", "Meta Platforms, Inc.",
        "Telegram FZ-LLC", "Signal Messenger, LLC",
    ];
    crate::vol_donnees::editeur_correspond(signataire, EDITEURS)
}
