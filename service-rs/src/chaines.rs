//! Arbre des processus et score cumulé (à la manière du « Storyline » des EDR) : chaque signal
//! (flux suspect, ligne de commande, vol de données…) est rattaché à son processus, puis on remonte
//! la chaîne des parents jusqu'à une racine (Explorateur, service…). Le score de la chaîne est la somme
//! des signaux de tous ses processus : une suite d'actions banales prises une à une devient visible.
//!
//! Audit du 2026-11-23, T-1 (faux positifs sur un poste de développement) : chaque processus porte son heure de
//! création (TimeCreated du 4688, au 100 ns près ; à défaut l'heure où la liste l'a vu pour la première fois, qui la
//! suit toujours) et l'heure où il a été vu terminé. Un parent n'est retenu que s'il est né avant l'enfant et vivait à
//! sa création : un PID de parent réutilisé (entrée gardée une heure) ne rattache plus un enfant à un inconnu. Un PID
//! repris repart sans signaux, même à nom égal. Les programmes lancés par le service sortent des chaînes.
//!
//! Audit du 2026-11-29 : l'ancien porteur d'un PID repris, parent d'un processus suivi, garde sa place et ses signaux sous
//! une clé à lui (`Cle`, D-13) ; une liste illisible ne termine personne (D-14) ; l'identité et l'entité d'une chaîne sont
//! figées à sa première alerte, tant que sa tête est gardée (D-15).

use crate::commun::{self, Alerte};
use crate::natif::InfoListe;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};

/// Noms des candidats racines : leur chemin est lu par `maj` (le nom seul ne décide rien, voir RACINES_CHEMINS)
const RACINES: &[&str] = &[
    "explorer", "services", "svchost", "wininit", "winlogon", "userinit", "smss", "csrss", "sihost", "runtimebroker", "taskhostw",
];

/// Processus où s'arrête la remontée : lanceurs du système, pas des maillons d'attaque, par chemin EXACT relatif au
/// dossier Windows. Avant, le nom suffisait : un svchost.exe ou taskhostw.exe déposé dans un dossier temporaire coupait
/// la chaîne et chaque étape restait seule avec son signal (audit du 2026-11-23, A-7-5). Chemin inconnu : pas une racine
const RACINES_CHEMINS: &[&str] = &[
    "explorer.exe", r"system32\services.exe", r"system32\svchost.exe", r"system32\wininit.exe", r"system32\winlogon.exe",
    r"system32\userinit.exe", r"system32\smss.exe", r"system32\csrss.exe", r"system32\sihost.exe", r"system32\runtimebroker.exe",
    r"system32\taskhostw.exe",
];

/// Remontée bornée (garde contre une chaîne géante quand des chemins manquent ; l'arbre réel est bien moins profond)
const PROFONDEUR_MAX: usize = 32;

/// Décision pure (testée) : ce programme est-il une racine des chaînes ? Seulement par son chemin exact sous le dossier
/// Windows (casse ignorée) ; chemin vide ou ailleurs : non (sens prudent, la chaîne continue)
pub(crate) fn racine(chemin: &str, dossier_windows: &str) -> bool {
    crate::reponse::chemin_exact_sous_windows(chemin, dossier_windows, RACINES_CHEMINS)
}
const SEUIL_CHAINE: i32 = 12;
const DUREE_SIGNAL: Duration = Duration::from_secs(3600);

/// Clé d'un processus dans l'arbre (D-13) : le PID pour son porteur présent ; pour un ancien porteur gardé, un numéro
/// d'ordre (à partir de 1) au-dessus des 32 bits du PID
pub(crate) type Cle = u64;

fn cle(pid: u32) -> Cle {
    Cle::from(pid)
}

/// PID d'une clé (les 32 bits bas), porteur présent ou ancien
fn pid_de(cle: Cle) -> u32 {
    (cle & Cle::from(u32::MAX)) as u32
}

/// Ancien porteur d'un PID repris ?
fn est_ancien(cle: Cle) -> bool {
    cle > Cle::from(u32::MAX)
}

/// Anciens porteurs gardés au plus (D-13, mémoire bornée) : au-delà, le plus ancien sans signal est retiré (à défaut, le
/// plus ancien), compté dans mesures.json sous « chaines.anciens_retires »
pub(crate) const ANCIENS_MAX: usize = 4096;

/// Alertes CHA-001 au plus par chaîne et par heure (T-1) : au-delà, l'alerte n'est pas levée et elle est comptée
/// (`alertes_plafonnees`, publié dans mesures.json sous « chaines.alertes_plafonnees »)
pub const PLAFOND_ALERTES_PAR_HEURE: u32 = 3;

/// Programmes que le service lance lui-même (et la console de ses outils), par chemin EXACT relatif au dossier Windows :
/// seuls ceux-là, enfants directs du service, sortent des chaînes avec leurs descendants. Un autre enfant du service
/// (parent choisi à la création, T1134.004, par un administrateur) reste dans les chaînes et y porte un signal
const PROGRAMMES_DU_SERVICE: &[&str] = &[
    r"system32\auditpol.exe", r"system32\wevtutil.exe", r"system32\windowspowershell\v1.0\powershell.exe", r"system32\curl.exe",
    r"system32\icacls.exe", r"system32\netsh.exe", r"system32\gpupdate.exe", r"system32\schtasks.exe", r"system32\conhost.exe",
];

/// Décision pure (testée) : ce programme, enfant direct du service, est-il l'un de ceux que le service lance ? Par son
/// chemin exact sous le dossier Windows (règle 5) ; chemin inconnu : non (il reste dans les chaînes)
pub(crate) fn programme_du_service(chemin: &str, dossier_windows: &str) -> bool {
    crate::reponse::chemin_exact_sous_windows(chemin, dossier_windows, PROGRAMMES_DU_SERVICE)
}

/// Signal posé sur un enfant du service qui n'est pas l'un de ses programmes (parent usurpé probable)
const RAISON_PARENT_SERVICE: &str = "lancé avec le service de deR4Tizer pour parent sans être l'un de ses programmes (parent usurpé ?)";
const CODE_PARENT_SERVICE: &str = "CHA-001#parent-service";

/// Têtes de chaîne génériques (interpréteurs, lanceurs) : leur chemin ne désigne pas une chaîne précise (deux chaînes sans
/// lien partent de cmd.exe) ; l'entité d'incident prend alors le PID et l'heure de création (regroupement, jamais une
/// décision de confiance)
const TETES_GENERIQUES: &[&str] = &[
    "cmd", "powershell", "pwsh", "powershell_ise", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "conhost", "bash", "sh",
    "wsl", "python", "pythonw", "py", "node", "java", "javaw", "wmic", "msiexec", "dllhost", "svchost", "explorer",
];

/// Décision pure (testée) : un signal fort (document qui lance un interpréteur, suppression des sauvegardes, vidage de
/// LSASS par comsvcs, leurre touché) : une chaîne qui le reçoit alerte même au-delà du plafond
pub(crate) fn signal_fort(code: &str) -> bool {
    let c = code.to_ascii_lowercase();
    c.starts_with("prc-001") || c.starts_with("prc-005") || c.starts_with("leu-") || c.contains("comsvcs")
}

/// Unités FILETIME (100 ns) par seconde
const FT_SECONDE: u64 = 10_000_000;

/// Marge accordée à un parent dont l'heure de création n'est pas connue (vu d'abord par la liste, son 4688 manque) :
/// l'heure de première vue suit sa vraie création d'au plus quelques cycles de 3 s
const MARGE_PARENT_APPROCHE: u64 = 10 * FT_SECONDE;

/// Signal d'un nœud publié dans etat.json (T-20, lecture seule) : ce que l'arbre a déjà rattaché au processus, borné
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
#[serde(rename_all = "PascalCase", default)]
pub struct SignalChaine {
    /// « RÈGLE#comportement » (vide pour un signal posé sans code), 100 caractères au plus
    pub code: String,
    pub score: i32,
    /// Heure locale du rattachement du signal à l'arbre (cycle de 3 s), pas celle de l'événement d'origine
    pub heure: String,
    /// Identifiants ATT&CK, 8 au plus, 9 caractères chacun au plus
    pub techniques: Vec<String>,
    /// Même texte que dans `Raisons` (secrets masqués dans la copie publiée), 90 caractères au plus
    pub raison: String,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct NoeudChaine {
    pub profondeur: u32,
    pub pid: u32,
    pub nom: String,
    pub chemin: String,
    pub ligne_commande: String,
    pub score: i32,
    pub raisons: String,
    // T-20 (lecture seule, aucune collecte nouvelle) : ce que l'arbre sait déjà du processus
    /// PID du parent tel que Windows l'a donné (liste ou 4688), suivi ou non ; 0 : inconnu
    pub parent_pid: u32,
    /// Heure locale de création « AAAA-MM-JJ HH:MM:SS.mmm » (copie publiée seulement ; vide en mémoire)
    pub creation: String,
    /// Heure de création lue dans le 4688 (sinon : première liste qui l'a montré)
    pub creation_exacte: bool,
    /// Présent dans la dernière liste des processus
    pub vivant: bool,
    /// Borne haute de la fin (première liste où il manquait), même format ; vide s'il n'a pas été vu terminé
    pub fin: String,
    /// Nature du lien au parent (code fermé, `Lien::code`)
    pub lien: String,
    /// Tête seulement : nom du parent quand l'entrée de la table est bien le processus qui vivait à la création
    pub parent_nom: String,
    /// 20 premiers signaux du processus, le reste compté dans `signaux_tronques`
    pub signaux: Vec<SignalChaine>,
    pub signaux_tronques: u32,
    /// Heures brutes (FILETIME), mises en forme seulement pour la copie publiée ; jamais écrites
    #[serde(skip)]
    pub(crate) naissance_ft: u64,
    #[serde(skip)]
    pub(crate) fin_ft: Option<u64>,
    /// Clé dans l'arbre (deux nœuds peuvent avoir le même PID : ancien porteur et repreneur) ; jamais écrite
    #[serde(skip)]
    pub(crate) cle: Cle,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Chaine {
    pub racine: String,
    pub score: i32,
    pub resume: String,
    pub depuis: String,
    pub noeuds: Vec<NoeudChaine>,
    // T-20 (lecture seule)
    /// Identité stable de la chaîne (`Arbre::identite` : tête, PID, heure de création) ; vide au-delà de 300 caractères
    pub identite: String,
    /// Entité d'incident, même calcul que l'alerte CHA-001 (`entite_chaine`) ; vide au-delà de 300 caractères
    pub entite: String,
    /// Processus non publiés au-delà de `NOEUDS_PUBLIES` (copie publiée)
    pub noeuds_tronques: u32,
}

/// Nature du lien d'un nœud à son parent (T-20) : découpe des décisions déjà prises par `parent_vivait` et par la
/// remontée d'`ascendance`, sans rien changer à la règle. Code publié fermé, ASCII
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Lien {
    /// Parent suivi, heures ordonnées (heure exacte ou ordre des 4688)
    Suivi,
    /// Parent suivi avec la marge de 10 s (heure du parent approchée)
    SuiviApproche,
    /// Tête : le parent est une racine (chemin exact de RACINES_CHEMINS, ou PID 1 à 4 présent dans la table ; PID 0 :
    /// parent inconnu, `raison_publiee`)
    RacineSysteme,
    /// Tête : PID parent absent de la table
    ParentInconnu,
    /// Tête : le processus qui porte ce PID est né après l'enfant (ou boucle de PID, qui suppose un PID repris)
    PidReutilise,
    /// Tête : l'entrée de ce PID a été vue terminée avant la création de l'enfant
    ParentTermine,
    /// Tête : le parent est le service de deR4Tizer
    ParentService,
    /// Tête : remontée arrêtée à PROFONDEUR_MAX
    ProfondeurMax,
}

impl Lien {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Lien::Suivi => "suivi",
            Lien::SuiviApproche => "suivi-approche",
            Lien::RacineSysteme => "racine-systeme",
            Lien::ParentInconnu => "parent-inconnu",
            Lien::PidReutilise => "pid-reutilise",
            Lien::ParentTermine => "parent-termine",
            Lien::ParentService => "parent-service",
            Lien::ProfondeurMax => "profondeur-max",
        }
    }
}

/// Décision pure (testée) : la raison derrière `parent_vivait`, sans changer la règle : `Suivi` ou `SuiviApproche`
/// exactement quand `parent_vivait` est vrai ; sinon né après l'enfant (PID repris) ou vu terminé avant sa création
pub(crate) fn lien_parent(naissance_parent: u64, parent_ordonne: bool, fin_parent: Option<u64>, naissance_enfant: u64) -> Lien {
    if parent_vivait(naissance_parent, parent_ordonne, fin_parent, naissance_enfant) {
        if parent_ordonne { Lien::Suivi } else { Lien::SuiviApproche }
    } else if naissance_parent > naissance_enfant.saturating_add(marge_parent(parent_ordonne)) {
        Lien::PidReutilise
    } else {
        Lien::ParentTermine
    }
}

/// Décision pure (testée) : raison publiée d'un arrêt de la remontée. PID parent 0 : aucun parent connu (4688 sans
/// parent, ou « [System Process] » de la liste) : « parent-inconnu », jamais une racine (prérelecture de #323). La
/// décision d'arrêt, elle, ne change pas
pub(crate) fn raison_publiee(parent: u32, raison: Lien) -> Lien {
    if parent == 0 { Lien::ParentInconnu } else { raison }
}

/// Décision pure (testée) : la remontée s'arrête-t-elle à ce parent, et pourquoi ? Mêmes tests, dans le même ordre, que
/// la boucle d'`ascendance` avant T-20 (parent absent, parent qui ne vivait pas, service, racine par chemin, PID déjà vu,
/// PID 0 à 4, profondeur) : None, la remontée continue
pub(crate) fn arret_remontee(lien: Option<Lien>, parent_service: bool, parent_racine: bool, parent_deja_vu: bool, parent_systeme: bool,
    longueur: usize) -> Option<Lien> {
    let Some(lien) = lien else { return Some(Lien::ParentInconnu) };
    if !matches!(lien, Lien::Suivi | Lien::SuiviApproche) {
        return Some(lien);
    }
    if parent_service {
        return Some(Lien::ParentService);
    }
    if parent_racine {
        return Some(Lien::RacineSysteme);
    }
    if parent_deja_vu {
        return Some(Lien::PidReutilise);
    }
    if parent_systeme {
        return Some(Lien::RacineSysteme);
    }
    if longueur >= PROFONDEUR_MAX {
        return Some(Lien::ProfondeurMax);
    }
    None
}

/// Décision pure (testée) : nom du parent publié pour la tête. Seulement quand l'entrée de la table pour ce PID est le
/// processus qui vivait à la création de la tête (racine, service, profondeur) ; PID repris, parent vu terminé avant ou
/// absent : vide (le nom de la table serait celui d'un autre programme). 64 caractères au plus
pub(crate) fn nom_parent_publie(lien: Lien, nom_dans_la_table: Option<&str>) -> String {
    match (lien, nom_dans_la_table) {
        (Lien::RacineSysteme | Lien::ParentService | Lien::ProfondeurMax, Some(n)) => n.chars().take(NOM_PARENT_PUBLIE).collect(),
        _ => String::new(),
    }
}

/// Décision pure (testée) : entité d'incident d'une chaîne (T-3), partagée par l'alerte CHA-001 et etat.json (T-20) :
/// le programme de tête par son chemin, sauf chemin vide ou tête générique (interpréteur, lanceur) : son identité
pub(crate) fn entite_chaine(chemin_tete: &str, identite: &str) -> String {
    let tete = chemin_tete.trim();
    let generique = std::path::Path::new(tete).file_stem().map(|n| n.to_string_lossy().to_lowercase())
        .is_some_and(|n| TETES_GENERIQUES.contains(&n.as_str()));
    if tete.is_empty() || generique { format!("chaine:{identite}") } else { format!("programme:{tete}") }
}

/// Décision pure (testée) : un signal tel que publié, chaque champ borné (code 100 caractères, heure 23, 8 techniques de
/// 9 caractères, raison 90). Raison : secrets masqués avant d'être tronquée (audit de #323, S323-03)
pub(crate) fn signal_publie(code: &str, score: i32, heure: &str, techniques: &[String], raison: &str) -> SignalChaine {
    SignalChaine {
        code: code.chars().take(CODE_SIGNAL_PUBLIE).collect(),
        score,
        heure: heure.chars().take(HEURE_PUBLIEE).collect(),
        techniques: techniques.iter().take(TECHNIQUES_PUBLIEES).map(|t| t.chars().take(TECHNIQUE_PUBLIEE).collect()).collect(),
        raison: commun::masquer_secrets(raison).chars().take(RAISON_PUBLIEE).collect(),
    }
}

/// Raisons jointes d'un nœud telles que publiées (audit de #323, S323-01) : 1000 caractères au plus, « … » à la fin si
/// elles sont coupées (le texte dit qu'il manque la suite ; `Signaux` et le score gardent le détail)
pub(crate) fn raisons_publiees(raisons: &str) -> String {
    borner(raisons, RAISONS_PUBLIEES)
}

/// Décision pure (testée ; audit de #323, S323-01) : ramène les chaînes publiées sous `budget` octets de JSON compact
/// (sérialisation de `commun::ecrire`). Retire d'abord les signaux (chaînes les moins scorées d'abord, dernier nœud
/// d'abord ; comptés dans `SignauxTronques`), puis les nœuds (même ordre, la tête gardée ; comptés dans
/// `NoeudsTronques` : un parent reste toujours avant ses enfants), puis en dernier recours les chaînes les moins scorées.
/// Vrai si quelque chose a été retiré. Les chaînes arrivent triées par score décroissant
pub(crate) fn appliquer_budget(chaines: &mut Vec<Chaine>, budget: usize) -> bool {
    fn taille<T: Serialize + ?Sized>(v: &T) -> usize {
        serde_json::to_vec(v).map(|v| v.len()).unwrap_or(usize::MAX)
    }
    let mut total = taille(chaines.as_slice());
    if total <= budget {
        return false;
    }
    'signaux: for c in chaines.iter_mut().rev() {
        for n in c.noeuds.iter_mut().rev() {
            if n.signaux.is_empty() {
                continue;
            }
            let avant = taille(&*n);
            n.signaux_tronques = n.signaux_tronques.saturating_add(u32::try_from(n.signaux.len()).unwrap_or(u32::MAX));
            n.signaux.clear();
            total = total.saturating_sub(avant.saturating_sub(taille(&*n)));
            if total <= budget {
                break 'signaux;
            }
        }
    }
    if total > budget {
        'noeuds: for c in chaines.iter_mut().rev() {
            while c.noeuds.len() > 1 {
                let Some(n) = c.noeuds.pop() else { break };
                c.noeuds_tronques = c.noeuds_tronques.saturating_add(1);
                // Le nœud et la virgule qui le précédait
                total = total.saturating_sub(taille(&n).saturating_add(1));
                if total <= budget {
                    break 'noeuds;
                }
            }
        }
    }
    // Compte exact (les compteurs ont pu allonger le texte de quelques chiffres) ; au-delà, chaînes les moins scorées
    while !chaines.is_empty() && taille(chaines.as_slice()) > budget {
        if let Some(c) = chaines.last_mut() {
            if c.noeuds.len() > 1 {
                c.noeuds.pop();
                c.noeuds_tronques = c.noeuds_tronques.saturating_add(1);
                continue;
            }
        }
        chaines.pop();
    }
    true
}

/// Décision pure (testée) : heure au millième « AAAA-MM-JJ HH:MM:SS.mmm » à partir de l'heure à la seconde déjà mise en
/// forme (`commun::heure_filetime`) ; base vide (heure illisible) : vide
pub(crate) fn heure_au_millieme(base: &str, filetime: u64) -> String {
    if base.is_empty() { String::new() } else { format!("{base}.{:03}", (filetime / 10_000) % 1000) }
}

/// Heure locale au millième d'un FILETIME (copie publiée des chaînes)
pub(crate) fn heure_locale_ms(filetime: u64) -> String {
    heure_au_millieme(&commun::heure_filetime(filetime), filetime)
}

/// Copie publiée d'une chaîne (pur, testé ; T-20) : les `NOEUDS_PUBLIES` premiers nœuds, le reste compté dans
/// `noeuds_tronques`. L'ordre publié met toujours un parent avant ses enfants : la copie ne contient jamais un nœud
/// sans son parent. Heures de création et de fin mises en forme par `heure` (seulement pour ce qui est publié)
pub(crate) fn chaine_publiee(c: &Chaine, heure: &dyn Fn(u64) -> String) -> Chaine {
    let noeuds: Vec<NoeudChaine> = c.noeuds.iter().take(NOEUDS_PUBLIES).cloned().map(|mut n| {
        // Chemin publié borné (audit de #323, S323-01) : coupé, il finit par « … » et ne désigne plus un fichier
        n.chemin = borner(&n.chemin, CHEMIN_PUBLIE);
        n.creation = heure(n.naissance_ft);
        n.fin = n.fin_ft.map(heure).unwrap_or_default();
        n
    }).collect();
    Chaine {
        racine: c.racine.clone(), score: c.score, resume: c.resume.clone(), depuis: c.depuis.clone(), identite: c.identite.clone(),
        entite: c.entite.clone(), noeuds_tronques: u32::try_from(c.noeuds.len().saturating_sub(noeuds.len())).unwrap_or(u32::MAX), noeuds,
    }
}

/// Processus au plus par chaîne publiée dans etat.json (T-20 ; avant : sans plafond)
pub const NOEUDS_PUBLIES: usize = 300;
/// Signaux publiés au plus par processus
pub const SIGNAUX_PUBLIES: usize = 20;
const CODE_SIGNAL_PUBLIE: usize = 100;
const HEURE_PUBLIEE: usize = 23;
const TECHNIQUES_PUBLIEES: usize = 8;
const TECHNIQUE_PUBLIEE: usize = 9;
const RAISON_PUBLIEE: usize = 90;
const NOM_PARENT_PUBLIE: usize = 64;
/// Identité publiée : au-delà, vide (jamais tronquée : une clé tronquée désignerait une autre chaîne). L'entité suit la
/// borne de l'alerte (`commun::entite_bornee`)
const CLE_PUBLIEE: usize = 300;
/// Raisons jointes et chemin d'un nœud publiés (audit de #323, S323-01 ; au-delà : coupés, « … » à la fin)
const RAISONS_PUBLIEES: usize = 1000;
const CHEMIN_PUBLIE: usize = 1024;
/// Budget de la partie `Chaines` d'etat.json, en octets de JSON compact (audit de #323, S323-01) : bien au-delà d'un
/// poste réel (quelques dizaines de Ko), il borne le pire cas (avant : des centaines de Mo possibles)
pub const BUDGET_CHAINES: usize = 3 * 1024 * 1024;

struct Processus {
    nom: String,
    parent: u32,
    chemin: String,
    ligne: String,
    vu: Instant,
    /// Présent dans la dernière liste des processus (un 4688 en retard ne remplace jamais un processus vivant)
    vivant: bool,
    /// Heure de création (FILETIME) : exacte si lue dans le 4688, sinon heure de la première liste qui l'a montré
    naissance: u64,
    exacte: bool,
    /// Entrée posée par un 4688 (une seconde création du même PID est un autre processus)
    par_4688: bool,
    /// Borne haute de la fin : heure de la première liste où il manquait alors qu'il était né avant la liste
    fin: Option<u64>,
    /// Lancé par le service ou par l'un de ses descendants (fixé à l'entrée : un PID de parent repris plus tard ne le
    /// change pas)
    du_service: bool,
    /// Parent dont le PID a été repris après la création de ce processus : clé de l'ancien porteur (D-13), jamais le
    /// repreneur, même une fois l'ancien porteur retiré
    ancien_parent: Option<Cle>,
    /// Tête de chaîne : identité et entité d'incident de la première alerte CHA-001 (D-15)
    alertee: Option<(String, String)>,
}

/// Ligne de commande gardée dans l'arbre et publiée dans les chaînes (etat.json) : bornée (audit de #244, S244-04, S244-05)
const LIGNE_GARDEE: usize = 1024;
const LIGNE_PUBLIEE: usize = 300;

/// Ligne gardée dans l'arbre, qui ne sert qu'à être publiée (aucune détection ne la lit) : secrets masqués sur la ligne
/// entière, PUIS bornée (prérelecture de #323, A-6-1 : coupée d'abord, une adresse compte:motdepasse@hôte coupée avant le
/// « @ » n'était plus reconnue). Les coupes suivantes (`LIGNE_PUBLIEE`) ne retirent que du texte déjà masqué
fn ligne_gardee(ligne: &str) -> String {
    borner(&commun::masquer_secrets(ligne), LIGNE_GARDEE)
}

/// Décision pure (testée) : code de comportement d'une chaîne (prérelecture de #255, D1) : codes de ses signaux, triés,
/// sans doublon ; un signal sans code y entre par le début de sa raison. Jamais les techniques. Long ou non ASCII :
/// remplacé par le début de son empreinte SHA-256 (même code pour les mêmes signaux, 100 caractères au plus)
pub(crate) fn code_chaine(signaux: &[(&str, &str)]) -> String {
    let mut codes: Vec<String> = signaux.iter().map(|(code, raison)| {
        if code.is_empty() { format!("r:{}", raison.chars().take(40).collect::<String>()) } else { code.to_string() }
    }).collect();
    codes.sort();
    codes.dedup();
    let c = codes.join("+");
    if c.len() <= 100 && c.chars().all(|x| x.is_ascii_graphic()) {
        c
    } else {
        let e = commun::empreinte_signature(&c);
        format!("sha:{}", &e["sha256:".len().."sha256:".len() + 16])
    }
}

fn borner(s: &str, n: usize) -> String {
    if s.chars().count() > n { s.chars().take(n).collect::<String>() + "…" } else { s.to_string() }
}

/// Décision pure (testée, torturée) : heure de création d'un événement du journal (attribut SystemTime de TimeCreated,
/// « 2020-01-02T03:04:05.1234567Z »), en FILETIME au 100 ns près. Illisible : None (le processus garde alors l'heure
/// de son traitement, qui suit sa création)
pub(crate) fn heure_4688(xml: &str) -> Option<u64> {
    let debut = xml.find("TimeCreated")?;
    let reste = xml.get(debut..)?;
    let a = reste.find("SystemTime=")? + "SystemTime=".len();
    let guillemet = *reste.as_bytes().get(a)?;
    if guillemet != b'\'' && guillemet != b'"' {
        return None;
    }
    let valeur = reste.get(a + 1..)?;
    let texte = valeur.get(..valeur.find(guillemet as char)?)?;
    let sans_z = texte.strip_suffix('Z')?;
    let (secondes, fraction) = match sans_z.split_once('.') {
        Some((s, f)) => (s, f),
        None => (sans_z, ""),
    };
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let s = u64::try_from(commun::secondes_utc(&format!("{secondes}Z"))?.checked_add(11_644_473_600)?).ok()?;
    // Fraction ramenée au 100 ns (7 chiffres ; au-delà, tronquée)
    let mut cent_ns: u64 = 0;
    for i in 0..7 {
        cent_ns = cent_ns * 10 + fraction.as_bytes().get(i).map(|b| u64::from(b - b'0')).unwrap_or(0);
    }
    s.checked_mul(FT_SECONDE)?.checked_add(cent_ns)
}

/// Décision pure (testée) : ce parent vivait-il à la création de l'enfant ? Né avant lui (heure exacte ou ordre des
/// 4688 : strictement pas après ; parent vu d'abord par la liste, heure approchée : marge de quelques cycles), et pas vu terminé avant
/// sa création. Sinon l'enfant est sa propre racine (PID de parent réutilisé, entrée périmée)
pub(crate) fn parent_vivait(naissance_parent: u64, parent_ordonne: bool, fin_parent: Option<u64>, naissance_enfant: u64) -> bool {
    let marge = marge_parent(parent_ordonne);
    naissance_parent <= naissance_enfant.saturating_add(marge) && fin_parent.is_none_or(|f| naissance_enfant <= f)
}

/// Marge accordée à l'heure du parent : aucune si elle est ordonnée (4688), MARGE_PARENT_APPROCHE sinon
fn marge_parent(parent_ordonne: bool) -> u64 {
    if parent_ordonne { 0 } else { MARGE_PARENT_APPROCHE }
}

/// Décision pure (testée) : une création (4688) décrit-elle le même processus que l'entrée gardée pour ce PID ? Même
/// programme, parent compatible, et : deux heures exactes égales (le même 4688 lu deux fois) ; heure de l'entrée
/// approchée (vue par la liste) : création pas après la première vue et pas après sa fin. Sans heure : une entrée
/// posée par un 4688 ne reçoit pas un second 4688 (seconde création = autre processus)
#[allow(clippy::too_many_arguments)]
pub(crate) fn meme_processus(nom_entree: &str, parent_entree: u32, naissance_entree: u64, exacte_entree: bool, par_4688: bool,
    fin_entree: Option<u64>, nom: &str, parent: Option<u32>, heure: Option<u64>) -> bool {
    if !nom_entree.eq_ignore_ascii_case(nom) {
        return false;
    }
    if let Some(p) = parent {
        if parent_entree != 0 && p != parent_entree {
            return false;
        }
    }
    match heure {
        Some(t) if exacte_entree => t == naissance_entree,
        Some(t) => t <= naissance_entree && fin_entree.is_none_or(|f| t <= f) && !par_4688,
        None => !par_4688,
    }
}

/// Retard admis entre la création d'un processus et l'heure de son 4688
const RETARD_4688: u64 = 10 * FT_SECONDE;
/// Avance admise (20 ms) : les deux heures peuvent venir d'horloges de résolutions différentes (tic du système, 15,6 ms)
const AVANCE_4688: u64 = FT_SECONDE / 50;

/// Décision pure (S13-01) : le processus qui porte le PID, créé à `creation`, est-il celui de l'entrée datée par son 4688
/// (`naissance`, TimeCreated) ? Le 4688 est écrit juste après la création, jamais avant : les deux heures ne sont pas
/// égales. Créé après l'entrée (à `AVANCE_4688` près), ou lecture impossible : non, le PID est repris
fn meme_porteur(naissance: u64, creation: Option<u64>) -> bool {
    creation.is_some_and(|c| c <= naissance.saturating_add(AVANCE_4688) && naissance.saturating_sub(c) <= RETARD_4688)
}

struct Signal {
    score: i32,
    raison: String,
    /// Techniques ATT&CK de l'alerte d'origine (règle de la table, ou posées par son code) : celles de la chaîne
    techniques: Vec<String>,
    /// Code stable du signal (règle et code de comportement de l'alerte d'origine) : il entre dans le code de la chaîne
    code: String,
    vu: Instant,
    heure: String,
}

impl Signal {
    /// Heure à laquelle le signal a été posé (FILETIME), `maintenant` étant l'heure présente
    fn pose(&self, maintenant: u64) -> u64 {
        maintenant.saturating_sub((self.vu.elapsed().as_nanos() / 100) as u64)
    }
}

#[derive(Default)]
pub struct Arbre {
    processus: HashMap<Cle, Processus>,
    signaux: HashMap<Cle, Vec<Signal>>,
    /// PID nommés comme parent par une entrée (sur-ensemble, refait à chaque purge) : la reprise d'un autre PID n'a pas
    /// d'enfant à chercher
    parents: HashSet<u32>,
    /// Anciens porteurs gardés, du plus ancien au plus récent, et dernier numéro d'ordre donné (D-13)
    anciens: Vec<Cle>,
    numero_ancien: u64,
    /// Par chaîne (programme de tête, PID et heure de création) : score déjà alerté, et quand
    deja_alertees: HashMap<String, (i32, Instant)>,
    /// Par chaîne : début de la fenêtre d'une heure et alertes levées dans cette fenêtre (plafond)
    /// et apports déjà alertés (techniques, signaux forts) : une alerte qui en apporte un nouveau passe le plafond
    plafond: HashMap<String, (Instant, u32, HashSet<String>)>,
    /// Alertes CHA-001 levées au-delà du plafond parce qu'elles apportaient du nouveau
    hors_plafond: u64,
    /// Alertes CHA-001 retenues par le plafond depuis le démarrage
    plafonnees: u64,
    /// Heure (FILETIME) de la dernière lecture de la liste, et dernière heure donnée (horloge croissante)
    derniere_maj: u64,
    horloge: u64,
    /// PID du service (le processus qui tourne) : ses descendants sortent des chaînes ; None : `std::process::id()`
    service: Option<u32>,
}

impl Arbre {
    /// Heure présente en FILETIME, jamais en arrière ni répétée (deux entrées posées dans le même instant gardent leur
    /// ordre de traitement)
    fn tic(&mut self) -> u64 {
        let t = commun::filetime(SystemTime::now()).max(self.horloge.saturating_add(1));
        self.horloge = t;
        t
    }

    fn pid_service(&self) -> u32 {
        self.service.unwrap_or_else(std::process::id)
    }

    /// Tests : PID du service fixé. Sans lui, le service est le processus de test lui-même (`std::process::id()`), dont
    /// le PID change à chaque lancement et peut tomber sur un PID synthétique d'un scénario
    #[cfg(test)]
    pub(crate) fn fixer_pid_service(&mut self, pid: u32) {
        self.service = Some(pid);
    }

    /// Alertes CHA-001 retenues par le plafond (par chaîne et par heure) depuis le démarrage
    pub fn alertes_plafonnees(&self) -> u64 {
        self.plafonnees
    }

    /// Alertes CHA-001 levées au-delà du plafond (technique nouvelle ou signal fort) depuis le démarrage
    pub fn alertes_hors_plafond(&self) -> u64 {
        self.hors_plafond
    }

    /// Marque à l'entrée : descendant d'un programme du service (hors chaîne) ; enfant direct du service qui n'est pas
    /// l'un de ses programmes : signalé (parent usurpé probable), jamais exclu en silence
    fn marquer(&mut self, pid: u32, windows: &str) {
        let d = self.descend_du_service(pid, windows);
        let service = self.pid_service();
        let Some(e) = self.processus.get_mut(&cle(pid)) else { return };
        e.du_service = d;
        let usurpe = !d && e.parent == service && pid != service && !e.chemin.is_empty() && !programme_du_service(&e.chemin, windows);
        if usurpe {
            self.signaler_code(pid, 5, RAISON_PARENT_SERVICE, &["T1134.004".to_string()], CODE_PARENT_SERVICE);
        }
    }

    /// Le PID est repris (D-13) : son ancien porteur quitte la clé du PID, avec ses signaux. Il est gardé, terminé, sous
    /// une clé à lui si une entrée suivie est son enfant (il vivait à sa création, avant celle du repreneur) ; ses enfants
    /// désignent cette clé, jamais le repreneur. Sans enfant, il est oublié avec ses signaux (T-1). `naissance` : celle du
    /// repreneur, une entrée née en même temps ou après elle n'est jamais un enfant de l'ancien porteur. Ses signaux sont
    /// ceux posés avant elle : les autres (Sysmon, lu avant le 4688 du repreneur) sont effacés, jamais gardés pour lui (D1)
    fn archiver(&mut self, pid: u32, naissance: u64) {
        let f = commun::filetime(SystemTime::now());
        let mut signaux = self.signaux.remove(&cle(pid)).unwrap_or_default();
        signaux.retain(|x| x.pose(f) < naissance);
        let Some(mut p) = self.processus.remove(&cle(pid)) else { return };
        // Le service et les PID du système ne changent pas de porteur pendant que le service tourne
        if pid <= 4 || pid == self.pid_service() || !self.parents.contains(&pid) {
            return;
        }
        p.vivant = false;
        p.fin = Some(p.fin.unwrap_or(u64::MAX).min(naissance.saturating_sub(1)));
        let ordonne = p.exacte || p.par_4688;
        let enfants: Vec<Cle> = self.processus.iter()
            .filter(|(_, e)| e.parent == pid && e.ancien_parent.is_none() && parent_vivait(p.naissance, ordonne, p.fin, e.naissance))
            .map(|(c, _)| *c).collect();
        if enfants.is_empty() {
            return;
        }
        if self.anciens.len() >= ANCIENS_MAX {
            let i = self.anciens.iter().position(|c| !self.signaux.contains_key(c)).unwrap_or(0);
            let c = self.anciens.remove(i);
            self.processus.remove(&c);
            self.signaux.remove(&c);
            crate::mesure::compter("chaines.anciens_retires");
        }
        self.numero_ancien += 1;
        let ancienne = (self.numero_ancien << 32) | cle(pid);
        for c in enfants {
            if let Some(e) = self.processus.get_mut(&c) {
                e.ancien_parent = Some(ancienne);
            }
        }
        self.processus.insert(ancienne, p);
        self.anciens.push(ancienne);
        if !signaux.is_empty() {
            self.signaux.insert(ancienne, signaux);
        }
    }

    /// Entrée du parent d'un processus : l'ancien porteur de son PID s'il a été repris depuis, sinon le porteur présent
    fn cle_parent(p: &Processus) -> Cle {
        p.ancien_parent.unwrap_or(cle(p.parent))
    }

    /// Anciens porteurs gardés (tests)
    #[cfg(test)]
    pub(crate) fn anciens(&self) -> usize {
        self.anciens.len()
    }

    /// Oublie ce qui a plus d'une heure, et les anciens porteurs dont aucun processus suivi ne descend plus
    fn purger(&mut self) {
        self.processus.retain(|_, p| p.vu.elapsed() < DUREE_SIGNAL);
        let mut designes: HashSet<Cle> = HashSet::new();
        for p in self.processus.iter().filter(|(c, _)| !est_ancien(**c)).map(|(_, p)| p) {
            // Remontée d'ancien porteur en ancien porteur (chacun visité une fois)
            let mut suivant = p.ancien_parent;
            while let Some(c) = suivant.filter(|c| designes.insert(*c)) {
                suivant = self.processus.get(&c).and_then(|a| a.ancien_parent);
            }
        }
        self.processus.retain(|c, _| !est_ancien(*c) || designes.contains(c));
        let processus = &self.processus;
        self.anciens.retain(|c| processus.contains_key(c));
        self.parents = processus.values().map(|p| p.parent).collect();
        for s in self.signaux.values_mut() {
            s.retain(|x| x.vu.elapsed() < DUREE_SIGNAL);
        }
        self.signaux.retain(|c, s| !s.is_empty() && (!est_ancien(*c) || processus.contains_key(c)));
        self.deja_alertees.retain(|_, (_, t)| t.elapsed() < DUREE_SIGNAL);
        self.plafond.retain(|_, (t, _, _)| t.elapsed() < DUREE_SIGNAL);
    }

    /// Met à jour la liste des processus ; garde 1 h les processus terminés pour reconstituer les chaînes
    pub fn maj(&mut self, liste: &HashMap<u32, InfoListe>) {
        self.maj_avec(liste, &crate::natif::chemin_processus, &crate::natif::creation_processus);
    }

    /// `maj`, avec la lecture du chemin d'un programme vivant (`natif::chemin_processus` ; synthétique dans les tests) :
    /// le chemin d'un candidat racine (nom de RACINES) est lu tant qu'il manque, car c'est lui seul qui en fait une
    /// racine (audit du 2026-11-23, A-7-5). Un PID de la liste dont l'entrée a été vue terminée, ou dont le parent ou le
    /// nom diffère, est un autre processus : nouvelle entrée, sans les signaux de l'ancien (T-1 ; `archiver`). Sauf si
    /// l'entrée vient d'un 4688 daté et que la création du porteur présent, lue par `creation_de`, dit que c'est lui
    /// (`meme_porteur`, S13-01) : le 4688 et la liste peuvent donner un autre parent (programme élevé, parent choisi) ou un
    /// autre nom (nom court) du même processus ; l'entrée prend ceux de la liste. Liste vide :
    /// elle n'a pas pu être lue (le service s'y voit toujours ; `natif::processus_lu` en erreur) : seuls les délais d'une
    /// heure passent, aucune fin n'est posée (D-14)
    pub fn maj_avec(&mut self, liste: &HashMap<u32, InfoListe>, chemin_de: &dyn Fn(u32) -> String, creation_de: &dyn Fn(u32) -> Option<u64>) {
        if liste.is_empty() {
            self.purger();
            return;
        }
        let maintenant = Instant::now();
        let heure = self.tic();
        let mut nouveaux: Vec<u32> = Vec::new();
        let service = self.pid_service();
        for (&pid, p) in liste {
            let neuf = || Processus {
                nom: p.nom.clone(), parent: p.parent, chemin: String::new(), ligne: String::new(), vu: maintenant, vivant: true,
                naissance: heure, exacte: false, par_4688: false, fin: None, du_service: false, ancien_parent: None, alertee: None,
            };
            let (mut autre, mut corriger) = (false, false);
            if let Some(e) = self.processus.get(&cle(pid)) {
                let differe = !e.nom.eq_ignore_ascii_case(&p.nom) || (e.parent != 0 && e.parent != p.parent);
                corriger = differe && e.fin.is_none() && e.exacte && meme_porteur(e.naissance, creation_de(pid));
                autre = !corriger && (differe || e.fin.is_some());
            }
            if autre {
                // Identifiant réutilisé par un autre programme, ou par le même programme relancé
                self.archiver(pid, heure);
            }
            if !self.processus.contains_key(&cle(pid)) {
                nouveaux.push(pid);
            }
            let e = self.processus.entry(cle(pid)).or_insert_with(neuf);
            if e.parent == 0 {
                e.parent = p.parent;
            }
            if corriger {
                e.nom = p.nom.clone();
                if e.parent != p.parent {
                    e.parent = p.parent;
                    e.ancien_parent = None;
                    self.parents.insert(p.parent);
                    // Ascendance relue : elle dit si c'est un enfant du service
                    nouveaux.push(pid);
                }
            }
            e.vu = maintenant;
            // Chemin lu pour un candidat racine, et pour un enfant du service (c'est lui qui le fait sortir des chaînes)
            if e.chemin.is_empty() && (RACINES.iter().any(|r| r.eq_ignore_ascii_case(&e.nom)) || e.parent == service) {
                e.chemin = chemin_de(pid);
            }
        }
        // Ascendance figée à l'entrée : descendant du service ou non (parents et enfants d'une même liste, tout ordre)
        let windows = crate::natif::dossier_windows();
        for pid in nouveaux {
            self.marquer(pid, &windows);
        }
        let precedente = self.derniere_maj;
        for (c, p) in self.processus.iter_mut() {
            // Un ancien porteur (déjà terminé) n'est jamais celui que la liste montre sous son PID
            let present = !est_ancien(*c) && liste.contains_key(&pid_de(*c));
            // Absent : terminé avant cette liste s'il était dans la précédente, ou s'il est né avant elle (un processus
            // créé après la lecture de la liste, connu par son 4688, n'y est pas encore)
            if !present && p.fin.is_none() && (p.vivant || p.naissance <= precedente) {
                p.fin = Some(heure);
            }
            p.vivant = present;
        }
        self.derniere_maj = heure;
        self.purger();
    }

    pub fn completer(&mut self, pid: u32, chemin: &str, ligne: Option<&str>) {
        if let Some(p) = self.processus.get_mut(&cle(pid)) {
            if p.chemin.is_empty() {
                p.chemin = chemin.to_string();
            }
            if p.ligne.is_empty() {
                if let Some(l) = ligne {
                    p.ligne = ligne_gardee(l);
                }
            }
        }
    }

    /// Création vue par l'audit (4688), sans heure de création (tests) : voir `creation_a`
    pub fn creation(&mut self, pid: u32, parent: Option<u32>, chemin: &str, ligne: Option<&str>) {
        self.creation_a(pid, parent, chemin, ligne, None);
    }

    /// Création vue par l'audit (4688) avec son heure (TimeCreated, `heure_4688`) : un processus bref, terminé avant la
    /// lecture de la liste, garde sa place dans l'arbre et son parent. PID réutilisé (autre programme, ou même programme
    /// créé à une autre heure) : l'entrée est remplacée et ses signaux effacés (T-1 ; gardés sous la clé de l'ancien
    /// porteur s'il est le parent d'un processus suivi, `archiver`), sauf si la création est plus ancienne que l'entrée (un
    /// 4688 en retard, d'un ancien processus de ce PID, n'efface jamais les signaux du processus qui tourne ; audit de
    /// #244, S244-01)
    pub fn creation_a(&mut self, pid: u32, parent: Option<u32>, chemin: &str, ligne: Option<&str>, heure: Option<u64>) {
        if pid <= 4 {
            return;
        }
        let fichier = std::path::Path::new(chemin).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let nom = crate::natif::sans_exe(&fichier).to_string();
        let maintenant = Instant::now();
        let t = match heure {
            Some(h) => h,
            None => self.tic(),
        };
        let inconnu = !self.processus.contains_key(&cle(pid));
        match self.processus.get_mut(&cle(pid)) {
            Some(e) if meme_processus(&e.nom, e.parent, e.naissance, e.exacte, e.par_4688, e.fin, &nom, parent, heure) => {
                if e.parent == 0 {
                    e.parent = parent.unwrap_or(0);
                }
                self.parents.insert(e.parent);
                // Heure exacte connue : elle remplace l'heure de première vue (toujours plus tardive)
                if heure.is_some() && !e.exacte {
                    e.naissance = t;
                    e.exacte = true;
                }
                e.par_4688 = true;
                self.completer(pid, chemin, ligne);
            }
            // Création plus ancienne que l'entrée (4688 en retard) ; sans heure, entrée vivante (S244-01). Même heure exacte : le
            // même 4688 lu de nouveau, l'entrée a pris entre-temps le nom et le parent de la liste (audit, A-1)
            Some(e) if heure.map_or(e.vivant, |h| h < e.naissance || (e.exacte && h == e.naissance)) => {}
            _ => {
                // PID absent de l'arbre : les signaux posés depuis cette création (Sysmon, lu avant le 4688) sont ceux du
                // nouveau processus ; ceux d'avant, d'un ancien processus de ce PID, sont effacés.
                // PID encore dans l'arbre : ceux posés avant cette création restent à l'ancien porteur s'il est le parent d'un
                // processus suivi (`archiver`) ; ceux posés après ne sont gardés pour personne, car un signal tardif de
                // l'ancien porteur ne s'y distingue pas de celui du nouveau (limite : ce dernier est perdu)
                match heure.filter(|_| inconnu) {
                    Some(h) => {
                        let f = commun::filetime(SystemTime::now());
                        if let Some(s) = self.signaux.get_mut(&cle(pid)) {
                            s.retain(|x| x.pose(f) >= h);
                        }
                    }
                    None => self.archiver(pid, t),
                }
                self.parents.insert(parent.unwrap_or(0));
                self.processus.insert(cle(pid), Processus {
                    nom, parent: parent.unwrap_or(0), chemin: chemin.to_string(), ligne: ligne_gardee(ligne.unwrap_or_default()),
                    vu: maintenant, vivant: false, naissance: t, exacte: heure.is_some(), par_4688: true, fin: None, du_service: false,
                    ancien_parent: None, alertee: None,
                });
                self.marquer(pid, &crate::natif::dossier_windows());
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn signal_test(&self, pid: u32) -> (i32, Vec<String>, String) {
        let x = &self.signaux[&cle(pid)][0];
        (x.score, x.techniques.clone(), x.code.clone())
    }

    #[cfg(test)]
    pub(crate) fn signaux_test(&self, pid: u32) -> usize {
        self.signaux.get(&cle(pid)).map_or(0, |s| s.len())
    }

    /// Ajoute un signal à un processus (une même raison n'est comptée qu'une fois), sans technique
    pub fn signaler(&mut self, pid: u32, score: i32, raison: &str) {
        self.signaler_avec(pid, score, raison, &[]);
    }

    /// Ajoute un signal et les techniques de l'alerte qui le porte : la chaîne reçoit celles de ses signaux, jamais une
    /// technique par défaut (couverture ATT&CK, lot 2 : avant, toute chaîne recevait T1204)
    pub fn signaler_avec(&mut self, pid: u32, score: i32, raison: &str, techniques: &[String]) {
        self.signaler_code(pid, score, raison, techniques, "");
    }

    /// `signaler_avec` et le code stable du signal (« règle#comportement ») : la chaîne en tire son code de comportement
    /// (empreinte des exceptions ; prérelecture de #255, D1)
    pub fn signaler_code(&mut self, pid: u32, score: i32, raison: &str, techniques: &[String], code: &str) {
        if score <= 0 || pid <= 4 {
            return;
        }
        let s = self.signaux.entry(cle(pid)).or_default();
        // Même raison : un seul signal, au score (et au code) le plus fort, avec les techniques des deux
        if let Some(x) = s.iter_mut().find(|x| x.raison == raison) {
            for t in techniques {
                if !x.techniques.contains(t) {
                    x.techniques.push(t.clone());
                }
            }
            if score > x.score {
                x.score = score;
                x.code = code.to_string();
            }
        } else {
            s.push(Signal { score, raison: raison.to_string(), techniques: techniques.to_vec(), code: code.to_string(), vu: Instant::now(), heure: commun::maintenant() });
        }
    }

    fn nom(&self, c: Cle) -> String {
        self.processus.get(&c).map(|p| p.nom.clone()).unwrap_or_else(|| format!("PID {}", pid_de(c)))
    }

    /// L'ascendance réelle de ce processus passe-t-elle par un programme du service ? Parent suivi seulement s'il vivait
    /// à la création de l'enfant ; un ancêtre déjà marqué suffit. Le service est reconnu par son propre PID (le processus
    /// qui exécute ce code), jamais par un nom ; son enfant direct doit être l'un de ses programmes, par chemin exact
    /// (règle 5 : un autre programme créé avec le service pour parent reste dans les chaînes)
    fn descend_du_service(&self, pid: u32, windows: &str) -> bool {
        let service = self.pid_service();
        let mut courant = cle(pid);
        for _ in 0..PROFONDEUR_MAX {
            if courant == cle(service) {
                return true;
            }
            let Some(p) = self.processus.get(&courant) else { return false };
            if p.du_service {
                return true;
            }
            if p.parent == service {
                let service_vivait = self.processus.get(&cle(service)).is_none_or(|s| parent_vivait(s.naissance, s.exacte || s.par_4688, s.fin, p.naissance));
                return service_vivait && programme_du_service(&p.chemin, windows);
            }
            let parent = Self::cle_parent(p);
            let Some(pp) = self.processus.get(&parent) else { return false };
            if parent == courant || !parent_vivait(pp.naissance, pp.exacte || pp.par_4688, pp.fin, p.naissance) {
                return false;
            }
            courant = parent;
        }
        false
    }

    /// Remonte jusqu'à la racine (clés des processus) : liste [racine, …, processus], vrai si l'ascendance réelle passe par
    /// le service, et la raison de l'arrêt (T-20, publiée comme lien de la tête). Un parent n'est suivi que s'il vivait à la création de l'enfant
    /// (`parent_vivait`) : sinon l'enfant est sa propre racine. Le service n'est jamais un maillon : un enfant direct qui
    /// n'est pas l'un de ses programmes est sa propre tête. Décision d'arrêt : `arret_remontee` (mêmes tests, même ordre)
    fn ascendance(&self, depart: Cle) -> (Vec<Cle>, bool, Lien) {
        let windows = crate::natif::dossier_windows();
        let service = cle(self.pid_service());
        let mut chemin = vec![depart];
        let mut vus = HashSet::from([depart]);
        let mut courant = depart;
        if depart == service {
            return (chemin, true, Lien::ParentService);
        }
        let mut arret = Lien::ParentInconnu;
        while let Some(p) = self.processus.get(&courant) {
            if p.du_service {
                return (chemin, true, Lien::ParentService);
            }
            let parent = Self::cle_parent(p);
            let pp = self.processus.get(&parent);
            let lien = pp.map(|pp| lien_parent(pp.naissance, pp.exacte || pp.par_4688, pp.fin, p.naissance));
            let parent_racine = pp.is_some_and(|pp| racine(&pp.chemin, &windows));
            if let Some(raison) = arret_remontee(lien, parent == service, parent_racine, vus.contains(&parent), parent <= 4, chemin.len()) {
                arret = raison_publiee(p.parent, raison);
                break;
            }
            vus.insert(parent);
            chemin.push(parent);
            courant = parent;
        }
        chemin.reverse();
        (chemin, false, arret)
    }

    /// Chaînes ayant au moins un signal, triées par score décroissant. Hors chaîne : les programmes lancés par le service
    /// et un PID inconnu de l'arbre (ni nom ni chemin : pas de chaîne « PID n »). Le score compte une seule fois un même
    /// comportement (code du signal) répété au même endroit de la chaîne (même suite de programmes depuis la tête) :
    /// un outil qui relance cent fois la même commande ne fait pas monter le score cent fois (T-1)
    pub fn chaines(&self) -> Vec<Chaine> {
        let mut par_racine: HashMap<Cle, Vec<Vec<Cle>>> = HashMap::new();
        // Raison de l'arrêt à chaque tête (T-20) : la même pour toutes les remontées sauf profondeur ou boucle ; la plus
        // petite (ordre de `Lien`) pour un résultat qui ne dépend pas de l'ordre de la table
        let mut liens_tete: HashMap<Cle, Lien> = HashMap::new();
        for &c in self.signaux.keys() {
            if !self.processus.contains_key(&c) {
                continue;
            }
            let (a, du_service, arret) = self.ascendance(c);
            if du_service {
                continue;
            }
            let l = liens_tete.entry(a[0]).or_insert(arret);
            *l = (*l).min(arret);
            par_racine.entry(a[0]).or_default().push(a);
        }
        let mut chaines: Vec<Chaine> = par_racine
            .into_iter()
            .map(|(racine, chemins)| {
                // Arbre de la chaîne : ordre de parcours en profondeur depuis la racine
                let mut membres: Vec<(Cle, u32)> = Vec::new(); // (clé, profondeur)
                for c in &chemins {
                    for (i, &m) in c.iter().enumerate() {
                        if !membres.iter().any(|(p, _)| *p == m) {
                            membres.push((m, i as u32));
                        }
                    }
                }
                membres.sort_by_key(|(m, prof)| (chemins.iter().position(|c| c.contains(m)).unwrap_or(0), *prof));
                let noeuds: Vec<NoeudChaine> = membres
                    .iter()
                    .map(|&(m, prof)| {
                        let p = self.processus.get(&m);
                        let s = self.signaux.get(&m);
                        // T-20 : lien au parent. Tête : raison de l'arrêt de la remontée ; maillon : son parent dans la
                        // chaîne, suivi (même décision que la remontée, relue sur la table)
                        let parent_pid = p.map(|p| p.parent).unwrap_or(0);
                        let parent = p.and_then(|p| self.processus.get(&Self::cle_parent(p)));
                        let lien = if prof == 0 {
                            liens_tete.get(&racine).copied().unwrap_or(Lien::ParentInconnu)
                        } else {
                            match (p, parent) {
                                (Some(p), Some(pp)) => lien_parent(pp.naissance, pp.exacte || pp.par_4688, pp.fin, p.naissance),
                                _ => Lien::ParentInconnu,
                            }
                        };
                        let signaux = s.map(|v| v.as_slice()).unwrap_or(&[]);
                        NoeudChaine {
                            profondeur: prof,
                            pid: pid_de(m),
                            nom: self.nom(m),
                            chemin: p.map(|p| p.chemin.clone()).unwrap_or_default(),
                            ligne_commande: p.map(|p| borner(&p.ligne, LIGNE_PUBLIEE)).unwrap_or_default(),
                            score: s.map(|s| s.iter().map(|x| x.score).sum()).unwrap_or(0),
                            raisons: s.map(|s| s.iter().map(|x| x.raison.clone()).collect::<Vec<_>>().join(" ; ")).unwrap_or_default(),
                            parent_pid,
                            creation: String::new(),
                            creation_exacte: p.is_some_and(|p| p.exacte),
                            vivant: p.is_some_and(|p| p.vivant),
                            fin: String::new(),
                            lien: lien.code().into(),
                            parent_nom: if prof == 0 { nom_parent_publie(lien, parent.map(|pp| pp.nom.as_str())) } else { String::new() },
                            signaux: signaux.iter().take(SIGNAUX_PUBLIES)
                                .map(|x| signal_publie(&x.code, x.score, &x.heure, &x.techniques, &x.raison)).collect(),
                            signaux_tronques: u32::try_from(signaux.len().saturating_sub(SIGNAUX_PUBLIES)).unwrap_or(u32::MAX),
                            naissance_ft: p.map(|p| p.naissance).unwrap_or(0),
                            fin_ft: p.and_then(|p| p.fin),
                            cle: m,
                        }
                    })
                    .collect();
                // Score : chaque comportement compté une fois par place dans la chaîne (suite des noms depuis la tête)
                let mut comptes: HashSet<String> = HashSet::new();
                let mut score = 0;
                for &(m, _) in &membres {
                    let place = chemins.iter().find_map(|c| c.iter().position(|p| *p == m).map(|i| &c[..=i])).unwrap_or(&[]);
                    let place = place.iter().map(|&p| self.nom(p).to_lowercase()).collect::<Vec<_>>().join("/");
                    for s in self.signaux.get(&m).into_iter().flatten() {
                        let comportement = if s.code.is_empty() { &s.raison } else { &s.code };
                        if comptes.insert(format!("{place}|{comportement}")) {
                            score += s.score;
                        }
                    }
                }
                let depuis = chemins.iter().flat_map(|c| c.iter()).filter_map(|p| self.signaux.get(p)).flatten().map(|s| s.heure.clone()).min().unwrap_or_default();
                let resume = chemins
                    .iter()
                    .max_by_key(|c| c.len())
                    .map(|c| c.iter().map(|&p| self.nom(p)).collect::<Vec<_>>().join(" → "))
                    .unwrap_or_default();
                let mut c = Chaine { racine: self.nom(racine), score, resume, depuis, noeuds, ..Default::default() };
                // T-20 : identité et entité, mêmes calculs que l'alerte. Entité : bornée comme celle de l'alerte CHA-001
                // (`commun::entite_bornee`, appelée par `borner_alerte`), donc le même texte (prérelecture de #323, D1) ;
                // identité trop longue : pas publiée, jamais tronquée
                let identite = self.identite(&c);
                let entite = self.entite(&c, &identite);
                c.entite = commun::entite_bornee(&entite);
                c.identite = if identite.chars().count() <= CLE_PUBLIEE { identite } else { String::new() };
                c
            })
            .collect();
        chaines.sort_by(|a, b| b.score.cmp(&a.score));
        chaines
    }

    /// Identité stable d'une chaîne (T-3) : son programme de tête, par PID et heure de création (jamais le texte de la
    /// chaîne, qui change quand elle grossit). Figée à la première alerte, tant que la tête est gardée (D-15) : l'heure
    /// exacte d'un 4688 arrivé ensuite ne la change plus
    fn identite(&self, c: &Chaine) -> String {
        let (pid, p) = c.noeuds.first().map(|n| (n.pid, self.processus.get(&n.cle))).unwrap_or((0, None));
        if let Some((identite, _)) = p.and_then(|p| p.alertee.as_ref()) {
            return identite.clone();
        }
        format!("{}#{pid}@{:x}", c.racine, p.map(|p| p.naissance).unwrap_or(0))
    }

    /// Entité d'incident d'une chaîne (`entite_chaine`), figée à la première alerte, tant que la tête est gardée (D-15) : le
    /// chemin de la tête appris ensuite ne la change plus
    fn entite(&self, c: &Chaine, identite: &str) -> String {
        let tete = c.noeuds.first();
        match tete.and_then(|n| self.processus.get(&n.cle)).and_then(|p| p.alertee.as_ref()) {
            Some((_, entite)) => entite.clone(),
            None => entite_chaine(tete.map(|n| n.chemin.as_str()).unwrap_or_default(), identite),
        }
    }

    /// Alerte pour toute chaîne qui dépasse le seuil avec au moins deux signaux (une fois par niveau atteint ; au plus
    /// PLAFOND_ALERTES_PAR_HEURE par chaîne et par heure, le surplus compté). Entité d'incident : le programme de tête,
    /// par son chemin s'il est connu, sinon par son identité (PID et heure de création) : une chaîne qui grossit reste
    /// un seul incident (T-3), figé à la première alerte (D-15)
    pub fn alertes(&mut self, chaines: &[Chaine]) -> Vec<Alerte> {
        let mut a = Vec::new();
        for c in chaines {
            let signaux = c.noeuds.iter().filter(|n| n.score > 0).map(|n| n.raisons.matches(" ; ").count() + 1).sum::<usize>();
            if c.score < SEUIL_CHAINE || signaux < 2 {
                continue;
            }
            let identite = self.identite(c);
            if self.deja_alertees.get(&identite).map(|&(s, _)| s >= c.score).unwrap_or(false) {
                continue;
            }
            let entite = self.entite(c, &identite);
            if let Some(p) = c.noeuds.first().and_then(|n| self.processus.get_mut(&n.cle)) {
                p.alertee.get_or_insert_with(|| (identite.clone(), entite.clone()));
            }
            self.deja_alertees.insert(identite.clone(), (c.score, Instant::now()));
            // Techniques de la chaîne : celles de ses signaux, dans l'ordre de la chaîne, sans doublon
            let mut techniques: Vec<String> = Vec::new();
            for t in c.noeuds.iter().filter_map(|n| self.signaux.get(&n.cle)).flatten().flat_map(|s| s.techniques.iter()) {
                if !techniques.contains(t) {
                    techniques.push(t.clone());
                }
            }
            let signaux: Vec<&Signal> = c.noeuds.iter().filter_map(|n| self.signaux.get(&n.cle)).flatten().collect();
            // Apports de l'alerte : techniques et signaux forts. Le plafond ne retient que l'alerte qui n'apporte rien de
            // nouveau (une hausse de score par des signaux déjà vus) ; la technique nouvelle ou le signal fort passe, compté
            let apports: Vec<String> = techniques.iter().map(|t| format!("t:{t}"))
                .chain(signaux.iter().filter(|s| signal_fort(&s.code)).map(|s| format!("f:{}", s.code))).collect();
            let fenetre = self.plafond.entry(identite).or_insert_with(|| (Instant::now(), 0, HashSet::new()));
            if fenetre.0.elapsed() >= DUREE_SIGNAL {
                *fenetre = (Instant::now(), 0, HashSet::new());
            }
            let nouveau = apports.iter().any(|x| !fenetre.2.contains(x));
            if fenetre.1 >= PLAFOND_ALERTES_PAR_HEURE {
                if !nouveau {
                    self.plafonnees += 1;
                    crate::mesure::compter("chaines.alertes_plafonnees");
                    continue;
                }
                self.hors_plafond += 1;
                crate::mesure::compter("chaines.alertes_hors_plafond");
            }
            fenetre.1 += 1;
            fenetre.2.extend(apports);
            let dernier = c.noeuds.iter().rev().find(|n| n.score > 0).cloned().unwrap_or_default();
            a.push(Alerte {
                comportement: code_chaine(&signaux.iter().map(|s| (s.code.as_str(), s.raison.as_str())).collect::<Vec<_>>()),
                regle: crate::regles::CHA_001.into(),
                id: commun::nouvel_id(),
                heure: commun::maintenant(),
                niveau: "Critique".into(),
                score: c.score,
                processus: dernier.nom.clone(),
                chemin: dernier.chemin.clone(),
                destination: format!("chaîne : {}", c.resume),
                raisons: format!(
                    "CHAÎNE D'ATTAQUE PROBABLE (score cumulé {}) : {}",
                    c.score,
                    c.noeuds.iter().filter(|n| n.score > 0).map(|n| format!("{} [{}]", n.nom, n.raisons)).collect::<Vec<_>>().join(" → ")
                ),
                // PID repris depuis (D-13) : il désigne un autre programme, il n'est pas donné
                pid: (!est_ancien(dernier.cle)).then_some(dernier.pid),
                mitre: techniques.join(" / "),
                entite,
                ..Default::default()
            });
        }
        a
    }
}
