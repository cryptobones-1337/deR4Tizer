//! Santé des collectes (phase 4, PR 4.4a) : historique des changements d'état des collectes dans le SIEM (source
//! « sante ») et constats SAN-001, SAN-002, SAN-003, SAN-012, SAN-013, SAN-014 et SAN-016. La décision (`Sante::observer`) est pure et testée ;
//! le fil « sante » du moniteur l'applique toutes les 30 s, hors du verrou du moniteur, qu'il ne prend que pour lire le
//! compteur des alertes non suivies.

use crate::collectes::{Collecte, EtatPublie};
use crate::commun::{self, Alerte};
use crate::regles;
use std::collections::{HashMap, VecDeque};

/// Collectes critiques pour SAN-001 (D4-5)
pub const CRITIQUES: [Collecte; 7] = [
    Collecte::JournalDefender, Collecte::EtatDefender, Collecte::JournalSecurite, Collecte::Connexions, Collecte::Processus,
    Collecte::ListesMenaces, Collecte::Persistance,
];
/// Indisponible depuis plus de 30 min : constat
pub const DELAI_S: i64 = 1800;
/// Un constat par collecte (ou par règle, pour SAN-003 et SAN-012) et par 24 h au plus
pub const RAPPEL_S: i64 = 86_400;
/// Plus de 6 changements en une heure : collecte « instable », une ligne par heure au plus dans le SIEM
pub const MAX_CHANGEMENTS_HEURE: usize = 6;
const HEURE_S: i64 = 3600;
/// Période du fil « sante »
pub const PERIODE_S: u64 = 30;

/// Une collecte relue moins souvent que toutes les 15 min (moitié du délai) rattrape son silence après une veille en
/// temps d'éveil, jusqu'à une période (listes de menaces : 1 h) : pour SAN-001, seule compte alors l'indisponibilité
/// notée par la source elle-même, pas son seul silence (relecture de #98, D1 : fausse SAN-001 après chaque nuit)
pub fn silence_compte(c: Collecte) -> bool {
    (c.periode() as i64) <= DELAI_S / 2
}

#[derive(Default)]
struct Suivi {
    etat: String,
    raison: String,
    indisponible_depuis: Option<i64>,
    changements: VecDeque<i64>,
    derniere_ligne_instable: Option<i64>,
    dernier_constat: Option<i64>,
    /// Début de la panne signalée (SAN-001 ou SAN-003), en attente de SAN-002
    signalee: Option<i64>,
}

/// Changement d'état d'une collecte, écrit dans le SIEM (`Source` « sante », `Type` « collecte »)
#[derive(Debug, PartialEq)]
pub struct Changement {
    pub collecte: &'static str,
    pub avant: String,
    pub apres: String,
    pub raison: String,
    /// Plus de 6 changements dans l'heure : cette ligne est la seule de l'heure
    pub instable: bool,
}

/// État de la décision, gardé par le fil « sante » (en mémoire : un redémarrage repart de zéro, et une panne déjà
/// signalée peut l'être une fois de plus)
#[derive(Default)]
pub struct Sante {
    suivis: HashMap<&'static str, Suivi>,
    san003: Option<i64>,
    san012: Option<i64>,
    non_suivies_signalees: u64,
    san004: Option<i64>,
    /// SAN-013 : compteurs du SIEM déjà signalés, et heure du dernier constat
    siem_signale: crate::siem::CompteursSiem,
    san013: Option<i64>,
    /// SAN-013, journal du service : lignes non écrites déjà signalées, et heure du dernier constat (D-22)
    journal_signale: u64,
    san013_journal: Option<i64>,
    /// SAN-013, historique mis de côté : nombre de fichiers déjà signalés
    historiques_signales: usize,
    /// SAN-013, alertes gardées seulement en mémoire (R-4) : heure du dernier constat de l'épisode, et numéro des constats
    san013_alertes: Option<i64>,
    constats_alertes: u64,
    /// SAN-014 : heure du dernier constat de la configuration non chargée
    san014: Option<i64>,
    /// SAN-014 : heure du dernier constat de lecteurs.json mal formé
    san014_lecteurs: Option<i64>,
    constats_lecteurs: u64,
    /// SAN-016 : sous-catégories déjà signalées depuis le démarrage
    san016: Vec<&'static str>,
}

/// Texte de SAN-014 pour lecteurs.json mal formé, écrit aussi au journal Application de Windows : sans lecteur, la liste des
/// alertes n'est lisible qu'en administrateur
pub const LECTEURS_MAL_FORMES: &str = "deR4Tizer : lecteurs.json (comptes autorisés à lire les données) est présent mais mal formé : aucun compte autorisé \
    n'a la lecture du dossier de données (retirée en quelques minutes) et l'interface d'un compte standard n'affiche plus rien de neuf ; le fichier n'est \
    jamais réparé. Que faire, en administrateur : corriger lecteurs.json, ou le supprimer (le compte connecté à la console est \
    alors ajouté)";

/// Alertes gardées seulement en mémoire depuis plus de 60 s (deux essais d'écriture au moins) : SAN-013 ; un verrou bref
/// d'antivirus ou d'indexation n'est pas signalé (R-4)
pub const DELAI_ALERTES_S: i64 = 60;

/// Remontée en échec depuis plus d'une heure : constat SAN-004
pub const DELAI_REMONTEE_S: i64 = 3600;

/// `Inconnue` compte comme indisponible (échec fermé) ; `Desactivee` (par choix) jamais
fn indisponible(e: &EtatPublie) -> bool {
    matches!(e, EtatPublie::Indisponible(_) | EtatPublie::Inconnue)
}

fn constat(regle: &str, niveau: &str, destination: &str, raisons: String) -> Alerte {
    Alerte {
        regle: regle.into(),
        id: commun::nouvel_id(),
        heure: commun::maintenant(),
        niveau: niveau.into(),
        score: match niveau { "Critique" => 10, "Alerte" => 5, _ => 0 },
        processus: "deR4Tizer (santé)".into(),
        destination: destination.into(),
        raisons,
        ..Default::default()
    }
}

fn minutes(s: i64) -> i64 {
    s.max(0) / 60
}

impl Sante {
    /// Décision pure (testée) : à partir de l'état publié de chaque collecte (`etats`), du nombre d'alertes non suivies
    /// depuis le démarrage (`non_suivies`) et de l'heure `t` (secondes), les changements à écrire dans le SIEM et les
    /// constats à lever
    pub fn observer(&mut self, etats: &[(Collecte, EtatPublie, bool)], non_suivies: u64, t: i64) -> (Vec<Changement>, Vec<Alerte>) {
        let mut changements = Vec::new();
        let mut constats = Vec::new();
        // 1. Historique : écrit au changement seulement ; le passage d'« Inconnue » à « Active » (démarrage) est tu
        for (c, e, muette) in etats {
            let s = self.suivis.entry(c.id()).or_default();
            let nom = e.nom();
            if s.etat != nom {
                let avant = std::mem::replace(&mut s.etat, nom.to_string());
                if !avant.is_empty() && !(avant == "Inconnue" && nom == "Active") {
                    s.changements.push_back(t);
                    while s.changements.front().is_some_and(|x| t - x >= HEURE_S) {
                        s.changements.pop_front();
                    }
                    let instable = s.changements.len() > MAX_CHANGEMENTS_HEURE;
                    if !instable || s.derniere_ligne_instable.is_none_or(|d| t - d >= HEURE_S) {
                        if instable {
                            s.derniere_ligne_instable = Some(t);
                        }
                        changements.push(Changement { collecte: c.id(), avant, apres: nom.to_string(), raison: e.raison().to_string(), instable });
                    }
                }
            }
            s.raison = e.raison().to_string();
            let compte = indisponible(e) && !(*muette && !silence_compte(*c));
            s.indisponible_depuis = if compte { Some(s.indisponible_depuis.unwrap_or(t)) } else { None };
            // Audit de #98, S98-01 : le rappel de 24 h vaut pour un épisode ; rétablie, la collecte peut de nouveau être
            // signalée (sinon une panne d'essai rendrait la vraie panne muette pendant 24 h)
            if !indisponible(e) {
                s.dernier_constat = None;
            }
        }
        // 2. SAN-003 : Defender aveugle (journal et état) plus de 30 min ; remplace SAN-001 pour ces deux collectes
        let depuis = |s: &HashMap<&'static str, Suivi>, c: Collecte| s.get(c.id()).and_then(|x| x.indisponible_depuis);
        let aveugle = match (depuis(&self.suivis, Collecte::JournalDefender), depuis(&self.suivis, Collecte::EtatDefender)) {
            (Some(a), Some(b)) => Some(a.max(b)).filter(|d| t - d >= DELAI_S),
            _ => None,
        };
        if depuis(&self.suivis, Collecte::JournalDefender).is_none() || depuis(&self.suivis, Collecte::EtatDefender).is_none() {
            self.san003 = None;
        }
        if let Some(d) = aveugle {
            if self.san003.is_none_or(|x| t - x >= RAPPEL_S) {
                self.san003 = Some(t);
                constats.push(constat(regles::SAN_003, "Critique", "Microsoft Defender",
                    format!("journal et état de Defender illisibles depuis {} min : ni ses détections ni ses réglages ne sont plus vus", minutes(t - d))));
                for c in [Collecte::JournalDefender, Collecte::EtatDefender] {
                    if let Some(s) = self.suivis.get_mut(c.id()) {
                        s.signalee = s.signalee.or(s.indisponible_depuis);
                    }
                }
            }
        }
        // 3. SAN-001 (indisponible plus de 30 min) et SAN-002 (rétablie après un constat)
        for c in CRITIQUES {
            let Some(s) = self.suivis.get_mut(c.id()) else { continue };
            let defender = matches!(c, Collecte::JournalDefender | Collecte::EtatDefender);
            if let Some(d) = s.indisponible_depuis {
                if t - d >= DELAI_S && !(defender && aveugle.is_some()) && s.dernier_constat.is_none_or(|x| t - x >= RAPPEL_S) {
                    s.dernier_constat = Some(t);
                    s.signalee = s.signalee.or(Some(d));
                    let raison = if s.raison.is_empty() { String::new() } else { format!(" ({})", s.raison) };
                    constats.push(constat(regles::SAN_001, "Alerte", c.id(),
                        format!("collecte {} {} depuis {} min{raison} : les règles qui en dépendent se taisent", c.id(),
                            if s.etat == "Inconnue" { "jamais lue" } else { "indisponible" }, minutes(t - d))));
                }
            } else if s.etat == "Active" {
                if let Some(d) = s.signalee.take() {
                    constats.push(constat(regles::SAN_002, "Info", c.id(), format!("collecte {} rétablie après {} min", c.id(), minutes(t - d))));
                }
            }
        }
        // 4. SAN-012 : alertes non suivies faute de place (500 incidents non clos), une fois par 24 h
        if non_suivies > self.non_suivies_signalees && self.san012.is_none_or(|x| t - x >= RAPPEL_S) {
            self.san012 = Some(t);
            self.non_suivies_signalees = non_suivies;
            constats.push(constat(regles::SAN_012, "Critique", "suivi des incidents",
                format!("{non_suivies} alerte(s) non suivie(s) depuis le démarrage : 500 incidents non clos ; elles restent dans la liste des alertes")));
        }
        (changements, constats)
    }
}

impl Sante {
    /// SAN-004 (pure, testée) : remontée configurée et en échec depuis `echec_depuis` (secondes) ; une fois par panne et
    /// par 24 h au plus. Constat local : la boucle des notifications ne le remonte jamais (on ne peut pas)
    pub fn observer_remontee(&mut self, echec_depuis: Option<i64>, t: i64) -> Option<Alerte> {
        let Some(d) = echec_depuis else {
            self.san004 = None;
            return None;
        };
        if t - d < DELAI_REMONTEE_S || self.san004.is_some_and(|x| t - x < RAPPEL_S) {
            return None;
        }
        self.san004 = Some(t);
        Some(constat(regles::SAN_004, "Alerte", "remontée des alertes",
            format!("les alertes ne parviennent plus au prestataire depuis {} min (voir la page Santé) : elles restent dans la liste des alertes", minutes(t - d))))
    }
}

impl Sante {
    /// SAN-013 (pure, testée ; audit du 2026-11-23, A-6-3) : historique du SIEM incomplet. Constat à la première perte
    /// d'événements (file pleine), au premier événement non écrit faute de place dans le fichier du jour, ou parce que ce
    /// fichier ne s'ouvre ou ne s'écrit pas (audit du 2026-11-29, D-21), et à la première suppression d'un jour précédent pour
    /// la taille totale, chacun aussitôt ; une hausse d'un compteur déjà signalé : une fois par 24 h au plus. Une inondation
    /// d'événements qui masquerait une attaque est donc dite, jamais tue
    pub fn observer_siem(&mut self, c: crate::siem::CompteursSiem, t: i64) -> Option<Alerte> {
        let s = self.siem_signale;
        let premiere = (c.pertes > 0 && s.pertes == 0) || (c.plafonnes > 0 && s.plafonnes == 0) || (c.purges_taille > 0 && s.purges_taille == 0)
            || (c.non_ecrits > 0 && s.non_ecrits == 0);
        let hausse = c.pertes > s.pertes || c.plafonnes > s.plafonnes || c.purges_taille > s.purges_taille || c.non_ecrits > s.non_ecrits;
        if !premiere && !(hausse && self.san013.is_none_or(|x| t - x >= RAPPEL_S)) {
            return None;
        }
        self.san013 = Some(t);
        self.siem_signale = c;
        let mut parties = Vec::new();
        if c.pertes > 0 {
            parties.push(format!("{} événement(s) perdu(s), file pleine", c.pertes));
        }
        if c.plafonnes > 0 {
            parties.push(format!("{} événement(s) non écrit(s), plafond du jour atteint ({} Mo)", c.plafonnes, crate::siem::PLAFOND_JOUR / (1024 * 1024)));
        }
        if c.non_ecrits > 0 {
            parties.push(format!("{} événement(s) non écrit(s), fichier du jour impossible à ouvrir ou à écrire (tenu ouvert, disque plein), ou heure de l'événement illisible", c.non_ecrits));
        }
        if c.purges_taille > 0 {
            parties.push(format!("{} fichier(s) d'un jour précédent supprimé(s) pour la taille totale (1 Go)", c.purges_taille));
        }
        Some(constat(regles::SAN_013, "Alerte", "mini-SIEM",
            format!("historique du mini-SIEM incomplet depuis le démarrage : {} ; une inondation d'événements ou un fichier tenu ouvert peut masquer une attaque (les alertes restent dans la liste des alertes)", parties.join(" ; "))))
    }
}

impl Sante {
    /// SAN-013 pour le journal du service (pure, testée ; audit du 2026-11-29, D-22) : lignes non écrites dans journal.txt
    /// depuis le démarrage (fichier tenu ouvert par un compte lecteur, plafond, disque plein). Constat à la première ; une
    /// hausse : une fois par 24 h au plus
    pub fn observer_journal(&mut self, non_ecrites: u64, t: i64) -> Option<Alerte> {
        let premiere = non_ecrites > 0 && self.journal_signale == 0;
        let hausse = non_ecrites > self.journal_signale;
        if !premiere && !(hausse && self.san013_journal.is_none_or(|x| t - x >= RAPPEL_S)) {
            return None;
        }
        self.san013_journal = Some(t);
        self.journal_signale = non_ecrites;
        Some(constat(regles::SAN_013, "Alerte", "journal du service",
            format!("journal du service incomplet : {non_ecrites} ligne(s) non écrite(s) dans journal.txt depuis le démarrage (fichier tenu ouvert par un autre \
                programme, plafond atteint ou disque plein) ; leur texte est perdu (les alertes et le mini-SIEM ne passent pas par ce fichier)")))
    }
}

impl Sante {
    /// SAN-013 pour l'historique des alertes (pure, testée ; décision du mainteneur du 2026-11-30) : fichiers mis de côté
    /// depuis le démarrage, jamais rechargés (une relecture de plus, en SYSTEM et sous le verrou du moniteur, d'un fichier
    /// qu'un autre programme tient peut-être) ; une fois par fichier
    pub fn observer_historique(&mut self, mis_de_cote: &commun::HistoriquesMisDeCote) -> Option<Alerte> {
        let nouveaux = mis_de_cote.total.saturating_sub(self.historiques_signales);
        if nouveaux == 0 {
            return None;
        }
        // Noms gardés jusqu'à une borne : au-delà, seul le compte est dit
        let noms = mis_de_cote.noms.get(self.historiques_signales..).unwrap_or_default().iter().take(5).map(String::as_str).collect::<Vec<_>>();
        let suite = if nouveaux > noms.len() { "…" } else { "" };
        let noms = noms.join(", ");
        self.historiques_signales = mis_de_cote.total;
        Some(constat(regles::SAN_013, "Alerte", "historique mis de côté",
            // Numéro en tête : deux mises de côté du même jour n'ont pas la même clé de dédoublonnage (moniteur::cle_alerte, B-2)
            format!("mise de côté n° {} : {nouveaux} fichier(s) d'historique des alertes ou de suivi des incidents, pas rechargé(s) : {noms}{suite}. Raison dans le \
                nom : non-lu (tenu ouvert), refuse (propriétaire ou lien), illisible, trop-grand, partiel (copie : le reste est dans la liste). Des alertes ou des \
                incidents d'avant ne sont plus dans la liste, ils restent dans ces fichiers du dossier de données (rien n'est gardé d'un lien supprimé). Un programme \
                a pu tenir le fichier ouvert ou l'abîmer", mis_de_cote.total)))
    }
}

impl Sante {
    /// SAN-013 pour les alertes gardées seulement en mémoire (pure, testée ; R-4) : alertes.json pas remplacé depuis plus de
    /// DELAI_ALERTES_S (fichier tenu ouvert, par exemple par un compte autorisé en lecture, ou écriture retenue). Une fois
    /// par épisode (fini à la première écriture réussie), rappel au plus une fois par 24 h ; numéroté, pour qu'un nouvel
    /// épisode ou un rappel ne soit pas avalé par le dédoublonnage de 24 h (moniteur::cle_alerte, B-2). Il part vers la
    /// remontée, qui ne passe pas par le fichier. Critique (décision du mainteneur, 2026-12-02, comme SAN-014 pour lecteurs.json) :
    /// l'utilisateur ne voit plus ses nouvelles alertes, et le niveau minimal de la remontée est Critique par défaut
    pub fn observer_alertes(&mut self, n: commun::AlertesNonEcrites, t: i64) -> Option<Alerte> {
        let Some(d) = n.depuis.filter(|_| n.nombre > 0) else {
            self.san013_alertes = None;
            return None;
        };
        if t - d < DELAI_ALERTES_S || self.san013_alertes.is_some_and(|x| t - x < RAPPEL_S) {
            return None;
        }
        self.san013_alertes = Some(t);
        self.constats_alertes += 1;
        Some(constat(regles::SAN_013, "Critique", "historique des alertes",
            format!("constat n° {} : {} alerte(s) récente(s) gardée(s) seulement en mémoire : alertes.json n'a pas pu être écrit depuis {} min (souvent : \
                fichier tenu ouvert par un autre programme, par exemple un compte autorisé en lecture). L'interface ne les montre pas tant que le fichier \
                n'est pas écrit (nouvel essai toutes les 30 s) ; elles sont remontées si la remontée est réglée et si leur niveau atteint le niveau minimal de la remontée, et seront perdues si le fichier est \
                encore tenu à l'arrêt du service", self.constats_alertes, n.nombre, minutes(t - d))))
    }
}

impl Sante {
    /// SAN-014 (pure, testée ; audit du 2026-11-23, C-3) : config.json présent mais non chargé (illisible, refusé ou mal
    /// formé) : le service tourne avec la configuration par défaut et ne la réécrit pas. Constat dès que l'état est vu, puis
    /// une fois par 24 h au plus tant qu'il dure ; revenu à la normale, un nouvel épisode est signalé aussitôt
    pub fn observer_config(&mut self, non_chargee: bool, t: i64) -> Option<Alerte> {
        if !non_chargee {
            self.san014 = None;
            return None;
        }
        if self.san014.is_some_and(|x| t - x < RAPPEL_S) {
            return None;
        }
        self.san014 = Some(t);
        Some(constat(regles::SAN_014, "Critique", "configuration",
            "config.json est présent mais n'a pas pu être chargé (illisible, refusé ou mal formé) : deR4Tizer tourne avec la configuration par défaut \
             (réglages, remontée, filtrage) et ne réécrit pas le fichier ; les réglages sont refusés. Voir le journal, corriger ou retirer config.json, puis redémarrer le service".into()))
    }

    /// SAN-014 pour lecteurs.json mal formé (pure, testée ; décision du mainteneur du 2026-11-30) : plus aucun compte n'a la
    /// lecture, le fichier n'est pas réparé. Même rythme que `observer_config`, mais un nouvel épisode seulement après une
    /// liste chargée ou vue absente : pas lue (`non_lus`), l'état d'avant est gardé, sinon un compte qui garde un handle ouvert
    /// lèverait une alerte critique à chaque verrou posé et retiré (audit du lot A2, A-3)
    pub fn observer_lecteurs(&mut self, mal_formes: bool, non_lus: bool, t: i64) -> Option<Alerte> {
        if non_lus {
            return None;
        }
        if !mal_formes {
            self.san014_lecteurs = None;
            return None;
        }
        if self.san014_lecteurs.is_some_and(|x| t - x < RAPPEL_S) {
            return None;
        }
        self.san014_lecteurs = Some(t);
        // Numéro en tête : un nouvel épisode ou un rappel n'est pas avalé par le dédoublonnage de 24 h (moniteur::cle_alerte, B-2)
        self.constats_lecteurs += 1;
        Some(constat(regles::SAN_014, "Critique", "comptes autorisés", format!("constat n° {} : {LECTEURS_MAL_FORMES}", self.constats_lecteurs)))
    }

    /// SAN-016 (pure, testée ; DL-3) : sous-catégories d'audit par défaut de Windows mises à 0 par l'audit.csv d'une version
    /// précédente ; une fois par démarrage, puis seulement si une de plus est vue
    pub fn observer_audit(&mut self, coupees: &[&'static str]) -> Option<Alerte> {
        if coupees.iter().all(|c| self.san016.contains(c)) {
            return None;
        }
        self.san016.extend(coupees.iter().filter(|c| !self.san016.contains(c)).copied().collect::<Vec<_>>());
        Some(constat(regles::SAN_016, "Alerte", "stratégie d'audit",
            format!("{} sous-catégorie(s) d'audit activée(s) par défaut par Windows sont à 0 et une version précédente de deR4Tizer, dont l'audit.csv \
                 coupait les sous-catégories absentes du fichier, a pu les couper : {}. Les valeurs d'avant ne sont pas connues : deR4Tizer ne les remet pas de lui-même. \
                 Tant que cet audit.csv est en place, chaque mise à jour des stratégies les remet à 0 : pour le retirer, annulez ou appliquez une règle \
                 d'audit de la page Baseline. Puis, au besoin, rétablissez-les en administrateur : « Remettre les valeurs par défaut de Windows… » de la page \
                 Baseline (interface par défaut ; l'interface classique, --classique, n'a pas ce bouton), ou auditpol /set",coupees.len(), coupees.join(", "))))
    }
}

/// Compteurs du battement quotidien (pur, testé) : collectes actives et indisponibles (Inconnue comptée indisponible ;
/// désactivées ni l'un ni l'autre), et collectes critiques indisponibles
pub fn compteurs(etats: &[(Collecte, EtatPublie, bool)], incidents_non_clos: usize) -> crate::notifications::Compteurs {
    crate::notifications::Compteurs {
        incidents_non_clos,
        collectes_actives: etats.iter().filter(|(_, e, _)| matches!(e, EtatPublie::Active | EtatPublie::Partielle(_))).count(),
        collectes_indisponibles: etats.iter().filter(|(_, e, _)| indisponible(e)).count(),
        critiques_indisponibles: etats.iter().filter(|(c, e, _)| CRITIQUES.contains(c) && indisponible(e)).map(|(c, _, _)| c.id()).collect(),
    }
}

/// Événement du SIEM d'un changement d'état de collecte (pur, testé)
pub fn evenement(c: &Changement) -> crate::siem::Evenement {
    let raison = if c.raison.is_empty() { String::new() } else { format!(" ({})", c.raison) };
    let instable = if c.instable { " ; collecte instable : plus de 6 changements dans l'heure, une ligne par heure" } else { "" };
    crate::siem::Evenement {
        heure: commun::maintenant(),
        source: "sante".into(),
        type_: "collecte".into(),
        niveau: if c.apres == "Indisponible" { "Alerte" } else { "Info" }.into(),
        destination: c.collecte.into(),
        message: crate::siem::texte_sur(&format!("collecte {} : {} → {}{raison}{instable}", c.collecte, c.avant, c.apres), 400),
        ..Default::default()
    }
}

/// Secondes depuis l'époque Unix
pub fn secondes() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ------------------------------------------------------------ santé de l'interface (phase 4, PR 4.5a)

/// Délai de grâce après l'ouverture d'une session (ou le démarrage du service) : lancement par la clé Run
pub const GRACE_INTERFACE_S: i64 = 300;
/// Interface absente plus de 15 min d'une session active : SAN-010
pub const ABSENCE_INTERFACE_S: i64 = 900;
/// 3 disparitions en une heure dans une même session : SAN-011
pub const MAX_DISPARITIONS_HEURE: usize = 3;
/// SAN-010 est critique, donc hors du plafond de la remontée : 3 constats au plus par session et par 24 h. Sinon un programme
/// du compte, qui alterne arrêt et retour de l'interface, en ferait 90 par jour (audit de #101, S101-15)
pub const MAX_SAN010_JOUR: usize = 3;

#[derive(Default)]
struct SuiviSession {
    vue_depuis: i64,
    presente: bool,
    /// Début de l'absence comptée (disparition, ou fin du délai de grâce si jamais vue)
    absente_depuis: Option<i64>,
    disparitions: VecDeque<i64>,
    san010: Option<i64>,
    san011: Option<i64>,
    /// Constats SAN-010 des dernières 24 h, et plafond déjà signalé
    constats_san010: VecDeque<i64>,
    plafond_signale: bool,
}

/// Événement de l'interface, écrit dans le SIEM (`Source` « sante », `Type` « interface »)
#[derive(Debug, PartialEq)]
pub struct EvenementInterface {
    pub session: u32,
    pub texte: String,
    pub niveau: &'static str,
}

/// État des interfaces par session, gardé par le fil « sante » (en mémoire)
#[derive(Default)]
pub struct Interfaces {
    sessions: HashMap<u32, SuiviSession>,
}

impl Interfaces {
    /// Décision pure (testée) : `actives` (sessions actives avec un utilisateur) et `avec_interface` (sessions où tourne
    /// l'interface installée, chemin exact) à l'heure `t`. Le service ne relance rien : il repère et signale. Il ne
    /// distingue pas un « Quitter » volontaire d'un arrêt forcé (un programme sous le même compte ferait pareil)
    pub fn observer(&mut self, actives: &[u32], avec_interface: &[u32], t: i64) -> (Vec<EvenementInterface>, Vec<Alerte>) {
        let (mut evenements, mut constats) = (Vec::new(), Vec::new());
        // Sessions fermées : oubliées
        self.sessions.retain(|s, _| actives.contains(s));
        for &id in actives {
            let s = self.sessions.entry(id).or_insert_with(|| SuiviSession { vue_depuis: t, ..Default::default() });
            if avec_interface.contains(&id) {
                if !s.presente && s.absente_depuis.is_some() {
                    evenements.push(EvenementInterface { session: id, texte: format!("interface de nouveau présente dans la session {id}"), niveau: "Info" });
                }
                s.presente = true;
                s.absente_depuis = None;
                s.san010 = None;
                continue;
            }
            if s.presente {
                s.presente = false;
                s.absente_depuis = Some(t);
                s.disparitions.push_back(t);
                evenements.push(EvenementInterface { session: id, texte: format!("interface disparue de la session {id}"), niveau: "Alerte" });
            } else if s.absente_depuis.is_none() && t - s.vue_depuis >= GRACE_INTERFACE_S {
                s.absente_depuis = Some(s.vue_depuis + GRACE_INTERFACE_S);
                evenements.push(EvenementInterface { session: id, texte: format!("interface absente de la session {id} après le délai de grâce"), niveau: "Alerte" });
            }
            while s.disparitions.front().is_some_and(|x| t - x >= 3600) {
                s.disparitions.pop_front();
            }
            if let Some(d) = s.absente_depuis {
                if t - d >= ABSENCE_INTERFACE_S && s.san010.is_none_or(|x| t - x >= RAPPEL_S) {
                    s.san010 = Some(t);
                    while s.constats_san010.front().is_some_and(|x| t - x >= RAPPEL_S) {
                        s.constats_san010.pop_front();
                    }
                    if s.constats_san010.len() >= MAX_SAN010_JOUR {
                        if !s.plafond_signale {
                            s.plafond_signale = true;
                            evenements.push(EvenementInterface { session: id, texte: format!("interface absente de la session {id} : plafond de {MAX_SAN010_JOUR} constats par 24 h atteint, les suivants ne sont plus levés"), niveau: "Alerte" });
                        }
                    } else {
                        s.plafond_signale = false;
                        s.constats_san010.push_back(t);
                        // Critique (décision du mainteneur, 2026-10-31) : constat local que personne ne voit, l'interface étant absente
                        constats.push(constat(regles::SAN_010, "Critique", &format!("session {id}"),
                            format!("interface de deR4Tizer absente de la session {id} depuis {} min : plus de notification locale ; la surveillance et la remontée continuent{}", minutes(t - d),
                                if s.constats_san010.len() == MAX_SAN010_JOUR { " ; plafond atteint, plus de constat pour cette session jusqu'à 24 h" } else { "" })));
                    }
                }
            }
            if s.disparitions.len() >= MAX_DISPARITIONS_HEURE && s.san011.is_none_or(|x| t - x >= RAPPEL_S) {
                s.san011 = Some(t);
                constats.push(constat(regles::SAN_011, "Alerte", &format!("session {id}"),
                    format!("interface de deR4Tizer arrêtée {} fois en une heure dans la session {id}", s.disparitions.len())));
            }
        }
        (evenements, constats)
    }
}

/// Sessions où l'interface est attendue (pur, testé) : aucune si le lancement a été refusé à l'installation
/// (`LANCEMENT_SESSION=0` : une session sans interface est le choix de l'administrateur, SAN-010 serait faux)
pub fn sessions_attendues(lancement_pose: bool, actives: Vec<u32>) -> Vec<u32> {
    if lancement_pose { actives } else { Vec::new() }
}

/// Événement du SIEM de l'interface (pur, testé)
pub fn evenement_interface(e: &EvenementInterface) -> crate::siem::Evenement {
    crate::siem::Evenement {
        heure: commun::maintenant(),
        source: "sante".into(),
        type_: "interface".into(),
        niveau: e.niveau.into(),
        destination: format!("session {}", e.session),
        message: crate::siem::texte_sur(&e.texte, 400),
        ..Default::default()
    }
}

/// Chemin installé de l'interface : `deR4Tizer.exe` à côté du service
pub fn chemin_interface() -> Option<String> {
    let service = std::env::current_exe().ok()?;
    Some(service.parent()?.join("deR4Tizer.exe").to_string_lossy().to_string())
}

