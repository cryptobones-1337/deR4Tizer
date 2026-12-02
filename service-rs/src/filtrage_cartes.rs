//! Activation du filtrage sur les cartes réseau (phase 7, PR 7.4, accord explicite du mainteneur du 2026-11-12) :
//! cartes Ethernet et Wi-Fi matérielles actives (`dns_surveillance::filtrable`, jamais une carte virtuelle) réglées
//! sur le résolveur local (`127.0.0.1` puis leurs serveurs d'origine en secours ; `::1` puis les serveurs IPv6
//! d'origine), état d'origine enregistré avant toute modification, vérifié après, restauré à l'identique (DHCP redevient
//! DHCP).
//!
//! Préalables de l'audit de #161 (S161-02, threat-model) :
//! - jamais de carte réglée sans la liaison exclusive du port 53 tenue par le service (le résolveur démarre et répond
//!   avant le réglage) ;
//! - cartes rendues avant de relâcher le port : désactivation, arrêt du service, désinstallation, silence de l'amont ;
//! - contrôle au démarrage du service : réglage refait seulement si le résolveur a pu se lier, sinon cartes rendues.
//!
//! Refus (D7-5, recommandation appliquée) : poste avec un suffixe DNS principal (signe d'un poste joint à un domaine
//! Active Directory), stratégie DNS ou NRPT posée par stratégie de groupe, port 53 de la boucle locale déjà pris.

use crate::commun;
use serde::{Deserialize, Serialize};

pub const FICHIER: &str = "filtrage-origine.json";

/// État d'origine d'une carte, enregistré avant toute modification
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", default)]
pub struct OrigineCarte {
    /// AdapterName (GUID entre accolades)
    pub id: String,
    pub nom: String,
    /// Serveurs IPv4 réglés à la main (NameServer de Tcpip) ; vide : DHCP
    pub ns4: String,
    /// Serveurs IPv6 réglés à la main (NameServer de Tcpip6) ; vide : automatique
    pub ns6: String,
    /// Serveurs effectifs à l'activation (secours et amont du résolveur)
    pub dns4: Vec<String>,
    pub dns6: Vec<String>,
}

/// NameServer d'une carte : `Some("")` si la clé ou la valeur n'existe pas (carte disparue, DHCP) ; None si la lecture
/// échoue autrement (droits, registre illisible), jamais confondu avec « aucun serveur » (audit de #281, S281-02)
fn registre_ns_lu(pile: &str, id: &str) -> Option<String> {
    use std::io::ErrorKind::NotFound;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let k = match winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{pile}\Parameters\Interfaces\{id}")) {
        Ok(k) => k,
        Err(e) if e.kind() == NotFound => return Some(String::new()),
        Err(_) => return None,
    };
    match k.get_value::<String, _>("NameServer") {
        Ok(v) => Some(v.trim().to_string()),
        Err(e) if e.kind() == NotFound => Some(String::new()),
        Err(_) => None,
    }
}

fn registre_ns(pile: &str, id: &str) -> String {
    registre_ns_lu(pile, id).unwrap_or_default()
}

/// Carte encore sur la boucle locale d'après ses NameServer lus (pure, testée) : une lecture impossible (None) compte
/// comme « encore sur la boucle » : le port n'est jamais relâché sur une lecture ratée (S281-02)
pub fn sur_la_boucle_lu(ns4: Option<&str>, ns6: Option<&str>) -> bool {
    ns4.map_or(true, |v| serveurs(v).iter().any(|s| s == "127.0.0.1")) || ns6.map_or(true, |v| serveurs(v).iter().any(|s| s == "::1"))
}

/// Réglage vérifié d'après les NameServer relus (pure, testée) : une lecture impossible n'est jamais une vérification
/// réussie, même pour un retour au DHCP (valeur attendue vide) (S281-02)
pub fn reglage_verifie(lu4: Option<&str>, lu6: Option<&str>, ns4: &str, ns6: &str) -> bool {
    matches!((lu4, lu6), (Some(a), Some(b)) if meme_liste(a, ns4) && meme_liste(b, ns6))
}

/// Liste de serveurs d'un NameServer (virgules ou espaces) (pure)
pub fn serveurs(ns: &str) -> Vec<String> {
    ns.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

/// Serveur DNS utilisable comme amont ou comme secours (pur, testé ; constat T-10 de l'audit du 2026-11-23) : ni la
/// boucle locale, ni l'adresse nulle, ni une adresse de diffusion groupée, ni une adresse IPv6 de site local (`fec0::/10`,
/// dépréciée par la RFC 3879 : Windows met `fec0:0:0:ffff::1`, `::2` et `::3` par défaut sur une carte IPv6 sans serveur
/// annoncé, et aucun serveur n'y répond), ni une adresse IPv6 de lien local (`fe80::/10` : le relevé ne garde pas sa
/// zone, elle serait injoignable)
pub fn amont_utilisable(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => !v.is_loopback() && !v.is_unspecified() && !v.is_multicast() && !v.is_broadcast(),
        std::net::IpAddr::V6(v) => {
            let tete = v.segments()[0] & 0xffc0;
            !v.is_loopback() && !v.is_unspecified() && !v.is_multicast() && tete != 0xfec0 && tete != 0xfe80
        }
    }
}

/// Origine des cartes réglables actives (`dns_surveillance::filtrable` : Ethernet ou Wi-Fi matérielles) (pure à partir
/// du relevé et des NameServer lus) ; serveurs effectifs filtrés par `amont_utilisable`
pub fn origine_de(cartes: &[crate::dns_surveillance::CarteDns], ns: &dyn Fn(&str, &str) -> String) -> Vec<OrigineCarte> {
    use std::net::IpAddr;
    cartes.iter().filter(|c| crate::dns_surveillance::filtrable(c)).map(|c| {
        let ips: Vec<IpAddr> = c.dns.iter().filter_map(|d| d.parse::<IpAddr>().ok()).filter(amont_utilisable).collect();
        OrigineCarte {
            id: c.id.clone(), nom: c.nom.clone(), ns4: ns("Tcpip", &c.id), ns6: ns("Tcpip6", &c.id),
            dns4: ips.iter().filter(|i| i.is_ipv4()).map(IpAddr::to_string).take(3).collect(),
            dns6: ips.iter().filter(|i| i.is_ipv6()).map(IpAddr::to_string).take(3).collect(),
        }
    }).collect()
}

/// Serveurs d'une liste enregistrée encore utilisables (une origine enregistrée avant le constat T-10 peut garder
/// `fec0:0:0:ffff::1`)
fn utilisables(l: &[String]) -> impl Iterator<Item = String> + '_ {
    l.iter().filter(|s| s.parse::<std::net::IpAddr>().is_ok_and(|i| amont_utilisable(&i))).cloned()
}

/// Valeurs réglées à l'activation (pure, testée) : résolveur local d'abord, serveurs d'origine utilisables en secours
pub fn valeurs_activees(o: &OrigineCarte) -> (String, String) {
    let quatre: Vec<String> = std::iter::once("127.0.0.1".to_string()).chain(utilisables(&o.dns4)).collect();
    let six: Vec<String> = std::iter::once("::1".to_string()).chain(utilisables(&o.dns6)).collect();
    (quatre.join(","), six.join(","))
}

/// Carte déjà réglée sur le résolveur local (une activation précédente non rendue) : on ne l'enregistre pas comme origine
pub fn deja_reglee(o: &OrigineCarte) -> bool {
    serveurs(&o.ns4).first().is_some_and(|s| s == "127.0.0.1") || serveurs(&o.ns6).first().is_some_and(|s| s == "::1")
}

/// Égalité de deux listes de serveurs, aux séparateurs près (pure)
pub fn meme_liste(a: &str, b: &str) -> bool {
    serveurs(a) == serveurs(b)
}

fn guid(id: &str) -> Result<windows::core::GUID, String> {
    let s = id.trim_matches(['{', '}']);
    windows::core::GUID::try_from(s).map_err(|_| format!("identifiant de carte invalide : {id}"))
}

/// Règle les serveurs DNS d'une carte (IPv4 puis IPv6) ; chaîne vide : retour au DHCP ou à l'automatique
fn regler(id: &str, ns4: &str, ns6: &str) -> Result<(), String> {
    use windows::core::PWSTR;
    use windows::Win32::NetworkManagement::IpHelper::{SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER};
    let g = guid(id)?;
    for (valeur, drapeaux) in [(ns4, DNS_SETTING_NAMESERVER as u64), (ns6, (DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6) as u64)] {
        let mut large: Vec<u16> = valeur.encode_utf16().chain(std::iter::once(0)).collect();
        let r = DNS_INTERFACE_SETTINGS { Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: drapeaux, NameServer: PWSTR(large.as_mut_ptr()), ..Default::default() };
        let e = unsafe { SetInterfaceDnsSettings(g, &r) };
        if e.0 != 0 {
            return Err(format!("SetInterfaceDnsSettings en échec ({}) pour {}", e.0, if drapeaux & DNS_SETTING_IPV6 as u64 != 0 { "IPv6" } else { "IPv4" }));
        }
    }
    Ok(())
}

/// Comment rendre ou régler une carte (pure, testée ; relecture de #164, constat 2 : carte disparue depuis
/// l'activation, station d'accueil, clé USB, carte désactivée)
#[derive(Debug, PartialEq, Eq)]
pub enum Remise {
    /// Par l'API (carte présente)
    Api,
    /// L'API refuse (carte absente) mais sa clé existe : valeur écrite dans le registre, reprise par Windows au retour de
    /// la carte
    Registre,
    /// Plus aucune clé pour cette carte : rien ne pointe sur la boucle locale, la carte compte comme rendue
    Rien,
}

/// `presente` : la carte figure dans le relevé courant. Une carte présente que l'API refuse garde l'erreur (et donc le
/// port) : le registre seul pourrait différer du réglage actif (audit de #164, S164-06)
pub fn remise(api_ok: bool, presente: bool, cle_existe: bool) -> Result<Remise, ()> {
    match (api_ok, presente, cle_existe) {
        (true, _, _) => Ok(Remise::Api),
        (false, true, _) => Err(()),
        (false, false, true) => Ok(Remise::Registre),
        (false, false, false) => Ok(Remise::Rien),
    }
}

/// Clé du registre d'une carte, composée à partir du GUID analysé, jamais de la chaîne lue dans l'origine (S164-06)
fn nom_cle(g: &windows::core::GUID) -> String {
    format!("{{{g:?}}}")
}

fn cle_carte(pile: &str, g: &windows::core::GUID) -> Option<winreg::RegKey> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
    winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"SYSTEM\CurrentControlSet\Services\{pile}\Parameters\Interfaces\{}", nom_cle(g)), KEY_READ | KEY_SET_VALUE).ok()
}

/// Écrit NameServer dans le registre (carte absente) ; une chaîne vide efface le réglage statique (DHCP)
fn ecrire_registre(g: &windows::core::GUID, ns4: &str, ns6: &str) -> Result<(), String> {
    for (pile, v) in [("Tcpip", ns4), ("Tcpip6", ns6)] {
        if let Some(k) = cle_carte(pile, g) {
            k.set_value("NameServer", &v.to_string()).map_err(|e| format!("registre {pile} : {e}"))?;
        }
    }
    Ok(())
}

/// Règle puis vérifie (relecture du registre) ; erreur si l'écart persiste. Carte absente : registre écrit directement ;
/// carte sans clé : comptée comme rendue
fn regler_et_verifier(o: &OrigineCarte, ns4: &str, ns6: &str) -> Result<(), String> {
    // GUID validé d'abord : aucun repli avec un identifiant qui n'en est pas un (S164-06)
    let g = guid(&o.id)?;
    let api = regler(&o.id, ns4, ns6);
    let presente = api.is_err() && crate::dns_surveillance::releve().map(|l| l.iter().any(|c| c.id.eq_ignore_ascii_case(&o.id))).unwrap_or(true);
    let cle = cle_carte("Tcpip", &g).is_some() || cle_carte("Tcpip6", &g).is_some();
    match remise(api.is_ok(), presente, cle) {
        Ok(Remise::Api) => {}
        Ok(Remise::Registre) => ecrire_registre(&g, ns4, ns6).map_err(|e| format!("carte « {} » absente ({}) ; {e}", o.nom, api.err().unwrap_or_default()))?,
        Ok(Remise::Rien) => return Ok(()),
        Err(()) => return Err(format!("carte « {} » présente mais réglage refusé : {}", o.nom, api.err().unwrap_or_default())),
    }
    let (lu4, lu6) = (registre_ns_lu("Tcpip", &o.id), registre_ns_lu("Tcpip6", &o.id));
    if reglage_verifie(lu4.as_deref(), lu6.as_deref(), ns4, ns6) {
        Ok(())
    } else {
        let lu = |v: &Option<String>| v.clone().unwrap_or_else(|| "illisible".into());
        Err(format!("carte « {} » : réglage non vérifié (lu « {} » / « {} », attendu « {ns4} » / « {ns6} »)", o.nom, lu(&lu4), lu(&lu6)))
    }
}

pub fn appliquer(o: &OrigineCarte) -> Result<(), String> {
    let (ns4, ns6) = valeurs_activees(o);
    regler_et_verifier(o, &ns4, &ns6)
}

pub fn restaurer(o: &OrigineCarte) -> Result<(), String> {
    regler_et_verifier(o, &o.ns4, &o.ns6)
}

/// Remise de repli d'une carte (audit de #164, S164-02) : ses serveurs d'origine en statique, sans `127.0.0.1` ni `::1`.
/// Utilisée quand la remise à l'identique a échoué deux fois et que le port va être relâché (arrêt du service)
pub fn retirer_boucle(o: &OrigineCarte) -> Result<(), String> {
    regler_et_verifier(o, &o.dns4.join(","), &o.dns6.join(","))
}

/// Une carte de la liste pointe-t-elle encore sur la boucle locale ? (relecture du registre)
pub fn encore_sur_la_boucle(l: &[OrigineCarte]) -> bool {
    l.iter().any(|o| sur_la_boucle_lu(registre_ns_lu("Tcpip", &o.id).as_deref(), registre_ns_lu("Tcpip6", &o.id).as_deref()))
}

/// Suite d'un réglage des cartes en échec à l'activation (pure, testée ; constat B-3-01 de l'audit du 2026-11-23).
/// `sur_la_boucle` : cartes qui pointent encore sur la boucle locale après la remise (`encore_sur_la_boucle`). Vrai :
/// le résolveur garde le port 53 en simple relais et la remise est mise en attente (la sonde réessaie toutes les 5
/// minutes), comme à la désactivation, au démarrage et à l'arrêt ; faux : tout est rendu, résolveur arrêté et origine
/// effacée. Rend aussi le message de l'erreur
pub fn apres_echec_reglage(sur_la_boucle: &[String], erreur: &str) -> (bool, String) {
    if sur_la_boucle.is_empty() {
        (false, format!("Réglage des cartes en échec, cartes rendues : {erreur}"))
    } else {
        (true, format!("Réglage des cartes en échec, remise incomplète : la carte {} pointe encore sur le résolveur local, qui garde le port 53 en simple relais (rien n'est bloqué) ; remise en attente, nouvel essai toutes les 5 minutes, ou désactivez le filtrage : {erreur}",
            sur_la_boucle.join(", ")))
    }
}

/// Rend toutes les cartes ; erreurs réunies (aucune n'arrête les suivantes)
pub fn restaurer_toutes(l: &[OrigineCarte]) -> Result<(), String> {
    let e: Vec<String> = l.iter().filter_map(|o| restaurer(o).err()).collect();
    if e.is_empty() { Ok(()) } else { Err(e.join(" ; ")) }
}

/// Règle toutes les cartes ; au premier échec, toutes sont rendues et l'erreur est rendue
pub fn appliquer_toutes(l: &[OrigineCarte]) -> Result<(), String> {
    for o in l {
        if let Err(e) = appliquer(o) {
            let r = restaurer_toutes(l).err().map(|x| format!(" ; remise en échec : {x}")).unwrap_or_default();
            return Err(format!("{e}{r}"));
        }
    }
    Ok(())
}

/// Relevé de l'origine des cartes réglables actives (activation, et liste publiée avant l'activation)
pub fn releve_origine() -> Result<Vec<OrigineCarte>, String> {
    let cartes = crate::dns_surveillance::releve()?;
    // Origine illisible : rien n'est enregistré ni réglé (une lecture ratée enregistrerait « DHCP ») (S281-02)
    if let Some(c) = cartes.iter().filter(|c| crate::dns_surveillance::filtrable(c))
        .find(|c| registre_ns_lu("Tcpip", &c.id).is_none() || registre_ns_lu("Tcpip6", &c.id).is_none()) {
        return Err(format!("serveurs DNS réglés de la carte « {} » illisibles dans le registre", c.nom));
    }
    Ok(origine_de(&cartes, &registre_ns))
}

/// Origine enregistrée (propriétaire contrôlé, comme tout fichier du dossier de données)
pub fn lire_origine() -> Option<Vec<OrigineCarte>> {
    let t = commun::lire_fichier_proprietaire(&commun::dossier().join(FICHIER))?;
    serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()
}

pub fn effacer_origine() {
    let _ = effacer_origine_dans(commun::dossier());
}

/// Efface l'origine des cartes enregistrée dans `racine`, par son handle vérifié (N-01)
pub fn effacer_origine_dans(racine: &std::path::Path) -> Result<(), String> {
    crate::protection::supprimer_verifie(&racine.join(FICHIER))
}

/// Refus d'activation (D7-5) : raison, ou None (pure à partir des lectures, testée)
pub fn refus(suffixe_dns: &str, strategie_dns: bool) -> Option<String> {
    if !suffixe_dns.trim().is_empty() {
        return Some(format!("ce poste a un suffixe DNS principal ({}) : il semble joint à un domaine ; le filtrage n'est pas activé sur un poste d'entreprise (décision D7-5).", suffixe_dns.trim()))
    }
    if strategie_dns {
        return Some("une stratégie DNS ou NRPT est posée par stratégie de groupe : le filtrage n'est pas activé (décision D7-5).".into());
    }
    None
}

/// Suffixe DNS principal du poste (vide pour un poste hors domaine sans suffixe réglé)
pub fn suffixe_dns() -> String {
    use windows::core::PWSTR;
    use windows::Win32::System::SystemInformation::{ComputerNameDnsDomain, GetComputerNameExW};
    let mut n: u32 = 256;
    let mut t = vec![0u16; n as usize];
    match unsafe { GetComputerNameExW(ComputerNameDnsDomain, PWSTR(t.as_mut_ptr()), &mut n) } {
        Ok(()) => String::from_utf16_lossy(&t[..(n as usize).min(t.len())]),
        Err(_) => String::new(),
    }
}

/// Stratégie DNS ou NRPT posée par stratégie de groupe
pub fn strategie_dns() -> bool {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let k = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let nrpt = k.open_subkey(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig").ok().is_some_and(|c| c.enum_keys().next().is_some());
    let serveurs = k.open_subkey(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient").ok()
        .and_then(|c| c.get_value::<String, _>("NameServer").ok()).is_some_and(|v| !v.trim().is_empty());
    nrpt || serveurs
}
