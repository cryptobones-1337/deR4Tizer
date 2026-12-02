//! Appels Windows de bas niveau : table TCP, chemins et liste des processus, signatures Authenticode.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCP_STATE, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
    WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub fn large(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn texte(tampon: &[u16]) -> String {
    let fin = tampon.iter().position(|&c| c == 0).unwrap_or(tampon.len());
    String::from_utf16_lossy(&tampon[..fin])
}

// ------------------------------------------------------------ table TCP

#[derive(Clone)]
pub struct Connexion {
    pub pid: u32,
    /// 2 = écoute, 3 = SYN envoyé, 5 = établie
    pub etat: u32,
    pub ip: String,
    pub port: u16,
    pub ip_locale: String,
    pub port_local: u16,
    /// Valeurs brutes de la ligne IPv4, pour pouvoir couper la connexion
    brut: Option<[u32; 4]>,
}

#[cfg(test)]
impl Connexion {
    /// Connexion synthétique pour les tests des règles
    pub(crate) fn pour_test(pid: u32, etat: u32, ip_locale: &str, port_local: u16, ip: &str, port: u16) -> Connexion {
        Connexion { pid, etat, ip: ip.into(), port, ip_locale: ip_locale.into(), port_local, brut: None }
    }
}

fn port_reseau(v: u32) -> u16 {
    (((v & 0xFF) << 8) | ((v >> 8) & 0xFF)) as u16
}

fn ip_texte(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
        v4 => v4.to_string(),
    }
}

pub fn lister_tcp() -> Vec<Connexion> {
    lister_tcp_lu().0
}

/// Connexions TCP, et l'échec de lecture d'une des deux tables s'il y en a un : une table illisible n'est pas
/// « aucune connexion » (état des collectes)
pub fn lister_tcp_lu() -> (Vec<Connexion>, Result<(), String>) {
    let mut liste = Vec::new();
    let r4 = lire_table(2, &mut liste);
    let r6 = lire_table(23, &mut liste);
    (liste, r4.and(r6))
}

fn lire_table(famille: u32, liste: &mut Vec<Connexion>) -> Result<(), String> {
    let mut taille: u32 = 0;
    unsafe {
        GetExtendedTcpTable(None, &mut taille, false, famille, TCP_TABLE_OWNER_PID_ALL, 0);
    }
    for _ in 0..3 {
        taille += 8192;
        let mut tampon = vec![0u8; taille as usize];
        let r = unsafe {
            GetExtendedTcpTable(Some(tampon.as_mut_ptr() as *mut c_void), &mut taille, false, famille, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if r == 122 {
            continue; // la table a grossi entre les deux appels
        }
        if r != 0 {
            return Err(format!("table TCP {} illisible (erreur {r})", if famille == 2 { "IPv4" } else { "IPv6" }));
        }
        let lire32 = |pos: usize| u32::from_le_bytes(tampon[pos..pos + 4].try_into().unwrap());
        let n = lire32(0) as usize;
        let mut p = 4;
        for _ in 0..n {
            if famille == 2 {
                if p + 24 > tampon.len() {
                    break;
                }
                let (etat, local, port_local, distant, port_distant, pid) =
                    (lire32(p), lire32(p + 4), lire32(p + 8), lire32(p + 12), lire32(p + 16), lire32(p + 20));
                liste.push(Connexion {
                    pid,
                    etat,
                    ip: Ipv4Addr::from(u32::from_be(distant)).to_string(),
                    port: port_reseau(port_distant),
                    ip_locale: Ipv4Addr::from(u32::from_be(local)).to_string(),
                    port_local: port_reseau(port_local),
                    brut: Some([local, port_local, distant, port_distant]),
                });
                p += 24;
            } else {
                if p + 56 > tampon.len() {
                    break;
                }
                let local: [u8; 16] = tampon[p..p + 16].try_into().unwrap();
                let distant: [u8; 16] = tampon[p + 24..p + 40].try_into().unwrap();
                liste.push(Connexion {
                    pid: lire32(p + 52),
                    etat: lire32(p + 48),
                    ip: ip_texte(IpAddr::V6(Ipv6Addr::from(distant))),
                    port: port_reseau(lire32(p + 44)),
                    ip_locale: ip_texte(IpAddr::V6(Ipv6Addr::from(local))),
                    port_local: port_reseau(lire32(p + 20)),
                    brut: None,
                });
                p += 56;
            }
        }
        return Ok(());
    }
    Err(format!("table TCP {} illisible (elle grossit plus vite qu'elle ne se lit)", if famille == 2 { "IPv4" } else { "IPv6" }))
}

/// Ports UDP IPv4 ouverts : (port local, pid)
pub fn lister_udp() -> Vec<(u16, u32)> {
    let mut liste = Vec::new();
    let mut taille: u32 = 0;
    unsafe {
        GetExtendedUdpTable(None, &mut taille, false, 2, UDP_TABLE_OWNER_PID, 0);
    }
    for _ in 0..3 {
        taille += 8192;
        let mut tampon = vec![0u8; taille as usize];
        let r = unsafe { GetExtendedUdpTable(Some(tampon.as_mut_ptr() as *mut c_void), &mut taille, false, 2, UDP_TABLE_OWNER_PID, 0) };
        if r == 122 {
            continue;
        }
        if r != 0 {
            return liste;
        }
        let lire32 = |pos: usize| u32::from_le_bytes(tampon[pos..pos + 4].try_into().unwrap());
        let n = lire32(0) as usize;
        // MIB_UDPROW_OWNER_PID : adresse locale, port local, pid (12 octets)
        for i in 0..n {
            let p = 4 + i * 12;
            if p + 12 > tampon.len() {
                break;
            }
            liste.push((port_reseau(lire32(p + 4)), lire32(p + 8)));
        }
        break;
    }
    liste
}

/// Coupe une connexion IPv4 établie (DELETE_TCB) ; nécessite les droits administrateur
pub fn couper(c: &Connexion) -> bool {
    let Some([local, port_local, distant, port_distant]) = c.brut else { return false };
    let ligne = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 { State: MIB_TCP_STATE(12) },
        dwLocalAddr: local,
        dwLocalPort: port_local,
        dwRemoteAddr: distant,
        dwRemotePort: port_distant,
    };
    unsafe { SetTcpEntry(&ligne) == 0 }
}

// ------------------------------------------------------------ processus

/// Processus ouvert une fois : l'identité lue et l'action portent sur le même objet. Tant que le handle est ouvert, le PID
/// ne peut pas être réattribué (phase 6, PR 6.3)
pub struct ProcessusOuvert(HANDLE);

impl ProcessusOuvert {
    /// `droits` : ceux de l'action, en plus de la lecture limitée
    pub fn ouvrir(pid: u32, droits: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS) -> Result<ProcessusOuvert, String> {
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | droits, false, pid).map(ProcessusOuvert).map_err(|e| e.to_string()) }
    }

    pub fn handle(&self) -> HANDLE {
        self.0
    }

    pub fn creation(&self) -> Option<u64> {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::GetProcessTimes;
        let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        unsafe { GetProcessTimes(self.0, &mut c, &mut e, &mut k, &mut u) }.ok()?;
        Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }

    pub fn chemin(&self) -> String {
        // Longueur maximale d'un chemin Windows : un tampon plus court ferait échouer la lecture
        let mut tampon = vec![0u16; 32_768];
        let mut taille = tampon.len() as u32;
        let r = unsafe { QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, PWSTR(tampon.as_mut_ptr()), &mut taille) };
        if r.is_ok() { String::from_utf16_lossy(&tampon[..taille as usize]) } else { String::new() }
    }
}

impl Drop for ProcessusOuvert {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Décision pure : un processus est-il encore là, et toujours celui-là ? `ouverture` : (heure de création, code de sortie) lus
/// sur un handle, ou l'erreur Windows de l'ouverture. Un processus arrêté reste lisible tant qu'un autre programme garde un
/// handle sur lui : seul le code de sortie STILL_ACTIVE (259) dit qu'il tourne. Une ouverture refusée pour une autre raison
/// que « processus inexistant » (87) ne prouve pas sa fin : il est gardé (audit de #115, S115-04)
pub(crate) fn processus_encore_la(ouverture: Result<(Option<u64>, Option<u32>), u32>, creation_attendue: u64) -> bool {
    match ouverture {
        Err(87) => false,
        Err(_) => true,
        Ok((creation, code)) => creation == Some(creation_attendue) && code == Some(259),
    }
}

pub fn processus_actif(pid: u32, creation_attendue: u64) -> bool {
    use windows::Win32::System::Threading::GetExitCodeProcess;
    // Le code vient de l'erreur elle-même, pas d'un GetLastError relu plus tard (relecture de #115)
    let ouverture = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => {
            let p = ProcessusOuvert(h);
            let mut code = 0u32;
            let lu = unsafe { GetExitCodeProcess(p.handle(), &mut code) }.is_ok().then_some(code);
            Ok((p.creation(), lu))
        }
        Err(e) => Err((e.code().0 as u32) & 0xFFFF),
    };
    processus_encore_la(ouverture, creation_attendue)
}

pub fn chemin_processus(pid: u32) -> String {
    if pid <= 4 {
        return String::new();
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return String::new() };
        let mut tampon = [0u16; 1024];
        let mut taille = tampon.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(tampon.as_mut_ptr()), &mut taille);
        let _ = CloseHandle(h);
        if r.is_ok() { String::from_utf16_lossy(&tampon[..taille as usize]) } else { String::new() }
    }
}

pub struct InfoListe {
    pub nom: String,
    pub parent: u32,
}

/// Nom d'un programme sans « .exe », casse ignorée ; toute autre extension est gardée. Même règle pour la liste des processus
/// et pour les 4688 : deux règles faisaient deux noms d'un même processus (S13-01)
pub(crate) fn sans_exe(nom: &str) -> &str {
    match nom.len().checked_sub(4).and_then(|i| Some((nom.get(..i)?, nom.get(i..)?))) {
        Some((base, fin)) if fin.eq_ignore_ascii_case(".exe") => base,
        _ => nom,
    }
}

/// Liste de tous les processus : pid -> nom (sans .exe) et pid du parent
pub fn processus() -> HashMap<u32, InfoListe> {
    processus_lu().unwrap_or_default()
}

/// Liste des processus ; un instantané impossible est une erreur, pas « aucun processus » (état des collectes)
pub fn processus_lu() -> Result<HashMap<u32, InfoListe>, String> {
    let mut carte = HashMap::new();
    unsafe {
        let Ok(h) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return Err("instantané des processus impossible".into()) };
        let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let premier = Process32FirstW(h, &mut e).is_ok();
        if premier {
            loop {
                let nom = texte(&e.szExeFile);
                let nom = sans_exe(&nom).to_string();
                carte.insert(e.th32ProcessID, InfoListe { nom, parent: e.th32ParentProcessID });
                if Process32NextW(h, &mut e).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(h);
        if !premier {
            return Err("liste des processus illisible".into());
        }
    }
    Ok(carte)
}

/// Décision pure : processus enfants directs de `parent` dont le nom (sans .exe) est l'un de `noms`, casse ignorée
pub fn enfants_nommes(liste: &HashMap<u32, InfoListe>, parent: u32, noms: &[&str]) -> Vec<u32> {
    let mut v: Vec<u32> = liste.iter()
        .filter(|(pid, i)| **pid != parent && i.parent == parent && noms.iter().any(|n| n.eq_ignore_ascii_case(&i.nom)))
        .map(|(pid, _)| *pid)
        .collect();
    v.sort_unstable();
    v
}

/// Termine les processus enfants du processus courant portant l'un de ces noms (sans .exe) ; renvoie leur nombre.
/// Arrêt du service : un curl.exe lancé par lui (téléchargement de GeoIP, des listes de menaces…) lui survivait et
/// gardait ouvert un fichier du dossier de données, que la désinstallation ne pouvait plus supprimer (constaté en
/// Windows Sandbox). Le script d'installation des mises à jour (powershell.exe) n'est pas visé : il doit survivre.
pub fn terminer_enfants(noms: &[&str]) -> usize {
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    let mut n = 0;
    for pid in enfants_nommes(&processus(), std::process::id(), noms) {
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
                if TerminateProcess(h, 1).is_ok() {
                    n += 1;
                }
                let _ = CloseHandle(h);
            }
        }
    }
    n
}

// ------------------------------------------------------------ signatures

/// Lecture hors délai, ou déjà en cours, ou trop de lectures bloquées
#[derive(Debug, PartialEq)]
pub struct HorsDelai;

enum EtatLecture {
    EnCours,
    Fini(Option<String>),
}

struct Lectures {
    etats: std::collections::HashMap<String, EtatLecture>,
    en_cours: usize,
    fenetre: std::time::Instant,
    attendu: std::time::Duration,
}

/// Lectures de fichiers à échéance, sous le verrou du moniteur. Un compte qui peut ouvrir un fichier en lecture peut y poser un verrou
/// opportuniste, y compris sur un exécutable en cours d'exécution ou sur `hosts`, et l'ouverture attend alors sans délai maximal connu
/// (audits de #103 et #104, S103-07, S104-02). Une seule lecture à la fois par clé ; son résultat, même tardif, est gardé pour
/// l'appel suivant ; au plus `max` lectures en cours, bloquées comprises ; et un budget d'attente par minute, qui borne le retard
/// quel que soit le nombre de fichiers
pub struct Lecteur {
    etat: std::sync::Mutex<Lectures>,
    fini: std::sync::Condvar,
    max: usize,
    echeance: std::time::Duration,
    budget: std::time::Duration,
    fenetre: std::time::Duration,
}

const MAX_RESULTATS_GARDES: usize = 512;

impl Lecteur {
    pub fn nouveau(max: usize, echeance: std::time::Duration, budget: std::time::Duration, fenetre: std::time::Duration) -> std::sync::Arc<Lecteur> {
        std::sync::Arc::new(Lecteur {
            etat: std::sync::Mutex::new(Lectures { etats: Default::default(), en_cours: 0, fenetre: std::time::Instant::now(), attendu: Default::default() }),
            fini: std::sync::Condvar::new(),
            max,
            echeance,
            budget,
            fenetre,
        })
    }

    pub fn lire(self: &std::sync::Arc<Self>, cle: &str, f: impl FnOnce() -> Option<String> + Send + 'static) -> Result<Option<String>, HorsDelai> {
        use std::time::{Duration, Instant};
        let mut e = self.etat.lock().unwrap();
        match e.etats.get(cle) {
            Some(EtatLecture::EnCours) => return Err(HorsDelai),
            Some(EtatLecture::Fini(_)) => {
                let Some(EtatLecture::Fini(v)) = e.etats.remove(cle) else { return Err(HorsDelai) };
                return Ok(v);
            }
            None => {}
        }
        if e.en_cours >= self.max {
            return Err(HorsDelai);
        }
        e.en_cours += 1;
        e.etats.insert(cle.to_string(), EtatLecture::EnCours);
        let (moi, c) = (self.clone(), cle.to_string());
        std::thread::spawn(move || {
            let v = f();
            let mut e = moi.etat.lock().unwrap();
            e.en_cours -= 1;
            if e.etats.len() > MAX_RESULTATS_GARDES {
                e.etats.retain(|_, x| matches!(x, EtatLecture::EnCours));
            }
            e.etats.insert(c, EtatLecture::Fini(v));
            moi.fini.notify_all();
        });
        if e.fenetre.elapsed() >= self.fenetre {
            e.fenetre = Instant::now();
            e.attendu = Duration::ZERO;
        }
        let permis = self.echeance.min(self.budget.saturating_sub(e.attendu));
        let debut = Instant::now();
        let (mut e, _) = self.fini.wait_timeout_while(e, permis, |x| matches!(x.etats.get(cle), Some(EtatLecture::EnCours))).unwrap();
        e.attendu += debut.elapsed();
        match e.etats.get(cle) {
            Some(EtatLecture::Fini(_)) => {
                let Some(EtatLecture::Fini(v)) = e.etats.remove(cle) else { return Err(HorsDelai) };
                Ok(v)
            }
            _ => Err(HorsDelai),
        }
    }
}

/// Décision pure : chemin que le service (SYSTEM) peut ouvrir sans contacter d'hôte. Lettre d'un lecteur local : fixe,
/// amovible (clé USB), CD-ROM ou disque en mémoire, aucun ne contactant d'hôte (relecture de #277 : un programme signé sur
/// une clé USB était lu « non signé ») ; le type du lecteur est celui que voit le service (un lecteur mappé par
/// l'utilisateur n'existe pas pour SYSTEM). `\\?\X:\` admis, mais ni `\\hôte\…` (dont WebDAV `\\hôte@80\…`), ni
/// `\\?\UNC\…`, ni `\\.\…`, ni lecteur réseau, de type inconnu ou absent. Ouvrir un chemin réseau en SYSTEM authentifie le compte machine auprès de l'hôte (NTLM
/// relayable sur un poste en domaine) : audit du 2026-11-23, A-5-2
pub fn lisible_en_systeme_avec(chemin: &str, type_lecteur: &dyn Fn(&str) -> u32) -> bool {
    let s = chemin.strip_prefix(r"\\?\").unwrap_or(chemin);
    let b = s.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return false;
    }
    // DRIVE_REMOVABLE (2), DRIVE_FIXED (3), DRIVE_CDROM (5), DRIVE_RAMDISK (6) ; jamais DRIVE_REMOTE (4), inconnu (0) ni
    // absent (1)
    matches!(type_lecteur(&format!("{}:\\", b[0].to_ascii_uppercase() as char)), 2 | 3 | 5 | 6)
}

pub fn lisible_en_systeme(chemin: &str) -> bool {
    lisible_en_systeme_avec(chemin, &type_lecteur)
}

/// Chemin refusé par lisible_en_systeme ou passant par un lien : une ligne au journal par chemin (au plus 500 retenus), lu
/// comme non signé
fn noter_chemin_reseau(chemin: &str) {
    static VUS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    let mut vus = VUS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new())).lock().unwrap_or_else(|e| e.into_inner());
    if vus.len() < 500 && vus.insert(chemin.to_lowercase()) {
        crate::commun::journal(&format!("{chemin} : chemin réseau, sans lettre, de type inconnu ou passant par un lien, jamais ouvert par le service : non signé (réseau)"));
    }
}

/// Ouvre le fichier pour lire son identité : chemin admis par lisible_en_systeme, puis descente élément par élément
/// sans suivre aucun lien (ouvrir_sans_traverser_lien, FILE_READ_ATTRIBUTES) : un lien symbolique ou une jonction du
/// chemin, qui pourrait mener à un partage réseau, n'est jamais traversé (audit de #277, S277-04)
fn ouvrir_identite(chemin: &str) -> Result<std::fs::File, ErreurOuverture> {
    if !lisible_en_systeme(chemin) {
        return Err(ErreurOuverture::Autre("chemin réseau, sans lettre ou de type inconnu".into()));
    }
    ouvrir_sans_traverser_lien(std::path::Path::new(chemin), 0x80)
}

/// Ce qui se trouve à un chemin, sans qu'aucun lien soit suivi (D-5)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    Fichier,
    /// Le dernier élément est un lien : jamais suivi
    Lien,
    /// Un dossier du chemin (nommé) est un lien : jamais suivi, la suite du chemin n'est pas connue
    Detourne(String),
    /// Fichier ou dossier du chemin introuvable : rien à lancer
    Absent,
    /// Dossier, accès refusé, partage refusé, autre erreur : jamais pris pour absent
    Autre,
}

pub fn presence(chemin: &str) -> Presence {
    match ouvrir_identite(chemin) {
        Ok(_) => Presence::Fichier,
        Err(ErreurOuverture::Lien) => Presence::Lien,
        Err(ErreurOuverture::Detourne(d)) => Presence::Detourne(d),
        Err(ErreurOuverture::Absent) | Err(ErreurOuverture::DossierAbsent(_)) => Presence::Absent,
        Err(ErreurOuverture::Autre(_)) => Presence::Autre,
    }
}

/// Lecture d'un fichier à échéance. Un chemin que le service ne doit pas ouvrir (lisible_en_systeme) ou qui passe par un
/// lien (jonction, lien symbolique, vers un partage peut-être) n'est jamais lu : Ok(None), c'est-à-dire non signé, hors
/// catalogue, empreinte illisible (sens méfiant). La clé porte l'identité du fichier lue par handle (identite_fichier,
/// que SetFileTime ne règle pas) : un résultat tardif ne vaut pas pour un fichier changé depuis. Limite : la lecture
/// elle-même (signature, catalogue, empreinte) repasse par le chemin ; un dossier remplacé par un lien entre la descente
/// et cette lecture serait suivi (course)
pub fn lecture_fichier(quoi: &str, chemin: &str, f: impl FnOnce() -> Option<String> + Send + 'static) -> Result<Option<String>, HorsDelai> {
    static LECTEUR: std::sync::OnceLock<std::sync::Arc<Lecteur>> = std::sync::OnceLock::new();
    if !lisible_en_systeme(chemin) {
        noter_chemin_reseau(chemin);
        return Ok(None);
    }
    // Absent ou illisible : la lecture décide (un leurre absent est dit par elle) ; aucune date lue par le chemin
    let id = match ouvrir_identite(chemin) {
        Err(ErreurOuverture::Lien) | Err(ErreurOuverture::Detourne(_)) => {
            noter_chemin_reseau(chemin);
            return Ok(None);
        }
        Ok(h) => identite_par_handle(&h).map(|i| i.texte()).unwrap_or_default(),
        Err(_) => String::new(),
    };
    LECTEUR.get_or_init(|| Lecteur::nouveau(8, std::time::Duration::from_secs(8), std::time::Duration::from_secs(16), std::time::Duration::from_secs(60))).lire(&format!("{quoi}|{chemin}|{id}"), f)
}

/// Identité d'un fichier lue sur un handle ouvert en lecture d'attributs seulement (aucun verrou opportuniste rompu) :
/// volume et identifiant du fichier (FILE_ID_INFO), USN du journal des modifications (FSCTL_READ_FILE_USN_DATA), taille
/// et dates. Le numéro USN est attribué par NTFS à chaque écriture, renommage ou lien dur : un compte standard ne le
/// choisit pas, alors que la date de modification (SetFileTime) et la date de changement (NtSetInformationFile,
/// FileBasicInformation, ce que font les outils d'antidatage) se règlent avec le seul droit d'écrire les attributs
/// (audit du 2026-11-23, B-2-01)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentiteFichier {
    pub volume: u64,
    pub id: [u8; 16],
    /// 0 : journal inactif ou volume sans journal (FAT, exFAT) ; l'identité ne prouve alors pas que le contenu est le même
    pub usn: i64,
    pub taille: i64,
    pub ecriture: i64,
    pub changement: i64,
}

impl IdentiteFichier {
    pub fn texte(&self) -> String {
        let id: String = self.id.iter().map(|o| format!("{o:02x}")).collect();
        format!("{:x}:{id}:{}:{}:{}:{}", self.volume, self.usn, self.taille, self.ecriture, self.changement)
    }
}

pub fn identite_fichier(chemin: &str) -> Option<IdentiteFichier> {
    identite_par_handle(&ouvrir_identite(chemin).ok()?)
}

/// Volume et FILE_ID d'un élément ouvert (lecture d'attributs suffit), sans rien lire d'autre
pub fn volume_et_id(f: &std::fs::File) -> Option<(u64, [u8; 16])> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO};
    let mut id = FILE_ID_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(HANDLE(f.as_raw_handle()), FileIdInfo, &mut id as *mut _ as *mut c_void, std::mem::size_of::<FILE_ID_INFO>() as u32).ok()?;
    }
    Some((id.VolumeSerialNumber, id.FileId.Identifier))
}

/// Identité lue sur un handle déjà ouvert (lecture d'attributs suffit)
pub fn identite_par_handle(f: &std::fs::File) -> Option<IdentiteFichier> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{
        FileBasicInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO, FILE_ID_INFO, FILE_STANDARD_INFO,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    let h = HANDLE(f.as_raw_handle());
    let mut id = FILE_ID_INFO::default();
    let mut base = FILE_BASIC_INFO::default();
    let mut std_ = FILE_STANDARD_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(h, FileIdInfo, &mut id as *mut _ as *mut c_void, std::mem::size_of::<FILE_ID_INFO>() as u32).ok()?;
        GetFileInformationByHandleEx(h, FileBasicInfo, &mut base as *mut _ as *mut c_void, std::mem::size_of::<FILE_BASIC_INFO>() as u32).ok()?;
        GetFileInformationByHandleEx(h, FileStandardInfo, &mut std_ as *mut _ as *mut c_void, std::mem::size_of::<FILE_STANDARD_INFO>() as u32).ok()?;
    }
    // FSCTL_READ_FILE_USN_DATA, versions 2 à 3 acceptées (READ_FILE_USN_DATA) ; Usn à l'octet 24 (V2) ou 40 (V3)
    const FSCTL_READ_FILE_USN_DATA: u32 = 0x0009_00eb;
    let entree: [u16; 2] = [2, 3];
    let mut sortie = [0u64; 128];
    let mut n = 0u32;
    let ok = unsafe {
        DeviceIoControl(h, FSCTL_READ_FILE_USN_DATA, Some(entree.as_ptr() as *const c_void), 4, Some(sortie.as_mut_ptr() as *mut c_void),
            std::mem::size_of_val(&sortie) as u32, Some(&mut n), None)
    }.is_ok();
    let octets: Vec<u8> = sortie.iter().flat_map(|m| m.to_le_bytes()).collect();
    let usn = if ok { usn_de_l_enregistrement(octets.get(..n as usize).unwrap_or(&[])) } else { 0 };
    Some(IdentiteFichier { volume: id.VolumeSerialNumber, id: id.FileId.Identifier, usn, taille: std_.EndOfFile, ecriture: base.LastWriteTime, changement: base.ChangeTime })
}

/// Décision pure : USN d'un enregistrement USN_RECORD_V2 ou V3 (0 si illisible ou négatif)
pub fn usn_de_l_enregistrement(o: &[u8]) -> i64 {
    let version = o.get(4..6).map(|v| u16::from_le_bytes([v[0], v[1]])).unwrap_or(0);
    let debut = match version {
        2 => 24,
        3 => 40,
        _ => return 0,
    };
    o.get(debut..debut + 8).and_then(|v| v.try_into().ok()).map(i64::from_le_bytes).filter(|u| *u > 0).unwrap_or(0)
}

/// Décision pure : clé d'un cache de signature (B-2-01). Avec un USN, l'identité lue par handle suffit ; sans USN
/// (journal inactif, FAT, exFAT), l'empreinte SHA-256 du contenu, pour un fichier de 64 Mo au plus (au-delà, l'empreinte
/// à chaque consultation coûterait trop : pas de cache plutôt qu'un cache faux) ; identité illisible, ou ni l'un ni
/// l'autre : None, rien n'est mis en cache. Jamais la date de modification seule, qu'un compte standard remet à
/// l'identique après avoir remplacé le fichier
pub const TAILLE_MAX_EMPREINTE_CLE: i64 = 64 * 1024 * 1024;

pub fn cle_signature_avec(chemin: &str, identite: Option<&IdentiteFichier>, empreinte: &dyn Fn() -> Option<String>) -> Option<String> {
    match identite {
        Some(i) if i.usn > 0 => Some(format!("{chemin}|id:{}", i.texte())),
        Some(i) if (0..=TAILLE_MAX_EMPREINTE_CLE).contains(&i.taille) => empreinte().map(|h| format!("{chemin}|sha256:{h}")),
        _ => None,
    }
}

/// Cache de signature par clé infalsifiable (cle_signature) : valeur reprise si la clé est connue, sinon calculée ; un
/// calcul sans réponse (None : hors délai) n'est pas gardé, ni une valeur dont le fichier a changé pendant le calcul, ni
/// celle d'un fichier sans clé lisible (apprentissage, vol de données ; B-2-01)
pub fn en_cache_de_signature<T: Clone>(cache: &std::sync::Mutex<HashMap<String, T>>, chemin: &str, calcul: impl FnOnce() -> Option<T>) -> Option<T> {
    let cle = cle_signature(chemin);
    if let Some(v) = cle.as_ref().and_then(|k| cache.lock().unwrap_or_else(|e| e.into_inner()).get(k).cloned()) {
        return Some(v);
    }
    let v = calcul()?;
    if let Some(k) = cle {
        if cle_signature(chemin).as_ref() == Some(&k) {
            let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
            if c.len() > 2000 {
                c.clear();
            }
            c.insert(k, v.clone());
        }
    }
    Some(v)
}

/// Nombre tiré d'une clé de signature (SHA-256 tronqué) : « le fichier n'a pas changé » pour un échec noté (moniteur)
pub fn estampille(cle: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(cle.as_bytes());
    u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]])
}

/// Clé du cache de signature de ce fichier (moniteur, apprentissage, vol de données). À relire après la vérification :
/// la valeur n'est gardée que si la clé n'a pas changé entre-temps (fichier remplacé pendant la vérification)
pub fn cle_signature(chemin: &str) -> Option<String> {
    if !lisible_en_systeme(chemin) {
        return None;
    }
    cle_signature_avec(chemin, identite_fichier(chemin).as_ref(), &|| empreinte_a_echeance(chemin).ok().flatten())
}

/// Signature à échéance, en distinguant le délai dépassé de l'absence de signature
pub fn signataire_a_echeance(chemin: &str) -> Result<Option<String>, HorsDelai> {
    let c = chemin.to_string();
    lecture_fichier("signature", chemin, move || signataire_direct(&c))
}

pub fn catalogue_a_echeance(chemin: &str) -> Result<bool, HorsDelai> {
    let c = chemin.to_string();
    lecture_fichier("catalogue", chemin, move || catalogue_direct(&c).then(String::new)).map(|o| o.is_some())
}

/// Empreinte à échéance. None aussi si le fichier est illisible
pub fn empreinte_a_echeance(chemin: &str) -> Result<Option<String>, HorsDelai> {
    let c = std::path::PathBuf::from(chemin);
    lecture_fichier("empreinte", chemin, move || crate::hygiene::empreinte_fichier(&c))
}

/// Signataire valide, ou None : aussi bien sans signature que hors délai, ce qui ne donne jamais confiance
pub fn signataire_valide(chemin: &str) -> Option<String> {
    signataire_a_echeance(chemin).ok().flatten()
}

/// Vérifie la signature Authenticode intégrée au fichier ; renvoie le nom du signataire si elle est valide
fn signataire_direct(chemin: &str) -> Option<String> {
    let chemin_large = large(chemin);
    let mut fichier = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(chemin_large.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut donnees = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut fichier },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let r = WinVerifyTrust(HWND::default(), &mut action, &mut donnees as *mut _ as *mut c_void);
        let mut nom = None;
        if r == 0 {
            nom = Some(String::new());
            let fournisseur = WTHelperProvDataFromStateData(donnees.hWVTStateData);
            if !fournisseur.is_null() {
                let signataire = WTHelperGetProvSignerFromChain(fournisseur, 0, false, 0);
                if !signataire.is_null() && !(*signataire).pasCertChain.is_null() {
                    let cert = (*(*signataire).pasCertChain).pCert;
                    if !cert.is_null() {
                        let mut tampon = [0u16; 256];
                        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut tampon));
                        if n > 1 {
                            nom = Some(String::from_utf16_lossy(&tampon[..n as usize - 1]));
                        }
                    }
                }
            }
        }
        donnees.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, &mut donnees as *mut _ as *mut c_void);
        nom
    }
}

/// Décision pure, sur les erreurs de la chaîne du signataire (CERT_TRUST_STATUS.dwErrorStatus) après un
/// WinVerifyTrust réussi : la révocation doit avoir été vérifiée. La politique Authenticode par défaut tolère une
/// révocation hors ligne ou inconnue (CRL injoignable) ; ici, c'est un refus, comme un certificat révoqué.
pub fn revocation_verifiee(erreurs_chaine: u32) -> bool {
    const CERT_TRUST_IS_REVOKED: u32 = 0x0000_0004;
    const CERT_TRUST_REVOCATION_STATUS_UNKNOWN: u32 = 0x0000_0040;
    const CERT_TRUST_IS_OFFLINE_REVOCATION: u32 = 0x0100_0000;
    erreurs_chaine & (CERT_TRUST_IS_REVOKED | CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION) == 0
}

/// Empreinte SHA-256 de la clé publique du certificat qui a signé le fichier, après vérification complète de la
/// signature AVEC contrôle de révocation de toute la chaîne (un certificat volé puis révoqué est refusé, et une
/// révocation impossible à vérifier aussi : revocation_verifiee).
/// Sert à la mise à jour automatique : on compare une clé, pas un nom (que n'importe qui peut obtenir).
pub fn cle_signataire_verifiee(chemin: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use windows::Win32::Security::WinTrust::{WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN};
    let chemin_large = large(chemin);
    let mut fichier = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(chemin_large.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut donnees = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut fichier },
        dwStateAction: WTD_STATEACTION_VERIFY,
        // Racine exclue : une racine n'a pas d'adresse de CRL (elle se retire du magasin, elle ne se révoque
        // pas) ; vérifiée, elle serait « révocation inconnue » et revocation_verifiee refuserait tout
        dwProvFlags: WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let r = WinVerifyTrust(HWND::default(), &mut action, &mut donnees as *mut _ as *mut c_void);
        let mut cle = None;
        if r == 0 {
            let fournisseur = WTHelperProvDataFromStateData(donnees.hWVTStateData);
            if !fournisseur.is_null() {
                let signataire = WTHelperGetProvSignerFromChain(fournisseur, 0, false, 0);
                // WinVerifyTrust réussit aussi quand la révocation n'a pas pu être vérifiée (CRL injoignable) :
                // l'état de la chaîne du signataire fait foi (échec fermé)
                let chaine = if signataire.is_null() { std::ptr::null_mut() } else { (*signataire).pChainContext };
                if !chaine.is_null() && revocation_verifiee((*chaine).TrustStatus.dwErrorStatus) && !(*signataire).pasCertChain.is_null() {
                    let cert = (*(*signataire).pasCertChain).pCert;
                    if !cert.is_null() && !(*cert).pCertInfo.is_null() {
                        let pk = &(*(*cert).pCertInfo).SubjectPublicKeyInfo.PublicKey;
                        if !pk.pbData.is_null() && pk.cbData > 0 {
                            let octets = std::slice::from_raw_parts(pk.pbData, pk.cbData as usize);
                            cle = Some(Sha256::digest(octets).iter().map(|o| format!("{o:02x}")).collect());
                        }
                    }
                }
            }
        }
        donnees.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, &mut donnees as *mut _ as *mut c_void);
        cle
    }
}

// ------------------------------------------------------------ divers

/// Recherche des DLL limitée à System32 pour tout le processus (audit du 2026-11-29, D-4) : première instruction de main.
/// Vaut pour les DLL demandées ensuite par leur nom, par le service ou par une DLL de Windows ; un chemin complet (serveurs
/// COM, fournisseurs) se charge toujours. Sans effet sur ce qui est chargé avant main : les imports du service dépendent de
/// /DEPENDENTLOADFLAG (.cargo/config.toml), qui ne vaut que pour les imports du module qui le porte
pub fn restreindre_recherche_dll() -> Result<(), String> {
    use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(|e| e.to_string())
}

/// Vide le cache DNS de Windows (fonction non documentée de dnsapi.dll, comme ipconfig /flushdns)
pub fn vider_cache_dns() {
    unsafe {
        let nom = large("dnsapi.dll");
        if let Ok(module) = LoadLibraryW(PCWSTR(nom.as_ptr())) {
            if let Some(f) = GetProcAddress(module, windows::core::s!("DnsFlushResolverCache")) {
                let f: extern "system" fn() -> i32 = std::mem::transmute(f);
                f();
            }
        }
    }
}

/// Priorité d'un fil du service (audit du 2026-11-23, A-8-1). Le processus reste en priorité normale ; les fils lourds et
/// périodiques passent en arrière-plan (processeur, disque et mémoire à basse priorité), les fils de réponse au-dessus
/// de la normale
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priorite {
    /// Mode arrière-plan (THREAD_MODE_BACKGROUND_BEGIN) : inventaires, téléchargements, baseline, pose d'audit
    Arriere,
    /// Au-dessus de la normale (THREAD_PRIORITY_ABOVE_NORMAL) : réponse aux leurres touchés, canal de commandes
    Haute,
}

/// Règle la priorité du fil appelant (seul endroit du service qui le fait) ; false si Windows refuse, ce qui ne change
/// rien au travail du fil
pub fn fil_priorite(p: Priorite) -> bool {
    // Aucun fil passé en arrière-plan ne fait ensuite autre chose : THREAD_MODE_BACKGROUND_END n'est pas utilisé
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_PRIORITY_ABOVE_NORMAL};
    let niveau = match p {
        Priorite::Arriere => THREAD_MODE_BACKGROUND_BEGIN,
        Priorite::Haute => THREAD_PRIORITY_ABOVE_NORMAL,
    };
    unsafe { SetThreadPriority(GetCurrentThread(), niveau) }.is_ok()
}

/// Type d'un lecteur (GetDriveTypeW) d'après sa racine « X:\ » : 3 = DRIVE_FIXED, 2 amovible, 4 réseau, 5 CD, 6 disque
/// virtuel en mémoire ; 0 ou 1 : inconnu ou absent
pub fn type_lecteur(racine: &str) -> u32 {
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    unsafe { GetDriveTypeW(PCWSTR(large(racine).as_ptr())) }
}

pub fn dossier_windows() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// Lecteur de Windows (« C: ») tiré de SystemRoot sans découpe qui panique (audit du 2026-11-23, A-5-1)
pub fn lecteur_systeme() -> String {
    lecteur_de(&dossier_windows())
}

/// Décision pure : « X: » si le dossier commence par une lettre ASCII suivie de « : », sinon « C: » (valeur vide, d'un
/// octet, partage réseau, caractère de plusieurs octets en tête : plus de `[..2]` qui panique hors d'une frontière UTF-8)
pub(crate) fn lecteur_de(dossier: &str) -> String {
    match dossier.as_bytes() {
        [l, b':', ..] if l.is_ascii_alphabetic() => dossier.get(..2).unwrap_or("C:").to_string(),
        _ => "C:".into(),
    }
}

pub fn dossier_systeme() -> String {
    format!(r"{}\System32", dossier_windows())
}

/// Chemin absolu de Windows PowerShell : powershell.exe n'est pas directement dans System32, un nom nu était donc
/// cherché dans le PATH par le service (SYSTEM) ; un dossier du PATH machine modifiable par un compte standard aurait
/// suffi à faire exécuter un faux PowerShell en SYSTEM (audit AUD2-02)
pub fn powershell_exe() -> String {
    format!(r"{}\WindowsPowerShell\v1.0\powershell.exe", dossier_systeme())
}

/// Chemin absolu de curl.exe (System32), pour la même raison qu'AUD2-02 (audit de #98, S98-05)
pub fn curl_exe() -> String {
    systeme32("curl.exe")
}

/// Programme de System32 par son chemin complet : un nom nu est d'abord cherché dans le dossier de l'exécutable du
/// service, puis dans le PATH (audit du 2026-11-23, A-2-1). Seul endroit qui forme ces chemins
pub fn systeme32(nom: &str) -> String {
    format!(r"{}\{nom}", dossier_systeme())
}

// ------------------------------------------------------------ catalogues de sécurité et processus

/// Fichier signé par un catalogue de sécurité installé (signature de Windows et des pilotes, rangée dans
/// System32\CatRoot et non dans le fichier lui-même) : vrai contrôle de l'empreinte, pas du dossier
fn catalogue_direct(chemin: &str) -> bool {
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext,
    };
    use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    let large_chemin = large(chemin);
    unsafe {
        let Ok(fichier) = CreateFileW(PCWSTR(large_chemin.as_ptr()), FILE_GENERIC_READ.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) else { return false };
        let mut trouve = false;
        // Catalogues récents en SHA-256, anciens en SHA-1
        for algorithme in [windows::core::w!("SHA256"), PCWSTR::null()] {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, None, algorithme, None, 0).is_err() {
                continue;
            }
            let mut taille = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, fichier, &mut taille, None, 0);
            if taille > 0 && taille <= 64 {
                let mut empreinte = vec![0u8; taille as usize];
                if CryptCATAdminCalcHashFromFileHandle2(admin, fichier, &mut taille, Some(empreinte.as_mut_ptr()), 0).is_ok() {
                    let info = CryptCATAdminEnumCatalogFromHash(admin, &empreinte, 0, None);
                    if info != 0 {
                        trouve = true;
                        let _ = CryptCATAdminReleaseCatalogContext(admin, info, 0);
                    }
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if trouve {
                break;
            }
        }
        let _ = CloseHandle(fichier);
        trouve
    }
}

/// Heure de création d'un processus (FILETIME), pour écarter les PID réutilisés
pub fn creation_processus(pid: u32) -> Option<u64> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::GetProcessTimes;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let (mut c, mut e, mut k, mut u) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let r = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }
}

/// Binaire de Windows : situé dans le dossier Windows et signé par Microsoft (dans le fichier ou par catalogue)
pub fn binaire_windows(chemin: &str) -> bool {
    binaire_windows_lu(chemin).unwrap_or(false)
}

/// Comme `binaire_windows`, hors délai rendu tel quel : à la garde de savoir dans quel sens échouer
pub fn binaire_windows_lu(chemin: &str) -> Result<bool, HorsDelai> {
    let windows = dossier_windows().to_lowercase();
    if !chemin.to_lowercase().starts_with(&windows) {
        return Ok(false);
    }
    decision_binaire_windows(signataire_a_echeance(chemin), &|| catalogue_a_echeance(chemin))
}

/// Décision pure (testée) : une signature Microsoft valide suffit ; sinon le catalogue dit
pub(crate) fn decision_binaire_windows(signature: Result<Option<String>, HorsDelai>, catalogue: &dyn Fn() -> Result<bool, HorsDelai>) -> Result<bool, HorsDelai> {
    if signature?.is_some_and(|s| s.starts_with("Microsoft")) {
        return Ok(true);
    }
    catalogue()
}


// ------------------------------------------------------------ propriétaires et droits des fichiers

/// Le processus tourne-t-il en SYSTEM (service) ? Les contrôles de propriétaire ne s'appliquent qu'alors :
/// en mode console ou dans les tests, les fichiers appartiennent légitimement à l'utilisateur.
pub fn est_systeme() -> bool {
    use std::sync::OnceLock;
    use windows::Win32::Security::{GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    static SYSTEME: OnceLock<bool> = OnceLock::new();
    *SYSTEME.get_or_init(|| unsafe {
        let mut jeton = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut jeton).is_err() {
            return false;
        }
        let mut tampon = vec![0u64; 64];
        let mut taille = 0u32;
        let ok = GetTokenInformation(jeton, TokenUser, Some(tampon.as_mut_ptr() as *mut c_void), (tampon.len() * 8) as u32, &mut taille).is_ok();
        let _ = CloseHandle(jeton);
        ok && IsWellKnownSid((*(tampon.as_ptr() as *const TOKEN_USER)).User.Sid, WinLocalSystemSid).as_bool()
    })
}

/// Identité du client d'un tube (phase 1, autorisation par commande) : SYSTEM, administrateur (groupe
/// Administrateurs actif dans son jeton), ou autre. Lue sur le jeton de la CONNEXION (durcissement du canal, après une
/// relecture indépendante) : emprunt de l'identité du client (ImpersonateNamedPipeClient, appelé après la lecture de
/// la commande comme le demande sa documentation), jeton du fil ouvert au nom du service, retour immédiat à l'identité
/// du service, puis lecture du jeton hors emprunt. Lié à la connexion qui a porté la commande, sans course sur un PID
/// repris par un autre processus. Les clients se connectent au niveau Identification : le service peut lire leur
/// jeton, jamais agir avec. Client au niveau Anonymous (aucun jeton) ou tout échec : « autre », donc refus (échec
/// fermé). Retour à l'identité du service impossible : arrêt (`retour_ou_arret`).
pub fn client_tube(tube: HANDLE) -> crate::validation::Client {
    identite_client_tube(tube).0
}

/// `client_tube`, avec le SID du compte du processus client (vide si illisible) : auteur des transitions d'incident
/// (phase 4, PR 4.2). Le SID ne sert qu'à l'historique, jamais à une autorisation
pub fn identite_client_tube(tube: HANDLE) -> (crate::validation::Client, String) {
    use crate::validation::Client;
    use windows::Win32::Security::{RevertToSelf, TOKEN_QUERY};
    use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    unsafe {
        let emprunt = ImpersonateNamedPipeClient(tube).is_ok();
        let mut jeton = HANDLE::default();
        // Ouvert au nom du service (OpenAsSelf) : un jeton au niveau Identification ne permet pas d'ouvrir un objet
        let ouvert = emprunt && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut jeton).is_ok();
        if emprunt {
            retour_ou_arret(RevertToSelf().map_err(|e| e.to_string()), "identification du client du canal", arreter);
        }
        if !ouvert {
            return (Client::Autre, String::new());
        }
        let r = identite_jeton(jeton);
        let _ = CloseHandle(jeton);
        r
    }
}

/// Le processus tourne-t-il sous SYSTEM ou avec le groupe Administrateurs actif (jeton élevé) ? None si illisible ; un
/// administrateur non élevé (groupe en refus seul) n'est pas privilégié (décision du mainteneur du 2026-11-21, S110-14 et
/// S114-02 : un logiciel « connu » ne l'est que sous un compte qu'un programme du compte de l'utilisateur ne contrôle pas)
pub fn compte_privilegie(pid: u32) -> Option<bool> {
    use windows::Win32::Security::{DuplicateToken, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_QUERY};
    use windows::Win32::System::Threading::OpenProcessToken;
    let p = ProcessusOuvert::ouvrir(pid, Default::default()).ok()?;
    unsafe {
        let mut jeton = HANDLE::default();
        OpenProcessToken(p.handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut jeton).ok()?;
        let mut emprunt = HANDLE::default();
        let dup = DuplicateToken(jeton, SecurityIdentification, &mut emprunt);
        let _ = CloseHandle(jeton);
        dup.ok()?;
        let (client, _) = identite_jeton(emprunt);
        let _ = CloseHandle(emprunt);
        Some(matches!(client, crate::validation::Client::Systeme | crate::validation::Client::Administrateur))
    }
}

/// SYSTEM, administrateur (groupe Administrateurs actif) ou autre, et SID du compte, d'un jeton d'emprunt (niveau
/// Identification au moins) ouvert avec TOKEN_QUERY
fn identite_jeton(jeton: HANDLE) -> (crate::validation::Client, String) {
    use crate::validation::Client;
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, IsWellKnownSid, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, PSID, TOKEN_USER,
    };
    unsafe {
        let mut tampon = vec![0u64; 64];
        let mut taille = 0u32;
        let lu = GetTokenInformation(jeton, TokenUser, Some(tampon.as_mut_ptr() as *mut c_void), (tampon.len() * 8) as u32, &mut taille).is_ok();
        let sid = if lu { sid_texte((*(tampon.as_ptr() as *const TOKEN_USER)).User.Sid) } else { String::new() };
        let systeme = lu && IsWellKnownSid((*(tampon.as_ptr() as *const TOKEN_USER)).User.Sid, WinLocalSystemSid).as_bool();
        let mut client = if systeme { Client::Systeme } else { Client::Autre };
        if !systeme {
            // Jeton d'emprunt déjà (celui de la connexion) : CheckTokenMembership le prend tel quel
            let mut sid = vec![0u64; 16];
            let mut t = (sid.len() * 8) as u32;
            let psid = PSID(sid.as_mut_ptr() as *mut c_void);
            let mut membre = BOOL(0);
            if CreateWellKnownSid(WinBuiltinAdministratorsSid, None, psid, &mut t).is_ok()
                && CheckTokenMembership(jeton, psid, &mut membre).is_ok()
                && membre.as_bool()
            {
                client = Client::Administrateur;
            }
        }
        (client, sid)
    }
}

/// Entrée d'une liste de droits (DACL) : autorisation ou refus, masque d'accès, SID du compte
#[derive(Debug, Clone, PartialEq)]
pub struct Ace {
    pub autorise: bool,
    pub masque: u32,
    pub sid: String,
    /// INHERIT_ONLY_ACE : ne vaut que pour les enfants créés ensuite, aucun droit sur l'objet lui-même
    pub heritage_seul: bool,
}

/// Propriétaire et droits d'un fichier ou d'un dossier, tels que Windows les rapporte
#[derive(Debug, Clone, Default)]
pub struct Securite {
    pub proprietaire: String,
    /// Héritage coupé (SE_DACL_PROTECTED)
    pub protege: bool,
    pub aces: Vec<Ace>,
    /// Entrée d'un type non reconnu (objet, rappel…) : à traiter comme non conforme
    pub ace_inconnue: bool,
}

fn sid_texte(sid: windows::Win32::Security::PSID) -> String {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    unsafe {
        let mut p = PWSTR::null();
        if ConvertSidToStringSidW(sid, &mut p).is_err() || p.is_null() {
            return String::new();
        }
        let t = p.to_string().unwrap_or_default();
        let _ = LocalFree(HLOCAL(p.0 as *mut c_void));
        t
    }
}

/// Lit le propriétaire et la DACL ; None si illisible
pub fn lire_securite(chemin: &std::path::Path) -> Option<Securite> {
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let nom = large(&chemin.to_string_lossy());
    unsafe {
        let mut proprietaire = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let r = GetNamedSecurityInfoW(PCWSTR(nom.as_ptr()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut proprietaire), None, Some(&mut dacl), None, &mut sd);
        if r.0 != 0 {
            return None;
        }
        analyser_descripteur(proprietaire, dacl, sd)
    }
}

/// `lire_securite` par le handle d'un élément déjà ouvert (et vérifié), sans repasser par son chemin ; le
/// handle doit avoir READ_CONTROL
pub fn lire_securite_handle(f: &std::fs::File) -> Option<Securite> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::Authorization::SE_FILE_OBJECT;
    lire_securite_objet(HANDLE(f.as_raw_handle()), SE_FILE_OBJECT)
}

/// Propriétaire et droits d'une clé de registre déjà ouverte (READ_CONTROL)
pub fn lire_securite_cle(k: &winreg::RegKey) -> Option<Securite> {
    use windows::Win32::Security::Authorization::SE_REGISTRY_KEY;
    lire_securite_objet(HANDLE(k.raw_handle() as *mut c_void), SE_REGISTRY_KEY)
}

fn lire_securite_objet(h: HANDLE, genre: windows::Win32::Security::Authorization::SE_OBJECT_TYPE) -> Option<Securite> {
    use windows::Win32::Security::Authorization::GetSecurityInfo;
    use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    unsafe {
        let mut proprietaire = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let r = GetSecurityInfo(h, genre, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut proprietaire), None, Some(&mut dacl), None, Some(&mut sd));
        if r.0 != 0 {
            return None;
        }
        analyser_descripteur(proprietaire, dacl, sd)
    }
}

/// Propriétaire et DACL d'un élément ouvert (READ_CONTROL), en SDDL : pour recréer un fichier avec les mêmes droits
pub fn sddl_par_handle(f: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT};
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let quoi = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let r = GetSecurityInfo(HANDLE(f.as_raw_handle()), SE_FILE_OBJECT, quoi, None, None, None, None, Some(&mut sd));
        if r.0 != 0 || sd.0.is_null() {
            return None;
        }
        let mut p = PWSTR::null();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, quoi, &mut p, None).is_ok();
        let _ = LocalFree(HLOCAL(sd.0));
        if !ok || p.is_null() {
            return None;
        }
        let t = p.to_string().ok();
        let _ = LocalFree(HLOCAL(p.0 as *mut c_void));
        t
    }
}

/// Entrées d'un SDDL telles que Windows les comprend (tests : droits du tube, A-1-4) ; None si le SDDL est invalide ou
/// sans DACL
#[cfg(test)]
pub fn securite_de_sddl(sddl: &str) -> Option<Securite> {
    use windows::Win32::Foundation::{BOOL, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, PSECURITY_DESCRIPTOR, PSID};
    let s = large(sddl);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).ok()?;
        let (mut present, mut defaut) = (BOOL::default(), BOOL::default());
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaut).is_err() || !present.as_bool() || dacl.is_null() {
            let _ = LocalFree(HLOCAL(sd.0));
            return None;
        }
        // Propriétaire absent du SDDL : PSID nul, propriétaire vide
        let mut proprietaire = PSID::default();
        let _ = GetSecurityDescriptorOwner(sd, &mut proprietaire, &mut defaut);
        analyser_descripteur(proprietaire, dacl, sd)
    }
}

/// Propriétaire et entrées d'un descripteur de sécurité rendu par Windows (libéré ici)
unsafe fn analyser_descripteur(proprietaire: windows::Win32::Security::PSID, dacl: *mut windows::Win32::Security::ACL,
                               sd: windows::Win32::Security::PSECURITY_DESCRIPTOR) -> Option<Securite> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::{GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACE_HEADER, PSID};
    if sd.0.is_null() {
        return None;
    }
    let mut s = Securite { proprietaire: if proprietaire.is_invalid() { String::new() } else { sid_texte(proprietaire) }, ..Default::default() };
    let (mut controle, mut revision) = (0u16, 0u32);
    if GetSecurityDescriptorControl(sd, &mut controle, &mut revision).is_ok() {
        s.protege = controle & 0x1000 != 0; // SE_DACL_PROTECTED
    }
    if dacl.is_null() {
        // DACL absente : accès total pour tout le monde
        s.aces.push(Ace { autorise: true, masque: 0x1000_0000, sid: "S-1-1-0".into(), heritage_seul: false });
    } else {
        for i in 0..(*dacl).AceCount as u32 {
            let mut p: *mut c_void = std::ptr::null_mut();
            if GetAce(dacl, i, &mut p).is_err() || p.is_null() {
                s.ace_inconnue = true;
                continue;
            }
            let entete = &*(p as *const ACE_HEADER);
            match entete.AceType {
                // ACCESS_ALLOWED_ACE et ACCESS_DENIED_ACE ont la même disposition
                0 | 1 => {
                    let ace = &*(p as *const ACCESS_ALLOWED_ACE);
                    let sid = PSID(&ace.SidStart as *const u32 as *mut c_void);
                    s.aces.push(Ace { autorise: entete.AceType == 0, masque: ace.Mask, sid: sid_texte(sid), heritage_seul: entete.AceFlags & 0x08 != 0 });
                }
                _ => s.ace_inconnue = true,
            }
        }
    }
    let _ = LocalFree(HLOCAL(sd.0));
    Some(s)
}

/// `poser_droits` par le handle d'un élément déjà ouvert et vérifié (WRITE_OWNER si le SDDL a un
/// propriétaire, WRITE_DAC) : propriétaire puis DACL entière, héritage coupé
pub fn poser_droits_handle(f: &std::fs::File, sddl: &str) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::Authorization::SE_FILE_OBJECT;
    poser_droits_objet(HANDLE(f.as_raw_handle()), SE_FILE_OBJECT, sddl)
}

/// `poser_droits_handle` pour une clé de registre déjà ouverte (WRITE_OWNER, WRITE_DAC)
pub fn poser_droits_cle(k: &winreg::RegKey, sddl: &str) -> Result<(), String> {
    use windows::Win32::Security::Authorization::SE_REGISTRY_KEY;
    poser_droits_objet(HANDLE(k.raw_handle() as *mut c_void), SE_REGISTRY_KEY, sddl)
}

fn poser_droits_objet(h: HANDLE, genre: windows::Win32::Security::Authorization::SE_OBJECT_TYPE, sddl: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{BOOL, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1};
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    let s = large(sddl);
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| e.to_string())?;
        let (mut present, mut defaut) = (BOOL::default(), BOOL::default());
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut proprietaire = PSID::default();
        let mut r = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaut).map_err(|e| e.to_string());
        if r.is_ok() && (!present.as_bool() || dacl.is_null()) {
            r = Err("SDDL sans DACL".into());
        }
        if r.is_ok() {
            r = GetSecurityDescriptorOwner(sd, &mut proprietaire, &mut defaut).map_err(|e| e.to_string());
        }
        if r.is_ok() && !proprietaire.is_invalid() {
            let e = SetSecurityInfo(h, genre, OWNER_SECURITY_INFORMATION, proprietaire, PSID::default(), None, None);
            if e.0 != 0 {
                r = Err(format!("propriétaire : {}", windows::core::Error::from(e)));
            }
        }
        if r.is_ok() {
            let e = SetSecurityInfo(h, genre, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, PSID::default(),
                PSID::default(), Some(dacl), None);
            if e.0 != 0 {
                r = Err(format!("droits : {}", windows::core::Error::from(e)));
            }
        }
        let _ = LocalFree(HLOCAL(sd.0));
        r
    }
}

/// Propriétaire du fichier ou du dossier : SYSTEM ou Administrateurs ? None si illisible
pub fn proprietaire_de_confiance(chemin: &std::path::Path) -> Option<bool> {
    lire_securite(chemin).map(|s| crate::protection::proprietaire_acceptable(&s.proprietaire))
}

/// Écrit un fichier avec son descripteur de sécurité dès la création (fichier temporaire créé avec le SDDL,
/// puis remplacement atomique : les droits explicites et protégés suivent le fichier). Aucune fenêtre où le
/// contenu serait lisible avec les droits hérités.
pub fn ecrire_fichier_protege(chemin: &std::path::Path, contenu: &[u8], sddl: &str) -> Result<(), String> {
    // Garde de la racine du dossier de données (audit de #287, S287-01)
    crate::commun::garde_racine(chemin).map_err(|e| e.to_string())?;
    use windows::Win32::Foundation::{HLOCAL, LocalFree, GENERIC_WRITE};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, MoveFileExW, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let tmp = chemin.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let (n_tmp, n_final, s) = (large(&tmp.to_string_lossy()), large(&chemin.to_string_lossy()), large(sddl));
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| e.to_string())?;
        let attributs = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
        let f = CreateFileW(PCWSTR(n_tmp.as_ptr()), GENERIC_WRITE.0, FILE_SHARE_NONE, Some(&attributs), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, HANDLE::default());
        let _ = LocalFree(HLOCAL(sd.0));
        let f = f.map_err(|e| e.to_string())?;
        let mut ecrits = 0u32;
        let r = WriteFile(f, Some(contenu), Some(&mut ecrits), None);
        let _ = CloseHandle(f);
        if let Err(e) = r.map_err(|e| e.to_string()).and_then(|_| if ecrits as usize == contenu.len() { Ok(()) } else { Err("écriture incomplète".into()) }) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        MoveFileExW(PCWSTR(n_tmp.as_ptr()), PCWSTR(n_final.as_ptr()), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

/// Crée un dossier avec son descripteur de sécurité dès la création (SDDL), sans fenêtre où il hériterait
/// des droits de son parent
pub fn creer_dossier_protege(chemin: &std::path::Path, sddl: &str) -> bool {
    // Garde de la racine (S287-01) : la racine elle-même reste créable par son chemin (protection.rs la vérifie ensuite par handle)
    if crate::commun::garde_racine(chemin).is_err() {
        return false;
    }
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    let (nom, s) = (large(&chemin.to_string_lossy()), large(sddl));
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).is_err() {
            return false;
        }
        let attributs = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
        let ok = CreateDirectoryW(PCWSTR(nom.as_ptr()), Some(&attributs)).is_ok();
        let _ = LocalFree(HLOCAL(sd.0));
        ok
    }
}

/// Exécute `f` avec le privilège de restauration actif, sur ce fil seulement et pendant `f` seulement : le fil
/// emprunte une copie du jeton du processus, y active le privilège, puis revient au jeton du processus (où le
/// privilège reste inactif). Le reste du service n'en profite jamais.
pub fn avec_privilege_restauration<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    use windows::Win32::Foundation::{GetLastError, LUID, ERROR_NOT_ALL_ASSIGNED};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, RevertToSelf, SecurityImpersonation, LUID_AND_ATTRIBUTES,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    unsafe {
        ImpersonateSelf(SecurityImpersonation).map_err(|e| format!("emprunt du jeton : {e}"))?;
        let resultat = (|| {
            let mut jeton = HANDLE::default();
            OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, false, &mut jeton).map_err(|e| format!("jeton du fil : {e}"))?;
            let nom = large("SeRestorePrivilege");
            let mut luid = LUID::default();
            let mut r = LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(nom.as_ptr()), &mut luid).map_err(|e| e.to_string());
            if r.is_ok() {
                let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
                // AdjustTokenPrivileges réussit même si le privilège n'est pas accordé : ERROR_NOT_ALL_ASSIGNED
                r = AdjustTokenPrivileges(jeton, false, Some(&tp), 0, None, None).map_err(|e| e.to_string());
                if r.is_ok() && GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                    r = Err("privilège de restauration absent du jeton".into());
                }
            }
            let _ = CloseHandle(jeton);
            r
        })();
        let valeur = resultat.map(|_| f());
        retour_ou_arret(RevertToSelf().map_err(|e| e.to_string()), "privilège de restauration", arreter);
        valeur
    }
}

/// Après un emprunt d'identité ou un privilège activé sur le fil : si le retour à l'identité du service
/// (RevertToSelf) échoue, le fil garderait une autre identité ou le privilège ; `arret` est appelé (en service :
/// journal puis arrêt du processus, que le gestionnaire de services relance avec un jeton propre)
pub fn retour_ou_arret(retour: Result<(), String>, contexte: &str, arret: impl FnOnce(String)) {
    if let Err(e) = retour {
        arret(format!("ARRÊT : retour à l'identité du service impossible ({contexte}) : {e}"));
    }
}

fn arreter(message: String) {
    crate::commun::journal(&message);
    std::process::abort();
}

/// Déplace un fichier ou un dossier par son handle, ouvert avec DELETE et la sémantique de sauvegarde (le
/// privilège de restauration, s'il est actif, accorde DELETE sans toucher au propriétaire ni aux droits). Les
/// liens ne sont pas suivis. Échoue si l'élément est tenu ouvert sans partage de suppression.
pub fn renommer_par_handle(source: &std::path::Path, destination: &std::path::Path) -> Result<(), String> {
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, SYNCHRONIZE,
    };
    let src = large(&source.to_string_lossy());
    let f = unsafe {
        let h = CreateFileW(PCWSTR(src.as_ptr()), (DELETE | SYNCHRONIZE).0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, None,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, HANDLE::default())
            .map_err(|e| format!("ouverture : {e}"))?;
        std::fs::File::from_raw_handle(h.0 as _)
    };
    renommer_handle(&f, destination)
}

/// Renomme l'élément déjà ouvert (accès DELETE), donc l'objet même qui a été examiné. Ne remplace jamais rien : échoue si
/// `destination` existe
pub fn renommer_handle(f: &std::fs::File, destination: &std::path::Path) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{FileRenameInfo, SetFileInformationByHandle, FILE_RENAME_INFO};
    let dst: Vec<u16> = destination.to_string_lossy().encode_utf16().collect();
    unsafe {
        // FILE_RENAME_INFO est de taille variable (ReplaceIfExists à zéro : jamais de remplacement) : nom de destination à la suite de la structure
        let decalage = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let taille = decalage + (dst.len() + 1) * 2;
        let mut tampon = vec![0u64; taille.div_ceil(8)];
        let info = tampon.as_mut_ptr() as *mut FILE_RENAME_INFO;
        (*info).FileNameLength = (dst.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(dst.as_ptr(), (tampon.as_mut_ptr() as *mut u8).add(decalage) as *mut u16, dst.len());
        SetFileInformationByHandle(HANDLE(f.as_raw_handle()), FileRenameInfo, tampon.as_ptr() as *const c_void, taille as u32).map_err(|e| format!("renommage : {e}"))
    }
}

/// Remplace le propriétaire puis toute la DACL (héritage coupé) par ceux du SDDL ; les enfants héritent des
/// nouvelles entrées. Contrairement à icacls /grant, aucune entrée existante n'est conservée. En deux temps :
/// changer de propriétaire demande WRITE_OWNER (privilège de prise de possession), réécrire la DACL demande
/// WRITE_DAC, que donne le fait d'être devenu propriétaire.
pub fn poser_droits(chemin: &std::path::Path, sddl: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{BOOL, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    let (nom, s) = (large(&chemin.to_string_lossy()), large(sddl));
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| e.to_string())?;
        let (mut present, mut defaut) = (BOOL::default(), BOOL::default());
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut proprietaire = PSID::default();
        let mut r = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaut).map_err(|e| e.to_string());
        if r.is_ok() && (!present.as_bool() || dacl.is_null()) {
            r = Err("SDDL sans DACL".into());
        }
        if r.is_ok() {
            r = GetSecurityDescriptorOwner(sd, &mut proprietaire, &mut defaut).map_err(|e| e.to_string());
        }
        if r.is_ok() && !proprietaire.is_invalid() {
            let e = SetNamedSecurityInfoW(PCWSTR(nom.as_ptr()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                proprietaire, PSID::default(), None, None);
            if e.0 != 0 {
                r = Err(format!("propriétaire : {}", windows::core::Error::from(e)));
            }
        }
        if r.is_ok() {
            let e = SetNamedSecurityInfoW(PCWSTR(nom.as_ptr()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, PSID::default(), PSID::default(), Some(dacl), None);
            if e.0 != 0 {
                r = Err(format!("droits : {}", windows::core::Error::from(e)));
            }
        }
        let _ = LocalFree(HLOCAL(sd.0));
        r
    }
}

/// Copie un fichier vers un nouveau fichier créé directement avec son descripteur de sécurité (SDDL), par
/// blocs (taille quelconque), et renvoie l'empreinte SHA-256 du contenu copié. La destination ne doit pas
/// exister ; en cas d'échec, elle est supprimée.
pub fn copier_protege(source: &std::path::Path, destination: &std::path::Path, sddl: &str) -> Result<String, String> {
    copier_protege_avec(source, destination, sddl, &[], &mut |_, _| {})
}

/// `copier_protege`, avec un en-tête écrit avant le contenu et une transformation appliquée à chaque bloc
/// (paramètres : octets du bloc, position du bloc dans le fichier d'origine). L'empreinte renvoyée est
/// celle du contenu d'ORIGINE, avant transformation.
pub fn copier_protege_avec(source: &std::path::Path, destination: &std::path::Path, sddl: &str, entete: &[u8],
                           transformer: &mut dyn FnMut(&mut [u8], u64)) -> Result<String, String> {
    let mut entree = std::fs::File::open(source).map_err(|e| format!("lecture de l'original : {e}"))?;
    copier_protege_depuis(&mut entree, destination, sddl, entete, transformer)
}

/// `copier_protege_avec`, depuis un flux déjà ouvert (handle vérifié de l'original, par exemple)
pub fn copier_protege_depuis(entree: &mut dyn std::io::Read, destination: &std::path::Path, sddl: &str, entete: &[u8],
                             transformer: &mut dyn FnMut(&mut [u8], u64)) -> Result<String, String> {
    crate::commun::garde_racine(destination).map_err(|e| e.to_string())?;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Foundation::{HLOCAL, LocalFree, GENERIC_WRITE};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE};
    let (nom, s) = (large(&destination.to_string_lossy()), large(sddl));
    let sortie = unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None).map_err(|e| e.to_string())?;
        let attributs = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
        let h = CreateFileW(PCWSTR(nom.as_ptr()), GENERIC_WRITE.0, FILE_SHARE_NONE, Some(&attributs), CREATE_NEW, FILE_ATTRIBUTE_NORMAL, HANDLE::default());
        let _ = LocalFree(HLOCAL(sd.0));
        std::fs::File::from_raw_handle(h.map_err(|e| format!("création de la copie : {e}"))?.0 as _)
    };
    let mut sortie = sortie;
    let mut empreinte = Sha256::new();
    let mut tampon = vec![0u8; 1 << 16];
    let r = (|| -> std::io::Result<()> {
        sortie.write_all(entete)?;
        let mut position = 0u64;
        loop {
            let n = entree.read(&mut tampon)?;
            if n == 0 {
                break;
            }
            empreinte.update(&tampon[..n]);
            transformer(&mut tampon[..n], position);
            position += n as u64;
            sortie.write_all(&tampon[..n])?;
        }
        sortie.sync_all()
    })();
    drop(sortie);
    if let Err(e) = r {
        let _ = std::fs::remove_file(destination);
        return Err(format!("copie : {e}"));
    }
    Ok(empreinte.finalize().iter().map(|o| format!("{o:02x}")).collect())
}

/// Remplace `destination` par `source` (même volume), écriture immédiate sur le disque
pub fn remplacer_fichier(source: &std::path::Path, destination: &std::path::Path) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let (s, d) = (large(&source.to_string_lossy()), large(&destination.to_string_lossy()));
    unsafe { MoveFileExW(PCWSTR(s.as_ptr()), PCWSTR(d.as_ptr()), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).map_err(|e| e.to_string()) }
}

// ------------------------------------------------------------ chemins choisis par l'utilisateur, opérés en SYSTEM
//
// Un contrôle suivi d'une opération par chemin laisse une fenêtre où une jonction ou un lien redirige
// l'opération (vers un dossier système, par exemple). Ici : une ouverture par handle sans suivre de lien sur
// le dernier élément, le chemin final réel vérifié, puis toutes les opérations par ce handle.

/// Échec d'ouverture sans suivre de lien
#[derive(Debug, Clone, PartialEq)]
pub enum ErreurOuverture {
    Absent,
    /// Le dernier élément est un lien (jonction, lien symbolique)
    Lien,
    /// Le chemin final réel n'est pas le chemin demandé (lien ou jonction plus haut dans le chemin)
    Detourne(String),
    /// Un dossier du chemin n'existe pas (descente élément par élément)
    DossierAbsent(String),
    Autre(String),
}

impl std::fmt::Display for ErreurOuverture {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ErreurOuverture::Absent => write!(f, "introuvable"),
            ErreurOuverture::DossierAbsent(d) => write!(f, "dossier absent : {d}"),
            ErreurOuverture::Lien => write!(f, "le chemin est un lien"),
            ErreurOuverture::Detourne(r) => write!(f, "le chemin mène ailleurs ({r})"),
            ErreurOuverture::Autre(e) => write!(f, "{e}"),
        }
    }
}

/// Décision pure : deux chemins désignent-ils le même emplacement ? (préfixes \\?\ et \\?\UNC\ retirés,
/// séparateurs, casse, barre finale)
pub fn meme_chemin(a: &str, b: &str) -> bool {
    fn n(s: &str) -> String {
        let s = s.replace('/', "\\");
        let s = match s.strip_prefix(r"\\?\UNC\") {
            Some(r) => format!(r"\\{r}"),
            None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
        };
        s.trim_end_matches('\\').to_lowercase()
    }
    !a.trim().is_empty() && !b.trim().is_empty() && n(a) == n(b)
}

/// Chemin final réel d'un handle (liens et jonctions résolus)
pub fn chemin_final(f: &std::fs::File) -> Result<String, String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED};
    let h = HANDLE(f.as_raw_handle());
    let mut tampon = vec![0u16; 1024];
    for _ in 0..2 {
        let n = unsafe { GetFinalPathNameByHandleW(h, &mut tampon, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 {
            return Err(windows::core::Error::from_win32().to_string());
        }
        if n < tampon.len() {
            return Ok(String::from_utf16_lossy(&tampon[..n]));
        }
        tampon = vec![0u16; n + 1];
    }
    Err("chemin final trop long".into())
}

/// Ouvre un fichier (ou un dossier) sans suivre de lien sur son dernier élément ; refuse s'il en est un
pub fn ouvrir_sans_lien(chemin: &std::path::Path, acces: u32, partage: u32, dossier: bool) -> Result<std::fs::File, ErreurOuverture> {
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_MODE, OPEN_EXISTING,
    };
    let nom = large(&chemin.to_string_lossy());
    // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION : un tube nommé ouvert par erreur n'emprunte pas l'identité du
    // service (relecture de #118, R1)
    let options = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAGS_AND_ATTRIBUTES(0x0011_0000)
        | if dossier { FILE_FLAG_BACKUP_SEMANTICS } else { FILE_FLAGS_AND_ATTRIBUTES(0) };
    let h = unsafe { CreateFileW(PCWSTR(nom.as_ptr()), acces, FILE_SHARE_MODE(partage), None, OPEN_EXISTING, options, HANDLE::default()) }
        .map_err(|e| {
            if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() || e.code() == ERROR_PATH_NOT_FOUND.to_hresult() {
                ErreurOuverture::Absent
            } else {
                ErreurOuverture::Autre(e.to_string())
            }
        })?;
    let f = unsafe { std::fs::File::from_raw_handle(h.0 as _) };
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(h, FileAttributeTagInfo, &mut info as *mut _ as *mut c_void, std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)
    }.map_err(|e| ErreurOuverture::Autre(e.to_string()))?;
    if info.FileAttributes & 0x400 != 0 {
        return Err(ErreurOuverture::Lien);
    }
    Ok(f)
}

/// Ce que la descente fait d'un élément, d'après les attributs et l'étiquette lus sur son handle
#[derive(Debug, PartialEq, Eq)]
pub enum ElementDescente {
    Suivre,
    Lien,
    Dossier,
}

/// Décision pure : seule une étiquette qui redirige (bit 29) est un lien, pour un dossier comme pour le fichier lui-même.
/// Un fichier ou un dossier OneDrive à la demande, ou dédupliqué, est suivi (audit de #126, S126-02). En dernier
/// élément, un dossier n'est pas un programme. Un alias d'exécution d'application (IO_REPARSE_TAG_APPEXECLINK, sans le
/// bit 29) en dernier élément est un lien aussi : le programme réel tourne depuis le dossier de son paquet, une règle
/// posée sur l'alias ne couperait rien (audit de #126)
pub fn element_descente(attributs: u32, etiquette: u32, dernier: bool) -> ElementDescente {
    let point = attributs & 0x400 != 0;
    if point && (crate::reponse::etiquette_lien(etiquette) || (dernier && etiquette == 0x8000_001B)) {
        ElementDescente::Lien
    } else if dernier && attributs & 0x10 != 0 {
        ElementDescente::Dossier
    } else {
        ElementDescente::Suivre
    }
}

/// Ouvre un fichier en descendant son chemin élément par élément : chaque dossier est ouvert par rapport au handle de son
/// parent, sans suivre de point d'analyse (FILE_OPEN_REPARSE_POINT), puis son étiquette est lue sur ce handle. Le chemin
/// n'est jamais repassé à Windows en entier : un dossier remplacé par un lien après coup n'est ni traversé ni lu à sa
/// place (audit de #119, S119-01, course entre la lecture des dossiers et l'ouverture). `Detourne` : premier dossier
/// qui est un lien (bit 29) ; `Lien` : le fichier lui-même est un point d'analyse ; `Absent` : le fichier seul manque ;
/// un dossier absent est `DossierAbsent`. Lecteur local à lettre seulement (pas de partage contacté)
pub fn ouvrir_sans_traverser_lien(chemin: &std::path::Path, acces: u32) -> Result<std::fs::File, ErreurOuverture> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{NtCreateFile, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS};
    use windows::Win32::Foundation::UNICODE_STRING;
    use windows::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetDriveTypeW, GetFileInformationByHandleEx, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_TAG_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let absolu = std::path::absolute(chemin).map_err(|e| ErreurOuverture::Autre(e.to_string()))?;
    let texte = absolu.to_string_lossy().to_string();
    // Préfixe `\\?\` d'un chemin local à lettre : retiré ; `\\?\UNC\…` reste refusé (relecture de #126, R2)
    let texte = match texte.strip_prefix(r"\\?\") {
        Some(r) if r.as_bytes().get(1) == Some(&b':') => r.to_string(),
        _ => texte,
    };
    let b = texte.as_bytes();
    if !(b.len() >= 4 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return Err(ErreurOuverture::Autre("pas un lecteur local à lettre".into()));
    }
    let racine = &texte[..3];
    // DRIVE_REMOTE (4) : une lettre de lecteur réseau n'est pas ouverte
    if unsafe { GetDriveTypeW(PCWSTR(large(racine).as_ptr())) } == 4 {
        return Err(ErreurOuverture::Autre("lecteur réseau".into()));
    }
    let noms: Vec<&str> = texte[3..].split('\\').filter(|n| !n.is_empty()).collect();
    if noms.is_empty() {
        return Err(ErreurOuverture::Autre("racine".into()));
    }
    // Racine du volume : jamais un point d'analyse ; même ouverture que `ouvrir_sans_lien` pour un dossier
    let mut parent = ouvrir_sans_lien(std::path::Path::new(racine), 0x0010_0020 | 0x80, 0x7, true)?;
    let etiquette = |f: &std::fs::File| -> Result<(u32, u32), ErreurOuverture> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(HANDLE(f.as_raw_handle()), FileAttributeTagInfo, &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)
        }.map_err(|e| ErreurOuverture::Autre(e.to_string()))?;
        Ok((info.FileAttributes, info.ReparseTag))
    };
    let mut vu = std::path::PathBuf::from(racine);
    for (i, nom) in noms.iter().enumerate() {
        let dernier = i + 1 == noms.len();
        vu.push(nom);
        let mut n: Vec<u16> = nom.encode_utf16().collect();
        let chaine = UNICODE_STRING { Length: (n.len() * 2) as u16, MaximumLength: (n.len() * 2) as u16, Buffer: PWSTR(n.as_mut_ptr()) };
        // Par rapport au handle du parent : un volume local, où un tube nommé ne peut pas se trouver
        let attributs = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: HANDLE(parent.as_raw_handle()),
            ObjectName: &chaine,
            Attributes: 0x40, // OBJ_CASE_INSENSITIVE
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };
        // Dossier : FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE ; fichier : l'accès demandé | FILE_READ_ATTRIBUTES |
        // SYNCHRONIZE. FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT ; FILE_DIRECTORY_FILE pour un dossier. Le
        // dernier élément s'ouvre quel que soit son genre : son étiquette est lue, puis un dossier est refusé
        let (droits, options) = if dernier { (acces | 0x0010_0080, 0x20 | 0x0020_0000) } else { (0x0010_00A0, 0x20 | 0x0020_0000 | 0x1) };
        let mut h = HANDLE::default();
        let mut io = IO_STATUS_BLOCK::default();
        let statut = unsafe {
            NtCreateFile(&mut h, FILE_ACCESS_RIGHTS(droits), &attributs, &mut io, None, FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NTCREATEFILE_CREATE_DISPOSITION(1), NTCREATEFILE_CREATE_OPTIONS(options), None, 0)
        };
        let s = statut.0 as u32;
        // STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND
        if s == 0xC000_0034 || s == 0xC000_003A {
            return Err(if dernier { ErreurOuverture::Absent } else { ErreurOuverture::DossierAbsent(vu.to_string_lossy().to_string()) });
        }
        if statut.0 < 0 {
            return Err(ErreurOuverture::Autre(format!("{} : NTSTATUS {s:#x}", vu.display())));
        }
        let f = unsafe { std::fs::File::from_raw_handle(h.0 as _) };
        let (attributs_f, tag) = etiquette(&f)?;
        match element_descente(attributs_f, tag, dernier) {
            ElementDescente::Lien if dernier => return Err(ErreurOuverture::Lien),
            ElementDescente::Lien => return Err(ErreurOuverture::Detourne(vu.to_string_lossy().to_string())),
            ElementDescente::Dossier => return Err(ErreurOuverture::Autre(format!("dossier : {}", vu.display()))),
            ElementDescente::Suivre => {}
        }
        parent = f;
    }
    Ok(parent)
}

/// Forme longue d'un chemin (noms courts 8.3 comme « RUNNER~1 » développés), pour le comparer au chemin final
/// que rend Windows. Ne suit pas les jonctions : elle traduit des noms, elle ne résout pas de lien. Pour un
/// élément qui n'existe pas encore, son dossier parent est développé.
pub fn forme_longue(p: &std::path::Path) -> std::path::PathBuf {
    use windows::Win32::Storage::FileSystem::GetLongPathNameW;
    let n = large(&p.to_string_lossy());
    let mut tampon = vec![0u16; 1024];
    let l = unsafe { GetLongPathNameW(PCWSTR(n.as_ptr()), Some(&mut tampon)) } as usize;
    if l > 0 && l < tampon.len() {
        return std::path::PathBuf::from(String::from_utf16_lossy(&tampon[..l]));
    }
    match (p.parent(), p.file_name()) {
        (Some(parent), Some(nom)) if parent != p => forme_longue(parent).join(nom),
        _ => p.to_path_buf(),
    }
}

/// Chemin attendu, absolu et en forme longue
fn chemin_attendu(chemin: &std::path::Path) -> Result<std::path::PathBuf, ErreurOuverture> {
    std::path::absolute(chemin).map(|a| forme_longue(&a)).map_err(|e| ErreurOuverture::Autre(e.to_string()))
}

/// Ouvre sans suivre de lien et vérifie que le chemin final réel est le chemin demandé
pub fn ouvrir_verifie(chemin: &std::path::Path, acces: u32, partage: u32, dossier: bool) -> Result<std::fs::File, ErreurOuverture> {
    let attendu = chemin_attendu(chemin)?;
    let f = ouvrir_sans_lien(&attendu, acces, partage, dossier)?;
    let reel = chemin_final(&f).map_err(ErreurOuverture::Autre)?;
    if !meme_chemin(&reel, &attendu.to_string_lossy()) {
        return Err(ErreurOuverture::Detourne(reel));
    }
    Ok(f)
}

/// Ouvre un fichier ou un dossier pour lire ses droits et attributs seulement, sans suivre de lien, chemin final vérifié. Si
/// ses droits le refusent, nouvel essai avec le privilège de sauvegarde, sur ce fil et pour cette seule ouverture : le
/// contenu n'est jamais lu avec lui
pub fn ouvrir_droits(chemin: &std::path::Path) -> Result<std::fs::File, ErreurOuverture> {
    // READ_CONTROL, FILE_READ_ATTRIBUTES ; sémantique de sauvegarde (dossiers, et pour que le privilège agisse)
    let ouvrir = || ouvrir_verifie(chemin, 0x0002_0080, 0x7, true);
    match ouvrir() {
        Err(ErreurOuverture::Autre(e)) => match avec_privilege("SeBackupPrivilege", ouvrir) {
            Ok(r) => r,
            Err(_) => Err(ErreurOuverture::Autre(e)),
        },
        r => r,
    }
}

/// Échec de réouverture du contenu
#[derive(Debug, Clone, PartialEq)]
pub enum ErreurContenu {
    /// Tenu ouvert sans partage par un autre programme (passager)
    Tenu(String),
    Autre(String),
}

/// Erreur passagère : violation de partage (32) ou de verrou (33)
pub fn erreur_passagere(code: Option<i32>) -> bool {
    matches!(code, Some(32) | Some(33))
}

/// Rouvre en lecture le contenu de l'objet déjà ouvert (ReOpenFile : le même objet, sans repasser par son chemin), sans
/// privilège
pub fn rouvrir_contenu(f: &std::fs::File) -> Result<std::fs::File, ErreurContenu> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GENERIC_READ};
    use windows::Win32::Storage::FileSystem::{ReOpenFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE};
    match unsafe { ReOpenFile(HANDLE(f.as_raw_handle()), GENERIC_READ.0, FILE_SHARE_MODE(0x7), FILE_FLAGS_AND_ATTRIBUTES(0)) } {
        Ok(h) => Ok(unsafe { std::fs::File::from_raw_handle(h.0 as _) }),
        Err(e) if e.code() == ERROR_SHARING_VIOLATION.to_hresult() || e.code() == ERROR_LOCK_VIOLATION.to_hresult() => Err(ErreurContenu::Tenu(e.to_string())),
        Err(e) => Err(ErreurContenu::Autre(e.to_string())),
    }
}

/// Octets libres pour ce compte sur le volume du dossier
pub fn espace_libre(dossier: &std::path::Path) -> Option<u64> {
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let n = large(&dossier.to_string_lossy());
    let mut libre = 0u64;
    unsafe { GetDiskFreeSpaceExW(PCWSTR(n.as_ptr()), Some(&mut libre), None, None) }.ok()?;
    Some(libre)
}

/// Crée un fichier qui n'existe pas encore, sans suivre de lien, et vérifie son chemin final réel ; s'il ne
/// correspond pas, le fichier créé est supprimé par son handle et la création refusée. Le handle permet
/// lecture, écriture et suppression.
pub fn creer_verifie(chemin: &std::path::Path) -> Result<std::fs::File, ErreurOuverture> {
    use std::os::windows::io::FromRawHandle;
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_NONE};
    let attendu = chemin_attendu(chemin)?;
    let nom = large(&attendu.to_string_lossy());
    let h = unsafe {
        CreateFileW(PCWSTR(nom.as_ptr()), GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0, FILE_SHARE_NONE, None, CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT, HANDLE::default())
    }.map_err(|e| ErreurOuverture::Autre(e.to_string()))?;
    let f = unsafe { std::fs::File::from_raw_handle(h.0 as _) };
    match chemin_final(&f) {
        Ok(reel) if meme_chemin(&reel, &attendu.to_string_lossy()) => Ok(f),
        Ok(reel) => {
            let _ = supprimer_par_handle(&f);
            Err(ErreurOuverture::Detourne(reel))
        }
        Err(e) => {
            let _ = supprimer_par_handle(&f);
            Err(ErreurOuverture::Autre(e))
        }
    }
}

/// Supprime le fichier ouvert (à la fermeture de son dernier handle) ; le handle doit avoir l'accès DELETE
pub fn supprimer_par_handle(f: &std::fs::File) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO};
    let info = FILE_DISPOSITION_INFO { DeleteFile: true.into() };
    unsafe {
        SetFileInformationByHandle(HANDLE(f.as_raw_handle()), FileDispositionInfo, &info as *const _ as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32)
    }.map_err(|e| e.to_string())
}

/// `supprimer_par_handle` qui libère le nom tout de suite, comme DeleteFile (un autre handle encore ouvert ne le retient pas) ;
/// système de fichiers qui ne le sait pas : à la fermeture du dernier handle
pub fn supprimer_nom_par_handle(f: &std::fs::File) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfoEx, SetFileInformationByHandle, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
    };
    let info = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_INFO_EX_FLAGS(FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0) };
    let r = unsafe {
        SetFileInformationByHandle(HANDLE(f.as_raw_handle()), FileDispositionInfoEx, &info as *const _ as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32)
    };
    r.or_else(|_| supprimer_par_handle(f))
}

/// Ajoute des attributs (caché, système…) au fichier ouvert, par son handle (accès FILE_WRITE_ATTRIBUTES requis)
pub fn ajouter_attributs(f: &std::fs::File, attributs: u32) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{FileBasicInfo, GetFileInformationByHandleEx, SetFileInformationByHandle, FILE_BASIC_INFO};
    let h = HANDLE(f.as_raw_handle());
    let mut info = FILE_BASIC_INFO::default();
    let taille = std::mem::size_of::<FILE_BASIC_INFO>() as u32;
    unsafe {
        GetFileInformationByHandleEx(h, FileBasicInfo, &mut info as *mut _ as *mut c_void, taille).map_err(|e| e.to_string())?;
        info.FileAttributes |= attributs;
        SetFileInformationByHandle(h, FileBasicInfo, &info as *const _ as *const c_void, taille).map_err(|e| e.to_string())
    }
}

/// Exécute `f` avec le privilège `nom` actif sur CE fil seulement (jeton d'emprunt de soi-même), puis revient à
/// l'identité du service ; si ce retour échoue, le service s'arrête (le fil garderait le privilège)
fn avec_privilege<T>(nom: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    use windows::Win32::Foundation::{GetLastError, LUID, ERROR_NOT_ALL_ASSIGNED};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, RevertToSelf, SecurityImpersonation, LUID_AND_ATTRIBUTES,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    unsafe {
        ImpersonateSelf(SecurityImpersonation).map_err(|e| format!("emprunt du jeton : {e}"))?;
        let resultat = (|| {
            let mut jeton = HANDLE::default();
            OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, false, &mut jeton).map_err(|e| format!("jeton du fil : {e}"))?;
            let n = large(nom);
            let mut luid = LUID::default();
            let mut r = LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(n.as_ptr()), &mut luid).map_err(|e| e.to_string());
            if r.is_ok() {
                let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
                r = AdjustTokenPrivileges(jeton, false, Some(&tp), 0, None, None).map_err(|e| e.to_string());
                if r.is_ok() && GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                    r = Err(format!("privilège {nom} absent du jeton"));
                }
            }
            let _ = CloseHandle(jeton);
            r
        })();
        let valeur = resultat.map(|_| f());
        retour_ou_arret(RevertToSelf().map_err(|e| e.to_string()), &format!("privilège {nom}"), arreter);
        valeur
    }
}

/// Bits d'audit d'une sous-catégorie (R-1). Le droit vient de SeSecurityPrivilege ou de l'accès de lecture à la stratégie
/// d'audit (SYSTEM et administrateurs élevés par défaut) : appel direct, puis, s'il échoue, avec le privilège actif sur
/// ce fil seulement. None si la lecture échoue
pub fn politique_audit(guid: u128) -> Option<u32> {
    lire_politique_audit(guid).or_else(|| avec_privilege("SeSecurityPrivilege", || lire_politique_audit(guid)).ok().flatten())
}

fn lire_politique_audit(guid: u128) -> Option<u32> {
    use windows::Win32::Security::Authentication::Identity::{AuditFree, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION};
    let guids = [windows::core::GUID::from_u128(guid)];
    let mut p: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    unsafe {
        let lu = AuditQuerySystemPolicy(&guids, &mut p).as_bool();
        if p.is_null() {
            return None;
        }
        // Une seule sous-catégorie demandée : un seul élément rendu, copié avant de rendre la mémoire
        let info = lu.then(|| *p);
        AuditFree(p as *const c_void);
        info.filter(|i| i.AuditSubCategoryGuid == guids[0]).map(|i| i.AuditingInformation)
    }
}

/// Refus d'une pose d'audit par handle : ouverture impossible (absent, lien, chemin détourné…) ou refus de `avant`
#[derive(Debug, PartialEq)]
pub enum RefusAudit<E> {
    Ouverture(String),
    Refuse(E),
}

/// Pose l'audit (SACL) d'un fichier par son handle, ouvert sans suivre de lien et chemin final vérifié, avec
/// SeSecurityPrivilege actif sur ce fil pour ce seul appel ; `sddl` décrit une seule entrée d'audit (« S:(AU;…) »).
/// SACL complétée par SetKernelObjectSecurity (poser_sacl, comme l'audit des données sensibles) : SetSecurityInfo
/// relit aussi le descripteur de l'objet et échouait (« Access is denied ») avec un handle ouvert pour la seule SACL
/// (constaté sur un poste réel : leurres jamais audités ; les scénarios d'intégration n'ont pas de session).
///
/// Pose d'audit sur UN SEUL handle (audit de #268, S268-04) : ouvert sans suivre de lien, chemin final vérifié, avec
/// lecture et ACCESS_SYSTEM_SECURITY ; `avant` juge ce handle (nombre de liens…) avant la pose de la SACL, `apres` lit
/// le fichier par ce même handle. Rien ne peut être glissé entre le contrôle, l'audit et la lecture. Renvoie l'issue de
/// la pose de la SACL (un échec n'empêche pas la lecture) et le résultat de `apres`
pub fn poser_audit_par_handle<E, T>(chemin: &std::path::Path, sddl: &str, avant: impl FnOnce(&std::fs::File) -> Result<(), E>,
                                    apres: impl FnOnce(&mut std::fs::File) -> T) -> Result<(Result<(), String>, T), RefusAudit<E>> {
    // ACCESS_SYSTEM_SECURITY | GENERIC_READ | SYNCHRONIZE, tout partage
    const ACCES: u32 = 0x0100_0000 | 0x8000_0000 | 0x0010_0000;
    let voulue = entree_normalisee(sddl).map_err(RefusAudit::Ouverture)?;
    avec_privilege("SeSecurityPrivilege", || {
        let mut f = ouvrir_verifie(chemin, ACCES, 0x7, false).map_err(|e| RefusAudit::Ouverture(e.to_string()))?;
        avant(&f).map_err(RefusAudit::Refuse)?;
        let audit = poser_sacl(&f, &voulue, false, &mut BilanAudit::default()).map_err(|e| format!("audit : {e}"));
        Ok((audit, apres(&mut f)))
    }).map_err(RefusAudit::Ouverture)?
}

/// Bilan d'une pose d'audit sur une arborescence
#[derive(Debug, Default, Clone, PartialEq)]
pub struct BilanAudit {
    /// Éléments dont la SACL a été complétée
    pub poses: usize,
    /// Éléments qui avaient déjà l'audit voulu
    pub deja: usize,
    /// Liens, chemins détournés ou éléments illisibles : écartés, jamais suivis
    pub ecartes: usize,
    /// Parcours arrêté au nombre maximal d'éléments
    pub tronque: bool,
}

/// Descripteur construit depuis un SDDL, libéré à la fin
struct DescripteurSddl(windows::Win32::Security::PSECURITY_DESCRIPTOR);

impl DescripteurSddl {
    fn depuis(sddl: &str) -> Result<DescripteurSddl, String> {
        use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        let s = large(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(s.as_ptr()), SDDL_REVISION_1, &mut sd, None) }.map_err(|e| format!("{sddl} : {e}"))?;
        Ok(DescripteurSddl(sd))
    }
}

impl Drop for DescripteurSddl {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        unsafe {
            let _ = LocalFree(HLOCAL(self.0 .0));
        }
    }
}

/// SACL d'un descripteur, en SDDL (« S:… ») ; descripteur sans SACL (cas de la plupart des fichiers) : chaîne vide,
/// pas une erreur. None : descripteur illisible.
fn texte_sacl(sd: windows::Win32::Security::PSECURITY_DESCRIPTOR) -> Option<String> {
    use windows::Win32::Foundation::{BOOL, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{GetSecurityDescriptorSacl, ACL, SACL_SECURITY_INFORMATION};
    unsafe {
        let (mut presente, mut defaut) = (BOOL::default(), BOOL::default());
        let mut acl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorSacl(sd, &mut presente, &mut acl, &mut defaut).ok()?;
        if !presente.as_bool() || acl.is_null() {
            return Some(String::new());
        }
        let mut p = windows::core::PWSTR::null();
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, SACL_SECURITY_INFORMATION, &mut p, None).ok()?;
        if p.is_null() {
            return Some(String::new());
        }
        let t = p.to_string().ok();
        let _ = LocalFree(HLOCAL(p.0 as _));
        t
    }
}

/// SACL, en SDDL, d'un descripteur donné en SDDL (tests : même chemin que la lecture d'un objet)
pub fn texte_sacl_de_sddl(sddl: &str) -> Option<String> {
    texte_sacl(DescripteurSddl::depuis(sddl).ok()?.0)
}

/// SACL d'un fichier ou d'un dossier, en SDDL (tests : SeSecurityPrivilege sur ce fil, ouverture sans suivre de lien).
/// Err : privilège absent (session non élevée) ou objet illisible
#[cfg(test)]
pub fn sacl_de_chemin(chemin: &std::path::Path, dossier: bool) -> Result<String, String> {
    avec_privilege("SeSecurityPrivilege", || {
        let f = ouvrir_verifie(chemin, 0x0100_0000 | 0x0010_0000, 0x7, dossier).map_err(|e| e.to_string())?;
        sacl_du_handle(&f).ok_or_else(|| "SACL illisible".to_string())
    })?
}

/// Entrée d'audit voulue, en SDDL normalisé par Windows (« AU;OINPIOSA;CC;;;WD »), tirée d'un SDDL « S:(…) » d'une
/// seule entrée
fn entree_normalisee(sddl: &str) -> Result<String, String> {
    let d = DescripteurSddl::depuis(sddl)?;
    let t = texte_sacl(d.0).ok_or_else(|| format!("{sddl} : SACL illisible"))?;
    let e = entrees_sacl(&t).1;
    match e.as_slice() {
        [une] => Ok(une.clone()),
        _ => Err(format!("{sddl} : une seule entrée d'audit attendue")),
    }
}

/// SACL actuelle de l'objet ouvert (handle avec ACCESS_SYSTEM_SECURITY), en SDDL ; None : illisible
fn sacl_du_handle(f: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::{GetKernelObjectSecurity, PSECURITY_DESCRIPTOR, SACL_SECURITY_INFORMATION};
    let h = HANDLE(f.as_raw_handle());
    let mut taille = 0u32;
    unsafe {
        let _ = GetKernelObjectSecurity(h, SACL_SECURITY_INFORMATION.0, PSECURITY_DESCRIPTOR::default(), 0, &mut taille);
        if taille == 0 {
            return None;
        }
        let mut tampon = vec![0u8; taille as usize];
        GetKernelObjectSecurity(h, SACL_SECURITY_INFORMATION.0, PSECURITY_DESCRIPTOR(tampon.as_mut_ptr() as *mut c_void), taille, &mut taille).ok()?;
        texte_sacl(PSECURITY_DESCRIPTOR(tampon.as_mut_ptr() as *mut c_void))
    }
}

/// SACL en SDDL découpée : (drapeaux de contrôle « AI », « P »…, entrées sans parenthèses)
fn entrees_sacl(t: &str) -> (String, Vec<String>) {
    let t = t.strip_prefix("S:").unwrap_or(t);
    let debut = t.find('(').unwrap_or(t.len());
    let entrees = t[debut..].split(')').map(|e| e.trim_start_matches('(')).filter(|e| !e.is_empty()).map(String::from).collect();
    (t[..debut].to_string(), entrees)
}

/// Décision pure : SACL complétée, ou None si l'audit voulu est déjà en place. Seules les entrées de deR4Tizer sont
/// retirées : audit explicite (non hérité) de Tout le monde (WD), sur les succès (SA), avec les droits de l'entrée
/// voulue ; toute autre entrée (règle d'audit de l'organisation, entrée héritée) est gardée telle quelle. Pour un
/// fichier (`heritee_suffit`), l'entrée voulue héritée du dossier (« ID ») suffit.
pub fn sacl_completee(actuelle: &str, voulue: &str, heritee_suffit: bool) -> Option<String> {
    let champs = |e: &str| e.split(';').map(String::from).collect::<Vec<_>>();
    let v = champs(voulue);
    let notre = |e: &str| {
        let c = champs(e);
        c.len() == 6 && c[0] == "AU" && c[5] == "WD" && c[2] == v[2] && c[1].contains("SA") && !c[1].contains("ID")
    };
    let (controle, entrees) = entrees_sacl(actuelle);
    let exacte = entrees.iter().any(|e| e == voulue);
    let heritee = heritee_suffit && entrees.iter().any(|e| { let mut c = champs(e); c.len() == 6 && { c[1] = c[1].replace("ID", ""); c == v } });
    let perimees = entrees.iter().any(|e| notre(e) && e != voulue);
    if (exacte || heritee) && !perimees {
        return None;
    }
    let mut nouvelle: Vec<&str> = entrees.iter().filter(|e| !notre(e)).map(String::as_str).collect();
    nouvelle.push(voulue);
    Some(format!("S:{controle}{}", nouvelle.iter().map(|e| format!("({e})")).collect::<String>()))
}

/// Complète la SACL de l'objet ouvert si besoin. SetKernelObjectSecurity : cet objet seul, SACL seule (ni DACL, ni
/// propriétaire, ni propagation par chemin aux enfants, contrairement à Set-Acl et SetSecurityInfo). SACL actuelle
/// illisible : rien n'est écrit (elle pourrait contenir des entrées à garder).
fn poser_sacl(f: &std::fs::File, voulue: &str, dossier: bool, bilan: &mut BilanAudit) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::{SetKernelObjectSecurity, SACL_SECURITY_INFORMATION};
    let actuelle = sacl_du_handle(f).ok_or("SACL actuelle illisible")?;
    let Some(nouvelle) = sacl_completee(&actuelle, voulue, !dossier) else {
        bilan.deja += 1;
        return Ok(());
    };
    let sd = DescripteurSddl::depuis(&nouvelle)?;
    unsafe { SetKernelObjectSecurity(HANDLE(f.as_raw_handle()), SACL_SECURITY_INFORMATION, sd.0) }.map_err(|e| e.to_string())?;
    bilan.poses += 1;
    Ok(())
}

/// Pose l'audit (SACL) sur une arborescence de l'utilisateur, en SYSTEM, tout par handle : SeSecurityPrivilege
/// actif sur ce fil pendant le seul parcours ; chaque élément ouvert sans suivre de lien sur le dernier élément et
/// son chemin final vérifié (un lien, ou un chemin détourné plus haut, est écarté et jamais suivi : une jonction
/// posée par l'utilisateur ne fait rien écrire ailleurs) ; SACL complétée seulement si besoin (sinon des rafales
/// d'événements 4907), entrées tierces gardées. `sddl_dossier` sur la racine (et chaque sous-dossier si `recursif`),
/// `sddl_fichier` sur les fichiers déjà présents (les nouveaux héritent de l'entrée du dossier) : une seule entrée
/// chacun. Err : racine introuvable, détournée ou impossible à auditer.
pub fn poser_audit_arborescence(racine: &std::path::Path, sddl_dossier: &str, sddl_fichier: &str, recursif: bool, maximum: usize) -> Result<BilanAudit, String> {
    // ACCESS_SYSTEM_SECURITY | SYNCHRONIZE, tout partage
    const ACCES: u32 = 0x0100_0000 | 0x0010_0000;
    let (voulue_dossier, voulue_fichier) = (entree_normalisee(sddl_dossier)?, entree_normalisee(sddl_fichier)?);
    avec_privilege("SeSecurityPrivilege", || {
        let mut bilan = BilanAudit::default();
        let ouverte = ouvrir_verifie(racine, ACCES, 0x7, true).map_err(|e| format!("{} : {e}", racine.display()))?;
        poser_sacl(&ouverte, &voulue_dossier, true, &mut bilan).map_err(|e| format!("{} : {e}", racine.display()))?;
        drop(ouverte);
        let mut a_parcourir = vec![racine.to_path_buf()];
        let mut vus = 0usize;
        while let Some(dossier) = a_parcourir.pop() {
            // Liste lue par chemin ; chaque entrée est ensuite ouverte et vérifiée : une redirection du dossier entre
            // la liste et l'ouverture donne un autre chemin final, donc un refus
            let Ok(entrees) = std::fs::read_dir(&dossier) else { bilan.ecartes += 1; continue };
            for e in entrees.flatten() {
                vus += 1;
                if vus > maximum {
                    bilan.tronque = true;
                    return Ok(bilan);
                }
                // Type tiré de la liste, sans suivre de lien : une jonction ou un lien n'est ni dossier ni fichier
                let Ok(t) = e.file_type() else { bilan.ecartes += 1; continue };
                if t.is_symlink() {
                    bilan.ecartes += 1;
                    continue;
                }
                if t.is_dir() && !recursif {
                    continue;
                }
                let chemin = e.path();
                match ouvrir_verifie(&chemin, ACCES, 0x7, t.is_dir()) {
                    Ok(f) => {
                        let voulue = if t.is_dir() { &voulue_dossier } else { &voulue_fichier };
                        if poser_sacl(&f, voulue, t.is_dir(), &mut bilan).is_err() {
                            bilan.ecartes += 1;
                        } else if t.is_dir() {
                            a_parcourir.push(chemin);
                        }
                    }
                    Err(_) => bilan.ecartes += 1,
                }
            }
        }
        Ok(bilan)
    })?
}

/// Entrée d'une SACL en SDDL (« AU;OINPIOSA;CC;;;WD »), rendue comparable : type, drapeaux en ensemble trié (leur
/// ordre dans le texte n'a pas de sens), droits, GUID d'objet, GUID hérité, SID. None : forme inattendue (jamais
/// prise pour une entrée de deR4Tizer). Sans indexation de chaîne (règle 4) : la SACL vient de l'objet de l'utilisateur
fn cle_entree_sacl(e: &str) -> Option<(String, Vec<String>, String, String, String, String)> {
    let c: Vec<&str> = e.split(';').collect();
    let [genre, drapeaux, droits, objet, herite, sid] = c.as_slice() else { return None };
    let octets = drapeaux.as_bytes();
    if octets.len() % 2 != 0 || !octets.iter().all(|o| o.is_ascii_uppercase()) {
        return None;
    }
    let mut d: Vec<String> = octets.chunks(2).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
    d.sort();
    Some((genre.to_string(), d, droits.to_string(), objet.to_string(), herite.to_string(), sid.to_string()))
}

/// Décision pure (audit du 2026-11-23, A-6-4) : SACL privée des entrées posées par deR4Tizer, ou None s'il n'y a rien
/// à retirer. Seules partent les entrées IDENTIQUES (type, drapeaux, droits, SID) à `nos` (entrées explicites que la
/// pose écrit) ou à `copies` (leurs copies héritées, « ID », que Windows a recopiées d'un dossier audité sur ses
/// enfants ; l'appelant ne les passe que quand le parent n'en transmet plus aucune) ; toute autre entrée (règle d'audit
/// de l'organisation, autre audit de Tout le monde, étiquette d'intégrité, entrée héritée d'un autre parent) et les
/// drapeaux de contrôle sont gardés. Limite : une entrée posée par un tiers à l'identique de la nôtre ne s'en distingue
/// pas (une SACL ne garde pas l'auteur d'une entrée) et part avec elle
pub fn sacl_sans_entrees(actuelle: &str, nos: &[&str], copies: &[&str]) -> Option<String> {
    if !sacl_simple(actuelle) {
        return None;
    }
    let retirees: Vec<_> = nos.iter().chain(copies).filter_map(|e| cle_entree_sacl(e)).collect();
    let (controle, entrees) = entrees_sacl(actuelle);
    let gardees: Vec<&String> = entrees.iter().filter(|e| cle_entree_sacl(e).map_or(true, |k| !retirees.contains(&k))).collect();
    if gardees.len() == entrees.len() {
        return None;
    }
    Some(format!("S:{controle}{}", gardees.iter().map(|e| format!("({e})")).collect::<String>()))
}

/// Décision pure (audit de #301, S301-04) : SACL que `sacl_sans_entrees` sait reconstruire sans rien perdre ? Chaque
/// entrée est un « (…) » sans parenthèse imbriquée ni guillemet, de six champs exactement, d'un type autre que les
/// entrées conditionnelles (XA, XD, XU, ZA) ou les attributs de ressource (RA), dont le texte porte une expression.
/// Sinon la SACL n'est jamais réécrite : notre entrée y reste et l'élément est compté comme écarté (compte rendu)
pub fn sacl_simple(t: &str) -> bool {
    let t = t.strip_prefix("S:").unwrap_or(t);
    let mut profondeur = 0u32;
    for c in t.chars() {
        match c {
            '(' if profondeur > 0 => return false,
            '(' => profondeur = 1,
            ')' if profondeur == 0 => return false,
            ')' => profondeur = 0,
            '"' => return false,
            _ => {}
        }
    }
    profondeur == 0
        && entrees_sacl(t).1.iter().all(|e| {
            let c: Vec<&str> = e.split(';').collect();
            c.len() == 6 && !["XA", "XD", "XU", "ZA", "RA"].contains(&c[0])
        })
}

/// Décision pure (A-6-4) : la SACL d'un dossier transmet-elle encore à ses fichiers un audit de Tout le monde, en
/// succès, avec les droits `droits` (entrée « OI », explicite ou héritée) ? Si oui, les copies héritées que portent ses
/// enfants peuvent venir d'elle et sont gardées
pub fn sacl_transmet_audit(sacl: &str, droits: &str) -> bool {
    entrees_sacl(sacl).1.iter().filter_map(|e| cle_entree_sacl(e)).any(|(genre, d, r, objet, herite, sid)| {
        genre == "AU" && sid == "WD" && r == droits && objet.is_empty() && herite.is_empty() && d.iter().any(|x| x == "SA") && d.iter().any(|x| x == "OI")
    })
}

/// Entrées d'audit que la pose écrit (SDDL d'une seule entrée chacun) : sur le dossier, sur un fichier déjà présent, et
/// les formes héritées que Windows en recopie sur un sous-dossier et sur un fichier
pub struct EntreesAudit<'a> {
    pub dossier: &'a str,
    pub fichier: &'a str,
    pub copie_dossier: &'a str,
    pub copie_fichier: &'a str,
    /// Copie sur un sous-dossier SANS « ID » : la SACL posée par SetKernelObjectSecurity ne porte pas « AI », et Windows
    /// recopie alors l'entrée héritable sans le drapeau « ID » (constaté en Windows Sandbox, 2026-11-24 : un sous-dossier
    /// créé après la pose reçoit « (AU;OICISA;CC;;;WD) », un fichier « (AU;SA;CC;;;WD) », forme de notre entrée de fichier)
    pub copie_dossier_sans_id: &'a str,
}

/// Remplace la SACL de l'objet ouvert si `decision` en rend une nouvelle (SetKernelObjectSecurity : cet objet seul, SACL
/// seule, comme la pose). SACL actuelle illisible : rien n'est écrit. Rend la SACL de l'objet après coup
fn retirer_sacl(f: &std::fs::File, decision: impl Fn(&str) -> Option<String>, bilan: &mut BilanAudit) -> Result<String, String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Security::{SetKernelObjectSecurity, SACL_SECURITY_INFORMATION};
    let actuelle = sacl_du_handle(f).ok_or("SACL actuelle illisible")?;
    if !sacl_simple(&actuelle) {
        return Err("SACL à entrée conditionnelle ou d'attribut : laissée telle quelle".into());
    }
    let Some(nouvelle) = decision(&actuelle) else {
        bilan.deja += 1;
        return Ok(actuelle);
    };
    let sd = DescripteurSddl::depuis(&nouvelle)?;
    unsafe { SetKernelObjectSecurity(HANDLE(f.as_raw_handle()), SACL_SECURITY_INFORMATION, sd.0) }.map_err(|e| e.to_string())?;
    bilan.poses += 1;
    Ok(nouvelle)
}

/// Désinstallation (audit du 2026-11-23, A-6-4) : retire l'audit posé par `poser_audit_arborescence` sur la même
/// arborescence, avec les mêmes garanties (SYSTEM, SeSecurityPrivilege sur ce fil le temps du parcours, chaque élément
/// ouvert sans suivre de lien et son chemin final vérifié, liens écartés et jamais suivis, SACL seule réécrite et
/// seulement si elle change, même nombre maximal d'éléments). Sur chaque élément, seules partent les entrées identiques
/// aux nôtres (`sacl_sans_entrees`) ; les copies héritées ne partent que sous un dossier qui n'en transmet plus
/// (`sacl_transmet_audit`). Bilan : `poses` = éléments dont une entrée a été retirée, `deja` = rien à retirer
pub fn retirer_audit_arborescence(racine: &std::path::Path, entrees: &EntreesAudit, recursif: bool, maximum: usize) -> Result<BilanAudit, String> {
    const ACCES: u32 = 0x0100_0000 | 0x0010_0000;
    let (nos_dossier, nos_fichier) = (entree_normalisee(entrees.dossier)?, entree_normalisee(entrees.fichier)?);
    let (copie_dossier, copie_fichier) = (entree_normalisee(entrees.copie_dossier)?, entree_normalisee(entrees.copie_fichier)?);
    let copie_dossier_sans_id = entree_normalisee(entrees.copie_dossier_sans_id)?;
    let droits = cle_entree_sacl(&nos_fichier).map(|k| k.2).unwrap_or_default();
    avec_privilege("SeSecurityPrivilege", || {
        let mut bilan = BilanAudit::default();
        let ouverte = ouvrir_verifie(racine, ACCES, 0x7, true).map_err(|e| format!("{} : {e}", racine.display()))?;
        // Racine : ses copies héritées viennent du profil, jamais de nous ; seule notre entrée explicite part
        let apres = retirer_sacl(&ouverte, |s| sacl_sans_entrees(s, &[&nos_dossier], &[]), &mut bilan).map_err(|e| format!("{} : {e}", racine.display()))?;
        drop(ouverte);
        let mut a_parcourir = vec![(racine.to_path_buf(), !sacl_transmet_audit(&apres, &droits))];
        let mut vus = 0usize;
        while let Some((dossier, copies_perimees)) = a_parcourir.pop() {
            let Ok(liste) = std::fs::read_dir(&dossier) else { bilan.ecartes += 1; continue };
            for e in liste.flatten() {
                vus += 1;
                if vus > maximum {
                    bilan.tronque = true;
                    return Ok(bilan);
                }
                let Ok(t) = e.file_type() else { bilan.ecartes += 1; continue };
                if t.is_symlink() {
                    bilan.ecartes += 1;
                    continue;
                }
                if t.is_dir() && !recursif {
                    continue;
                }
                let chemin = e.path();
                let nos = if t.is_dir() { &nos_dossier } else { &nos_fichier };
                let copies: Vec<&str> = match (copies_perimees, t.is_dir()) {
                    (false, _) => Vec::new(),
                    (true, true) => vec![copie_dossier.as_str(), copie_dossier_sans_id.as_str()],
                    (true, false) => vec![copie_fichier.as_str()],
                };
                match ouvrir_verifie(&chemin, ACCES, 0x7, t.is_dir()) {
                    Ok(f) => match retirer_sacl(&f, |s| sacl_sans_entrees(s, &[nos.as_str()], &copies), &mut bilan) {
                        Ok(apres) if t.is_dir() => a_parcourir.push((chemin, !sacl_transmet_audit(&apres, &droits))),
                        Ok(_) => {}
                        Err(_) => bilan.ecartes += 1,
                    },
                    Err(_) => bilan.ecartes += 1,
                }
            }
        }
        Ok(bilan)
    })?
}

/// Décision pure (audit du 2026-11-23, A-6-4) : nom d'un compte rendu que deR4Tizer écrit dans %SystemRoot%\Temp
/// (`compte_rendu_systeme`) : « deR4Tizer-<sujet>-<chiffres>-<pid>-<16 hexadécimaux>-<essai 0 à 4>.txt », pour les seuls
/// sujets écrits par le service. Tout autre nom (même commençant par « deR4Tizer ») n'est jamais retiré
pub fn nom_compte_rendu_systeme(nom: &str) -> bool {
    const SUJETS: &[&str] = &["protection", "arret", "nettoyage", "desinstallation"];
    let Some(reste) = nom.strip_prefix("deR4Tizer-").and_then(|r| r.strip_suffix(".txt")) else { return false };
    let c: Vec<&str> = reste.split('-').collect();
    let [sujet, heure, pid, alea, essai] = c.as_slice() else { return false };
    let chiffres = |s: &str| !s.is_empty() && s.bytes().all(|o| o.is_ascii_digit());
    SUJETS.contains(sujet) && chiffres(heure) && chiffres(pid) && alea.len() == 16 && alea.bytes().all(|o| o.is_ascii_hexdigit())
        && matches!(*essai, "0" | "1" | "2" | "3" | "4")
}

/// Décision pure (A-6-4) : un compte rendu de %SystemRoot%\Temp est-il à nous, donc à retirer ? Fichier ordinaire (pas
/// un lien), au nom de nos comptes rendus, propriétaire LU et égal à SYSTEM (qui seul les écrit), un seul lien physique.
/// Un compte standard peut créer des fichiers dans ce dossier : un nom posé d'avance (son propriétaire), un lien ou un
/// lien physique vers un fichier d'ailleurs ne sont jamais supprimés. Âge (création lue sur le handle) d'au moins
/// `AGE_COMPTE_RENDU_RETIRE` : le compte rendu écrit par CETTE désinstallation (« deR4Tizer-arret », écrit pendant
/// l'arrêt du service juste avant --nettoyer, relecture de #125, R1) reste à lire (prérelecture de #301, D1) ; âge
/// illisible ou date future : gardé
pub fn compte_rendu_a_retirer(nom_ok: bool, lien: bool, proprietaire: Option<&str>, liens: Option<u32>, age: Option<std::time::Duration>) -> bool {
    nom_ok && !lien && proprietaire == Some(crate::protection::SID_SYSTEME) && liens == Some(1) && age.is_some_and(|a| a >= AGE_COMPTE_RENDU_RETIRE)
}

/// Âge minimal d'un compte rendu retiré de %SystemRoot%\Temp : une heure
pub const AGE_COMPTE_RENDU_RETIRE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Désinstallation (A-6-4) : retire de %SystemRoot%\Temp les comptes rendus laissés par deR4Tizer (`compte_rendu_a_retirer`),
/// chacun ouvert sans suivre de lien, chemin final vérifié, propriétaire et nombre de liens lus et supprimé par ce même
/// handle. Rend (retirés, laissés)
pub fn retirer_comptes_rendus_systeme() -> (usize, usize) {
    // DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES
    const ACCES: u32 = 0x0001_0000 | 0x0002_0000 | 0x80;
    let temp = std::path::PathBuf::from(dossier_systeme()).parent().unwrap_or(std::path::Path::new(r"C:\Windows")).join("Temp");
    let Ok(liste) = std::fs::read_dir(&temp) else { return (0, 0) };
    let (mut retires, mut laisses) = (0, 0);
    for e in liste.flatten() {
        let nom = e.file_name().to_string_lossy().to_string();
        if !nom_compte_rendu_systeme(&nom) {
            continue;
        }
        let lien = e.file_type().map(|t| t.is_symlink() || !t.is_file()).unwrap_or(true);
        let ouvert = if lien { None } else { ouvrir_verifie(&e.path(), ACCES, 0x7, false).ok() };
        let ok = ouvert.as_ref().is_some_and(|f| {
            let proprietaire = lire_securite_handle(f).map(|s| s.proprietaire);
            let age = f.metadata().and_then(|m| m.created()).ok().and_then(|c| std::time::SystemTime::now().duration_since(c).ok());
            compte_rendu_a_retirer(true, lien, proprietaire.as_deref(), nombre_de_liens(f), age) && supprimer_par_handle(f).is_ok()
        });
        if ok { retires += 1 } else { laisses += 1 }
    }
    (retires, laisses)
}

/// Ouvre un flux de données alternatif (« :Zone.Identifier ») du fichier ouvert, par rapport à son handle et
/// sans repasser par le chemin. Lecture : None si le flux n'existe pas. Écriture : flux créé ou remplacé.
pub fn ouvrir_flux(f: &std::fs::File, flux: &str, ecriture: bool) -> Result<Option<std::fs::File>, String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{NtCreateFile, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS};
    use windows::Win32::Foundation::UNICODE_STRING;
    use windows::Win32::Storage::FileSystem::{FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let mut nom: Vec<u16> = flux.encode_utf16().collect();
    let chaine = UNICODE_STRING { Length: (nom.len() * 2) as u16, MaximumLength: (nom.len() * 2) as u16, Buffer: PWSTR(nom.as_mut_ptr()) };
    let attributs = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(f.as_raw_handle()),
        ObjectName: &chaine,
        Attributes: 0x40, // OBJ_CASE_INSENSITIVE
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    // GENERIC_READ ou GENERIC_WRITE, plus SYNCHRONIZE ; FILE_OPEN (1) ou FILE_OVERWRITE_IF (5) ;
    // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
    let acces = FILE_ACCESS_RIGHTS(if ecriture { 0x4000_0000 } else { 0x8000_0000 } | 0x0010_0000);
    let disposition = NTCREATEFILE_CREATE_DISPOSITION(if ecriture { 5 } else { 1 });
    let mut h = HANDLE::default();
    let mut io = IO_STATUS_BLOCK::default();
    let statut = unsafe {
        // Partage total : le handle du fichier lui-même peut détenir DELETE (mise en quarantaine), qu'un flux
        // ouvert sans FILE_SHARE_DELETE contredirait (violation de partage)
        NtCreateFile(&mut h, acces, &attributs, &mut io, None, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition,
            NTCREATEFILE_CREATE_OPTIONS(0x40 | 0x20), None, 0)
    };
    if statut.0 == 0xC000_0034u32 as i32 && !ecriture {
        return Ok(None); // STATUS_OBJECT_NAME_NOT_FOUND
    }
    if statut.0 < 0 {
        return Err(format!("flux {flux} : NTSTATUS {:#x}", statut.0 as u32));
    }
    Ok(Some(unsafe { std::fs::File::from_raw_handle(h.0 as _) }))
}

/// Nombre de noms (liens durs) du fichier ouvert (GetFileInformationByHandle, nNumberOfLinks) ; None si illisible
pub fn nombre_de_liens(f: &std::fs::File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }.ok()?;
    Some(info.nNumberOfLinks)
}

/// Nombre de liens physiques d'un fichier, lu sur un handle ouvert sans suivre de lien (audit du 2026-11-23, C-2) ; None
/// si illisible, si c'est un lien ou un dossier
pub fn nombre_de_liens_chemin(chemin: &std::path::Path) -> Option<u32> {
    nombre_de_liens(&ouvrir_sans_lien(chemin, 0x80, 0x7, false).ok()?)
}

/// Écrit une ligne au journal d'événements de Windows (journal Application, source « deR4Tizer ») : avertissement, ou
/// erreur si `erreur`. La source n'est pas enregistrée (aucune écriture dans le registre) : l'Observateur d'événements dit
/// que la description de l'événement 1 est introuvable, puis montre le texte. Sert quand le dossier de données ne peut pas
/// être écrit (racine non vérifiée, C-1)
pub fn journal_evenements(texte: &str, erreur: bool) {
    use windows::Win32::Security::PSID;
    use windows::Win32::System::EventLog::{DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE};
    let source = large("deR4Tizer");
    // Le journal d'événements borne une chaîne à 31 839 caractères : texte coupé bien avant, sur un caractère entier
    let borne: String = texte.chars().take(8000).collect();
    let t = large(&borne);
    unsafe {
        let Ok(h) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) else { return };
        let chaines = [PCWSTR(t.as_ptr())];
        let _ = ReportEventW(h, if erreur { EVENTLOG_ERROR_TYPE } else { EVENTLOG_WARNING_TYPE }, 0, 1, PSID::default(), 0, Some(&chaines), None);
        let _ = DeregisterEventSource(h);
    }
}

/// Propriétaire (SID) du fichier ou dossier ouvert
pub fn proprietaire_par_handle(f: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let mut proprietaire = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let r = GetSecurityInfo(HANDLE(f.as_raw_handle()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut proprietaire), None,
            None, None, Some(&mut sd));
        if r.0 != 0 || proprietaire.is_invalid() {
            return None;
        }
        let s = sid_texte(proprietaire);
        let _ = LocalFree(HLOCAL(sd.0));
        Some(s).filter(|s| !s.is_empty())
    }
}

/// Sessions actives avec un utilisateur (phase 4, PR 4.5a) : état `WTSActive` et jeton de session lisible ; une
/// énumération impossible est une erreur, jamais « aucune session »
pub fn sessions_actives() -> Result<Vec<u32>, String> {
    use windows::Win32::System::RemoteDesktop::{WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW};
    unsafe {
        let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut n = 0u32;
        WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut n).map_err(|e| format!("sessions : {e}"))?;
        // Audit de #100, S100-02 : from_raw_parts exige un pointeur non nul, même pour zéro élément
        let liste = if sessions.is_null() || n == 0 { Vec::new() } else { std::slice::from_raw_parts(sessions, n as usize).to_vec() };
        if !sessions.is_null() {
            WTSFreeMemory(sessions as *mut c_void);
        }
        let mut actives = Vec::new();
        for s in liste.iter().filter(|s| s.State == WTSActive) {
            let mut jeton = HANDLE::default();
            if WTSQueryUserToken(s.SessionId, &mut jeton).is_ok() {
                let _ = CloseHandle(jeton);
                actives.push(s.SessionId);
            }
        }
        Ok(actives)
    }
}

/// Sessions où tourne un processus dont le chemin complet est **exactement** `chemin` (sans tenir compte de la casse) :
/// une copie de l'interface posée ailleurs ne compte pas (phase 4, PR 4.5a). Instantané impossible : erreur
pub fn sessions_du_programme(chemin: &str) -> Result<Vec<u32>, String> {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let nom = std::path::Path::new(chemin).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut sessions = Vec::new();
    for (pid, info) in processus_lu()? {
        if info.nom.to_lowercase() != nom || !chemin_processus(pid).eq_ignore_ascii_case(chemin) {
            continue;
        }
        let mut session = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut session) }.is_ok() && !sessions.contains(&session) {
            sessions.push(session);
        }
    }
    Ok(sessions)
}

/// Exécute `f` sous l'identité d'un utilisateur dont une session est ouverte (jeton de sa session), sur ce
/// fil seulement : Windows applique alors SES droits, pas ceux de SYSTEM. Erreur si aucune session de ce
/// compte n'est ouverte. Si le retour au jeton du service échoue, le service s'arrête plutôt que de
/// continuer sous une autre identité.
pub fn avec_jeton_de<T>(sid: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    use windows::Win32::Security::{GetTokenInformation, ImpersonateLoggedOnUser, RevertToSelf, TokenUser, TOKEN_USER};
    use windows::Win32::System::RemoteDesktop::{WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW};
    unsafe {
        let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut n = 0u32;
        WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut n).map_err(|e| format!("sessions : {e}"))?;
        // Audit de #100, S100-02 : from_raw_parts exige un pointeur non nul, même pour zéro élément
        let liste = if sessions.is_null() || n == 0 { Vec::new() } else { std::slice::from_raw_parts(sessions, n as usize).to_vec() };
        if !sessions.is_null() {
            WTSFreeMemory(sessions as *mut c_void);
        }
        for s in liste {
            let mut jeton = HANDLE::default();
            if WTSQueryUserToken(s.SessionId, &mut jeton).is_err() {
                continue;
            }
            let mut tampon = vec![0u64; 64];
            let mut taille = 0u32;
            let ok = GetTokenInformation(jeton, TokenUser, Some(tampon.as_mut_ptr() as *mut c_void), (tampon.len() * 8) as u32, &mut taille).is_ok();
            if !ok || sid_texte((*(tampon.as_ptr() as *const TOKEN_USER)).User.Sid) != sid {
                let _ = CloseHandle(jeton);
                continue;
            }
            let r = ImpersonateLoggedOnUser(jeton).map_err(|e| format!("emprunt de l'identité : {e}"));
            let _ = CloseHandle(jeton);
            r?;
            let valeur = f();
            retour_ou_arret(RevertToSelf().map_err(|e| e.to_string()), "restauration sous l'identité de l'utilisateur", arreter);
            return Ok(valeur);
        }
        Err("aucune session ouverte de ce compte".into())
    }
}

/// Un élément EXISTANT du chemin (fichier ou dossier parent) est-il un lien (jonction, lien symbolique) ?
/// Contrôle préalable seulement : la preuve reste le chemin final vérifié après ouverture
pub fn chemin_contient_lien(chemin: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    chemin.ancestors().any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 != 0))
}

/// Propriétés d'un paquet MSI lues dans sa table Property (lecture seule, rien n'est exécuté) :
/// (ProductVersion, UpgradeCode). À n'appeler qu'APRÈS la vérification de la signature du fichier.
pub fn proprietes_msi(chemin: &std::path::Path) -> Result<(String, String), String> {
    use windows::Win32::System::ApplicationInstallationAndServicing::{
        MsiCloseHandle, MsiDatabaseOpenViewW, MsiOpenDatabaseW, MsiRecordGetStringW, MsiViewExecute, MsiViewFetch, MSIDBOPEN_READONLY,
        MSIHANDLE,
    };
    let nom = large(&chemin.to_string_lossy());
    unsafe {
        let mut base = MSIHANDLE::default();
        let r = MsiOpenDatabaseW(PCWSTR(nom.as_ptr()), MSIDBOPEN_READONLY, &mut base);
        if r != 0 {
            return Err(format!("paquet MSI illisible (erreur {r})"));
        }
        let lire = |propriete: &str| -> Result<String, String> {
            let requete = large(&format!("SELECT `Value` FROM `Property` WHERE `Property`='{propriete}'"));
            let mut vue = MSIHANDLE::default();
            if MsiDatabaseOpenViewW(base, PCWSTR(requete.as_ptr()), &mut vue) != 0 {
                return Err(format!("{propriete} : requête refusée"));
            }
            let mut resultat = Err(format!("{propriete} absente du paquet"));
            if MsiViewExecute(vue, MSIHANDLE::default()) == 0 {
                let mut enr = MSIHANDLE::default();
                if MsiViewFetch(vue, &mut enr) == 0 {
                    let mut tampon = vec![0u16; 256];
                    let mut n = tampon.len() as u32;
                    if MsiRecordGetStringW(enr, 1, PWSTR(tampon.as_mut_ptr()), Some(&mut n)) == 0 {
                        resultat = Ok(String::from_utf16_lossy(&tampon[..n as usize]));
                    }
                    MsiCloseHandle(enr);
                }
            }
            MsiCloseHandle(vue);
            resultat
        };
        let r = lire("ProductVersion").and_then(|v| lire("UpgradeCode").map(|u| (v, u)));
        MsiCloseHandle(base);
        r
    }
}

/// Compte rendu d'une action du MSI dans %SystemRoot%\Temp, où un compte standard peut créer des fichiers : nom unique
/// (heure et PID), créé sans écraser et sans suivre de lien (`creer_verifie`). Un nom posé d'avance ou un lien n'est
/// jamais écrit par SYSTEM (relecture de #124, R2 ; audit, pré-création)
pub fn compte_rendu_systeme(prefixe: &str, texte: &str) -> Option<std::path::PathBuf> {
    use std::io::Write;
    let temp = std::path::PathBuf::from(dossier_systeme()).parent().unwrap_or(std::path::Path::new(r"C:\Windows")).join("Temp");
    let heure: String = crate::commun::maintenant().chars().filter(|c| c.is_ascii_digit()).collect();
    // Partie aléatoire : un compte standard ne peut pas poser d'avance tous les noms possibles (audit de #125, S125-01)
    let alea = || {
        use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
        let mut o = [0u8; 8];
        let _ = unsafe { BCryptGenRandom(BCRYPT_ALG_HANDLE::default(), &mut o, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        o.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    for essai in 0..5 {
        let p = temp.join(format!("{prefixe}-{heure}-{}-{}-{essai}.txt", std::process::id(), alea()));
        if let Ok(mut f) = creer_verifie(&p) {
            let _ = f.write_all(texte.as_bytes());
            return Some(p);
        }
    }
    None
}
