# deR4Tizer threat model

State as of 2026-11-23 (`main`, commit `6ad1858`; version 4.3 signed and published). The measures cited refer to the code and, when they are proven under
real conditions, to the CI scenarios (`docs/roadmap/capability-matrix.md`). The open findings of the audit by passes of
2026-11-23 (done by Claude: it is not an independent review) are flagged by their number (A-x-y), with the mention
"not fixed".

Intended user: the individual or the small organization is often a member of the Administrators group, with UAC set to simple
consent. For them, the barrier between a malicious program and a privileged command is deR4Tizer's
confirmation window: any program of their account can write a command file and start the elevated helper,
signed in the publisher's name. The confirmation tells the truth and its default button is "Cancel"; for a command that
weakens protection, it says first that the request may not come from the user and only arms "Continue"
after 2 s (A-1-2, fixed, list extended by S277-02; tested by `tests\test-confirmations.ps1`, to be tried in a VM). The helper only accepts its
own command file, judged on the text of the path before any disk access: no network path is opened with
the administrator's identity (A-1-1, fixed; same test). Any program of the account can also start the full
interface as administrator (behind the UAC prompt) with the arguments of its choice: under an administrator token, the test
data folder (`--dossier`) is never applied and the elevated interface reads the normal data folder; without
elevation, `--dossier` is only accepted on a fixed local disk, same criterion as A-1-1 (`Programme.DossierDemande`;
audit of #298, A298-3, fixed; tested by `tests\test-langue.ps1`, to be tried in a VM). The other arguments change neither
the folder read nor the rights (page displayed, hidden start, classic interface); an unknown or malformed argument is
ignored and opens the ordinary interface.
Known limit (audit of #296, S296-01, not fixed): the fonts of the confirmation window are chosen by their name ("Segoe UI",
"Segoe UI Semibold"); a font installed by the user under that name could be used by the elevated helper (already true for Segoe UI before T-16).

## Privilege boundaries

| Boundary | Privileged side | Exposed side | Measures | Proof |
|---|---|---|---|---|
| Service | `deR4TizerSvc.exe`, SYSTEM account | The whole rest of the computer | No kernel driver; `panic = "abort"` (an out-of-bounds index stops the service instead of corrupting it) and mini-fuzzing of the parsers. After a stop, Windows restarts the service without limit (5 s, recovery actions set by the MSI): a repeated panic would make gaps of a few seconds in monitoring; the audit of 2026-11-23 found no panic reachable by attacker data (directed reading, without fuzzing). The service runs at normal priority; its heavy and periodic threads go to background, the decoy 4663 thread and the command channel above normal (A-8-1, fixed, test `a8_1_priorites_des_fils`; effect on the suspension delay under load not measured, to be measured in a VM). Exposure diagnostic (U5c-1): read-only access to the firewall policy (INetFwPolicy2: active profiles, state, default inbound action), without writing; published texts capped (200 characters, without control characters). | `cargo test` (mini-fuzz, `structure_diagnostic_lecture_seule`) |
| Interface | Service | `deR4Tizer.exe`, without administrator rights | The interface reads the state (JSON files of the data folder, read-only); every action goes through the channel, so through an administrator (UAC). Since the switchover (B1), the WPF shell is the default interface; the elevated helper (`--commande-fichier`) exits before the mutex and never loads WPF (mode decided by a pure function, driver in a method that is never inlined). Second instance (B2): a session event (`Local\deR4Tizer.Interface.Montrer`) asks the interface already open to show itself; it carries no data, and a program of the session that signals it can only make the window appear (at most a few times per second); if it pre-creates it, whatever its rights or mode, the first instance does not listen to it and the second one goes silent again; the right to come to the foreground is granted only to the PID of the first instance (same name, same session, same executable), never to any process (audit of #158). First-run setup (U7a, U7b, U7c): three commands only, those of the Settings and Threats pages (learning, two level 3 automatic responses, notification test message with the settings read again on click and without secret; the service applies these settings before sending the test, hence the re-reading on click and the confirmation as administrator, also from the Settings page: audit of #154, S154-01), through the channel and so confirmed; an interface already elevated has them confirmed by Canal, like any "config" or "apprentissage" command since the audit of #152 (S152-02: before, the Settings, Threats and Detection pages of an elevated interface sent them in one click), and like lifting a block, the syslog and API settings, the notifications, the update, authorizing a reader account (audit of #153, S153-01) and the lasting exception "No longer alert for this behaviour" (S153-02); only file written by the interface, a per-user marker in `%LOCALAPPDATA%\deR4Tizer` that means "already offered": a program of the account that deletes or creates it can only offer the helper again or silence it, never change a setting. An interface started as administrator never writes this marker, in a folder that the non-elevated programs of the account control (junction, link: audit of #151, S151-01), and does not consult it either: neither its path nor its existence is requested under an administrator token, because `%LOCALAPPDATA%` is redirected through HKCU without elevation and the existence test would go to a path chosen by the account (review of #304, A304-2; pure decision `RepereVu`, `tests/test-langue.ps1`), including when the "First-run setup" page opens (S307-01); `derniere-alerte-lue.txt` (same folder) is no longer written either by an elevated interface, nor read, nor its path computed: the last alert read stays in memory there (audit of #307). More broadly, under an administrator token, no call of the interface requests `%LOCALAPPDATA%` in a way that queries the folder (`GetFolderPath` without `DoNotVerify` checks its existence): the path of `langue.txt` is computed only outside administrator and outside the helper, and the expected folder of the elevated helper's command files is computed with `DoNotVerify` (audit of #307; structural test in `tests/test-langue.ps1`). | 3a (standard account refused) |
| Command channel `\\.\pipe\deR4Tizer` | Service | Local processes | Reserved to SYSTEM and administrators; first instance created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, one instance always open; the interface and the update script check that the pipe server is the service process. Phase 1: bounded rate, authorization per command and validation of each field before any execution; names written to the hosts file validated (no more line injection). Hardening (channel review): remote clients refused by the pipe (`PIPE_REJECT_REMOTE_CLIENTS`); client identified on the token of the connection, after reading the command (`ImpersonateNamedPipeClient`, immediate return to the service's identity, stop if that return fails), and no longer on the PID of its process, which another process could take over; clients of the service at Identification level (the service reads their token, never acts with it); client at Anonymous level: "other"; answer written within 5 s at most, a client that never reads it no longer blocks the channel (IPC-04); reading of the answer bounded on the interface side (120 s). Remote connection (IPC-03): not yet tried from another machine. Availability (A-8-2, not fixed): the pipe name is fixed; a standard account that takes it during a restart of the service (update, upgrade, crash) cuts all commands and makes the update health check fail, and so revert to the previous version, as long as it holds it (critical alert with its PID). Creation of a pipe instance reserved to SYSTEM (audit of 2026-11-23, A-1-4, fixed, tested in the lab, to be tried in a VM): administrators now only have read and write data access (`0x12008B` = FILE_GENERIC_READ | FILE_WRITE_DATA, instead of GRGW, whose GENERIC_WRITE included FILE_CREATE_PIPE_INSTANCE, 0x4); the pipe belongs to SYSTEM (`O:SY`) and an OWNER RIGHTS entry (`OW`, same rights) removes the owner's implicit WRITE_DAC (review of #295, S295-01: before, the owner was Administrators, default owner of the SYSTEM token, and an elevated administrator could rewrite the DACL then create an instance); what is guaranteed: without an enabled privilege, no account other than SYSTEM can create an instance, nor change the DACL or the owner of the pipe; an administrator who enables a privilege (restore, debugging of SYSTEM) remains master of the computer; the interface and the scripts request only these rights (a client that requests GENERIC_WRITE, "InOut" direction, is refused); the server check by the interface and by the update script remains. | 3a (anonymous refused, IPC-04, 8 simultaneous clients); `lot2_canal_code_de_production_sur_un_vrai_tube`, `phase1_client_du_tube_identifie_sur_son_jeton`, `canal_reponse_bornee_client_qui_ne_lit_pas`, `audit_a14_tube_sans_creation_d_instance_hors_systeme`, `audit_a14_tube_reel_instance_refusee_client_minimal_servi`; 3a to come (owner SYSTEM, WRITE_DAC and instance refused to an administrator, A-1-4, S295-01) |
| Export API (HTTP) | Service | Local network (if enabled) or 127.0.0.1 | Disabled by default; read-only; token (`api-jeton.txt`, SYSTEM and administrators); on the network, allowed addresses mandatory (exact IPv4 or /8 to /32, validated before going into the firewall rule) and firewall rule (Domain and Private profiles, Public blocked); request read within 10 s at most. Slots (audit of 2026-11-23, A-1-3, fixed, tested in the lab, to be tried in a VM): 16 connections in all; API open on the network, the computer's own connections (loopback, or the computer to its own network address: review of #295, S295-02) only have 4 of them: a program of the computer that goes this way can no longer take those of the SIEM; limit: a connection from the computer to another of its addresses (computer with several adapters, chosen source address) is not recognized; a refusal for lack of a slot is reported in the log and to the SIEM (source "api", type "connexions-refusees", level Alerte), once per 10 minutes. When listening locally only, all clients, SIEM included, come from the loopback: no quota separates them, and a local process, even of a standard account, that keeps reopening 16 silent connections makes the export unavailable (reported, without leak or elevation). **In clear text** (HTTP): on the network, token and data travel in clear text (residual risk, like syslog). | 3a (witness port); `api_adresses_autorisees`, `audit_a13_api_places_boucle_locale_et_signal`, `audit_a13_api_saturation_boucle_locale` |
| Interactive installation (U8a) | Installer (SYSTEM for deferred actions) | Session of the user who installs | No action of the MSI user interface starts a program: the last page displays a text (property assignments, type 51), without a "Launch" box; the interface is started by the restart task, without elevation. Started from the installer, it could have run elevated and kept the session mutex. | `tests/test-msi.ps1` (sources and package); 3a (interface coming from the task, non-elevated token) |
| Automatic update | Service (installs an MSI as SYSTEM) | Publication server (GitHub), network | Strict manifest; SHA-256 hash; Authenticode signature with revocation; public key of the signer compared with the keys pinned in the binary; version read from the signed package; working folder reserved to SYSTEM; rollback through the MSI of the installed version, itself verified as well. Automatic installation disabled by default. Manifest older than the installed version (updates frozen by a replaced manifest) reported, never again "up to date", and check failing for 24 h or more stated on the Health page (audit of 2026-11-23, A-3-2, T-12). | `lot2_*`; `audit_a32_*`, `audit_t12_*`; A-3-4 scenarios of the `integration-maj` job (older manifest, second pinned key, expired timestamped certificate); 3c in Windows Sandbox only (never in CI) |
| Data folder `C:\ProgramData\deR4Tizer` | Service | Local accounts | Created with its rights by the service only (the MSI no longer has a component for it: it neither creates it nor sets an owner or rights on an existing folder); proof of creation outside the folder: volume and FILE_ID in `HKLM\SOFTWARE\deR4Tizer`, key written by SYSTEM and administrators only (owner and DACL checked at each read); at startup the root is kept only if its identity, owner and rights, read on one handle before anything is set, match; otherwise a new protected folder is created under another name, the old one renamed `deR4Tizer.ecarte-*` and the new one put in its place by handle, never replacing anything (path reappeared in between: nothing adopted, at most five attempts in a row, each redoing the whole examination, then failure and a later attempt); the identity is read again at each hourly setting of the rights and by the MSI actions run as SYSTEM. Upgrade from a version without this proof: copy file by file into the new folder (each element read by one handle: trusted owner, no write right for another account, one hard link, no reparse point, own rights kept for secrets, token and quarantine, read access of other accounts given back only once the folder is in place; rights are read first, with the backup privilege if needed, the content is then reopened by handle without it; an unreadable element is left and named, an element held open without sharing stops the copy), only if the rights of the old root, before anything is set, were already as expected and a previous version had finished taking it over (marker or `etat.json` unreadable or malformed: new attempt, nothing decided). Rights, identity or attributes of the root that cannot be read: new attempt, never a replacement. A copy in progress is noted in the key and never put in place, a finished one is put in place at a later start only if the root is absent and the old one was set aside by the service. Limits: content already read or changed in a root taken over before the upgrade stays so; a program that keeps a file open in the old folder delays the takeover, and so monitoring (local denial of service, stated in the event log); the copy relies on owner, rights and links, it does not know who wrote the content; the takeover has no overall deadline, so another program can delay monitoring (stated after 60 seconds by a watch thread that does not touch the folder, and the service can then be stopped; the root stays untrusted until the takeover ends; `donnees_j02_*`, run once in a VM, green); during an automatic update from 4.4 it may exceed the time the update script waits (rollback to 4.4, not measured; manual MSI advised); a root recognised but whose rights changed is set aside without copying; a folder whose FILE_ID changed (file-by-file restore, move) is set aside too, and copied as for an upgrade only if its rights, read on the handle before anything is set, are as expected and a previous run had finished taking it over (review of the 4.5, R-1: a standard account cannot give a folder it creates a SYSTEM or Administrators owner without the restore privilege, so a folder created by a standard account is set aside without copying as long as its rights stay its own; an administrator, or a restore tool that rewrites owner and rights (for example `robocopy /COPYALL /B` into a folder already there), makes it conforming, and the service does not know who wrote the content (S-R1-1, not tried); 4.4 and earlier made a folder created beforehand conforming themselves, so content tampered with before the upgrade stays, also after a return to 4.4 or earlier and a new upgrade (S-R1-2); a malformed `etat.json` or marker owned by SYSTEM or administrators in such a folder makes the takeover retry without end, monitoring not started, to be fixed by hand (S-R1-3); unit tests, not tried in a VM); an in-place reinstall of Windows (same build number, older revision (repair install)) kept the FILE_ID in a VM, an upgrade to another build and a disk migration were not tried; the switch from the old folder to the new one is not atomic, so upgrading to 4.5 by hand is recommended, automatic installation turned off (README, limits); if the folder set aside held a baseline backup that was not copied, `RacineEcartee` (key above, written before the rename, first one kept) makes applying and reverting the baseline refuse while no backup is present, until an administrator removes the value (`desinstaller.ps1` without `-GarderDonnees` deletes the whole key); the old backup is never read, and nothing is opened in a folder set aside whose owner is not trusted; uninstall: the cleanup step (`--nettoyer`) reads and deletes in the data folder only when the root is proven or accepted as below and held until its end, never through a link, each deletion by a checked handle (final path, owner, one hard link), otherwise it says so in its report and still does what does not depend on the folder; a root that changes between the checks of the deletion stops it (`n01_*`, `k01_*`, `n02_*`, unit tests run once in a VM, green); uninstall without proof of creation: baseline not reverted and nothing deleted, unless the root, held open for the whole action, has exactly the owner and permissions that 4.4 leaves; a refused, incomplete or interrupted revert also refuses the deletion (`donnees_s05_*`, `donnees_j01_*`, `donnees_j03_*`, `donnees_j06_*`, `donnees_i01_*`, run once in a VM, green); an element left behind counts as absent in the new folder (default values, neither SAN-014 nor SAN-013); a `deR4Tizer.neuf-*` folder (SYSTEM and administrators only) can stay untracked after some failures; the read access given back once the folder is in place is lost if the computer stops in between (for `chronologies`, set again once the list of accounts is read); a file held open during an automatic update can make it be rolled back; while the service waits for the root, an isolation with a duration is not lifted; reports and events are deduplicated on their text, which can vary from one attempt to the next; the old folder is kept (disk space, secrets) until an administrator deletes it. Unit tests `donnees_*` (run in a VM, green) and 3a, run once in a VM with an unsigned build (folder created beforehand, upgrade from 4.1.0 and from the signed 4.4, repair, junction held at startup, uninstallation with and without proof of creation, root replaced by a junction at uninstallation). Owner and rights imposed and verified at startup; elements of another owner set aside, never read; fail-closed (configuration and secrets ignored). When protection fails, a critical alert stays local: the reporting secrets are ignored, the provider is not notified. Audit of 2026-11-23, batch A: **C-1** (junction at the root set and held open by a standard account; v4.3 test in a VM: 42 elements written by the service into the folder of that account, rights set on the junction itself): the root is now only handled through a handle opened without following links, final path verified, owner and rights set then read back on that handle; as long as it is not, a single decision (`commun::racine_sure`) forbids any write below it, log included (lines in the Windows event log, source `deR4Tizer` not registered), the failure is also stated in `%SystemRoot%\Temp`, monitoring does not start and the service retries (every 2 s for a minute, then every minute); the MSI refuses a data folder that is a reparse point (read-only JScript action, fail-closed condition); uninstallation keeps the root protected (window "junction set between uninstallation and reinstallation" closed), empty or with only the non-empty quarantine: copies, index and marker kept if they belong to SYSTEM or the administrators (never taking ownership), with a single hard link, DACL reserved to SYSTEM and the administrators set and read back by handle, otherwise all deleted with the rest (audit of 2026-11-23, A-4-3; malicious content stays on the disk, unreadable for standard accounts, encoded and never executable as is, except a copy from before 4.3 never migrated, in clear, which the report flags). It also removes the read audit set in the profiles (A-6-4): by handle, only the entries identical to ours (an identical entry set by a third party goes with them, declared limit). Limit: as long as the junction is held, the service does not monitor and the interface does not reach it (local denial of service, visible in the event log). **C-2** (trust in the owner alone): a pre-existing folder is never adopted (proof of creation above); the marker `prise-en-charge.json` no longer proves anything, is sorted like the rest (kept only as an ordinary trusted file with one hard link) and written after sorting; file with several hard links discarded at sorting and refused at reading. **C-3** (unreadable taken for absent): a file that is present but not loaded is no longer rewritten; configuration not loaded: SAN-014, Health page. Two files had stayed out of it (audit of 2026-11-29; unit tests `d3_*` and `d8_*`; first version run and tried once in a VM with an unsigned build, locks set by an administrator; malformed list, refused history, set-aside finding and incident tracking added since: unit tests run in a VM on this batch alone, and once, green, on the integrated tree, not tried in a VM with an installed service). **D-3**: `alertes.json` held open by a reader account while the service starts is no longer replaced by the first new alert; it is read again before the first write and taken back, or set aside (`alertes-non-lu-…`) if it still cannot be read in full, and nothing is written in its place until then (the incident tracking is still written). A write that did not succeed is tried again every 30 seconds and at the service stop. The same holds for an `alertes.json` refused by the owner and link checks (before, overwritten), and for `suivi-incidents.json` held at start (read again and completed, never overwritten; malformed, or still refused when read again: set aside; an incident timeline is deleted only for an incident removed from the tracking by this run of the service, before, all those absent from the tracking were). Limit: a history set aside is not loaded back (SAN-013 says so, with the name of the file), and a reader account that keeps the file held without sharing deletion, at start or later, keeps new alerts in memory only (1000 at most, not shown in the interface, lost if the file is still held when the service stops). **D-8**: `lecteurs.json` read but malformed: no reader at all on the root and on `chronologies`, file never repaired, SAN-014 (critical) and Windows event log; concluded after a second read, and a new finding only after the list was loaded or absent (a held file does not start a new episode). `lecteurs.json` present but not read (held, owner refused) is no longer taken for an empty list: nothing is rewritten, no right is set, the root is read back through its handle, `autoriserLecteur` is refused (as it is when the list cannot be saved: no right is set), a new attempt is made every minute. Limits: a removed account that holds the file keeps reading until the next service start; at a service start the rights of the root, and those of `chronologies` when the list is not loaded (effect on the files already in it: one trial in a VM with one file; only the permissions of the folder are read back, a partial propagation is not redone), are reset to SYSTEM and the administrators, so an account that holds the file at that moment deprives every reader account of the data folder and of the timelines until it releases it (local denial of service, stated in the log); while the list is not loaded, the hourly check only requires that the root is still the one taken at the service start (same volume and FILE_ID, `donnees_s04_racine_relue_est_celle_prise_au_demarrage`, and once, green, on the integrated tree) and that nobody but SYSTEM and the administrators can write, so it can lift a protection failure without setting the rights again (an extra read access set by an administrator stays). **C-8** (check then read through two accesses): owner, links and content read through a single handle, absent file never read. Name of the discarded folder unpredictable. Direct writes (audit of #287, S287-01): all go through the same guard (`commun::garde_racine`: `ecrire_fichier`, `creer_dossiers`, `creer_dossier`, `ouvrir_pour_ecrire`, and in `natif` the protected creation of files, copies and folders), including those of the MSI actions (copies of the hosts file by `--nettoyer`, backup of the baseline GPO); only the hosts file and the local GPO, outside the folder, are written directly (structure test `lot_a_ecritures_directes_par_la_garde`). S287-02 (rights of the Donnees component set on a junction between the MSI launch condition and its CreateFolders action) no longer applies: the component is gone. Tested in the lab (`lot_a_*`) and by the "C-1" scenario of `installation.ps1`, run once in a VM with an unsigned build. | 3a |
| SYSTEM file operations on user paths (quarantine, restore) | Service | User who owns the path | Opening by handle without following links, final path verified; restore under the user's identity, never as SYSTEM at the original location; fallback into the service's folder. Audit of 2026-11-14: name of the copy read from `quarantaine.json` limited to a simple name (B3: otherwise a rewritten entry made SYSTEM delete any file on resumption); address of the update manifest revalidated at each check and passed to curl through `--url` (B2); when the folder protection fails, the commands that rewrite `config.json` are refused (B8). | 3b; `audit_b3_reprise_entree_forgee_ne_supprime_rien`, `audit_b3_nom_de_copie_simple`, `audit_b2_b8_cablage` |
| Network capture | Service (raw socket) | Any packet received by the computer | Parsers bounded and tested (mini-fuzz); "deR4Tizer capture" rule required (all inbound traffic to the service); the service listens on no port, except the optional API. | `cargo test` (mini-fuzz) |
| Alert reporting | Service | ntfy, Teams, SMTP server | Secrets reserved to administrators, kept in the service's memory between two sends (file removed: ntfy and Teams cut at the next round, an SMTP server without an account stays reachable; edited by hand: not adopted before the next setting or restart); sends through Windows `curl.exe` (HTTPS, SMTP with TLS). | `notifications_*` |
| Syslog export | Service | Network | **In clear text** (UDP or TCP, without TLS). | none |

### Local DNS resolver (phase 7: PR 7.3, connected to the adapters by 7.4)

In the code (`dns_local.rs`), mechanism M2 of the design file (D7-1: recommendation applied;
put into service on the adapters with the maintainer's explicit agreement for 7.4 (2026-11-12)). In 7.3, it only listened during a **10-minute trial** started by an administrator (command
`filtrageEssai`); no adapter is set to it. It is the service's first network listener apart from the optional
API, and the first parser of untrusted DNS queries and answers running as SYSTEM (with `panic = "abort"`).
State of the requirements written before the code (audit of #157, S157-01; phase 7 design file, section 6):
- listening on `127.0.0.1` and `::1` only, never on a network adapter, and double check of the client address:
  **met** (proof: `Get-NetUDPEndpoint` and `Get-NetTCPConnection` in the 3a case);
- exclusive binding (`SO_EXCLUSIVEADDRUSE`) of the four listeners: **met** (audit of #161, S161-02; proof: a second
  socket cannot bind to port 53 of the loopback during the trial, 3a case);
- bounded queries and answers (one question, bounded sizes, answers to blocked names built, never copied
  beyond the question), with no possible panic: **met** (`dns_requete_bornee`, `dns_torturer`);
- bounded rate: 16 queries in progress including 4 TCP connections, 4 s in all for a TCP connection to send its query
  (S161-01), and 4 s in all for a TCP exchange with the upstream: an upstream that drips one byte at a time no longer holds a
  slot (audit of 2026-11-23, C-6; `dns_relais_tcp_echeance_totale`). **Departure**: no queue of 256; beyond the bound, the query is ignored and the client retries. No
  resolution for another host;
- upstream answers accepted only if the upstream, the identifier and the question match, random identifier and source
  port (port drawn from the dynamic range): **met** (`dns_reponse_amont_mal_assortie_ignoree`,
  `dns_port_source_dynamique`); random generator failing: nothing is relayed, never null values (audit of
  2026-11-23, C-10; `dns_alea_echec_ferme`);
- **prerequisites for activation (7.4)**, from the same audit, **met** by `filtrage_cartes.rs` and the monitor (test
  `activation_ordre_des_operations`, 3a case "Filtrage activé (7.4)"):
  - never an adapter set without the exclusive binding: the resolver starts and answers the check before the setting;
  - adapters restored before releasing the port: turning off (an adapter not restored keeps the resolver and its port),
    stopping the service, uninstalling (`--nettoyer`); upstream silence: adapters restored, port kept, switched back by
    a probe every 5 minutes; setting failing at activation and restore failing as well: port kept (simple
    relay) and restore pending as long as an adapter points to the loopback (audit of 2026-11-23, B-3-01;
    `activation_remise_ratee_garde_le_port`); an unreadable registry counts as "still on the loopback" and is
    never a verified restore; unreadable origin: nothing is saved or set (audit of #281, S281-02;
    `activation_registre_illisible_sur_la_boucle`);
  - only physical Ethernet and Wi-Fi adapters are set: HardwareInterface and ConnectorPresent flags read
    from Windows (`GetIfEntry2`), never the name; reading impossible: adapter treated as virtual; `fec0::/10`
    and link-local servers excluded from the upstreams and the fallback (audit of 2026-11-23, T-9 and T-10;
    `activation_cartes_virtuelles_ecartees`, `activation_amonts_sans_site_local`). Limit: Hyper-V host with an
    external switch, no adapter can be set;
  - check at startup: the port is taken before any restore or any setting; adapters set only if the
    resolver answers; otherwise restored while holding the port, and switched back by the probe; port released only when
    no adapter points to the loopback any more (audit of #164, S164-01).

  **Remaining risk**: if the service is killed (crash, forced stop), the port is released while the adapters still point
  to `127.0.0.1`, until the restart by the service manager (5 s) and the startup check. In that
  interval, a local program that took port 53 would answer the computer's resolutions. Same risk if, at a
  normal stop, restoring the adapters fails twice: a fallback then removes at least `127.0.0.1` and `::1` (original
  servers as static), but if it also fails, the port is released with the adapter on the loopback (S164-02).
  Written down, not closed; since PR 7.5a, this case at startup raises the critical alert DNS-003 with the PID of the program
  that holds the port;
- **suspension of filtering** (audit of 2026-11-23, C-7): upstream silence (adapters restored, filtering suspended
  for the whole computer) is no longer declared on client queries alone, which a program of the computer chooses (for
  example names whose server never answers): it takes 30 s without an answer AND the failure of the service's probe (a
  name from the protection list, sent to the upstreams). **Remaining risk**: an attacker who cuts the upstream on the network
  still suspends filtering (intended fail-open, the computer's DNS stays served); a program that occupies the
  16 slots of the resolver delays the answers without suspending filtering (`dns_silence_confirme_par_la_sonde`). A
  standard account that occupies the UDP ports of the dynamic range no longer gets silence declared: a relay that is impossible
  from the computer is counted and logged separately, and the relay falls back to a port chosen by Windows after 8 ports
  drawn (audit of #281, S281-01; `dns_echec_local_pas_un_silence`);
- **domain lists** (audit of 2026-11-23, C-4, C-11, C-12): a copy of more than 500,000 entries is never
  kept; the size-difference safeguard no longer locks a list behind an inflated copy (refusal lifted after 3
  downloads that agree within 10%, count in memory, forgotten when the service restarts; such a replacement
  is published in `filtrage-etat.json`, `Remplacement` field of the list); a file of more than
  32 MB is refused before reading; a name with an invalid label is judged like its longest valid parent.
  A compromised source can still replace a list with another of similar size (no signature of the lists);
- **third-party resolver** (PR 7.6): with Quad9 chosen, every DNS query of the computer that is not blocked is sent to it (in
  clear text: no encrypted DNS, 7.7 not done), local names and reverse queries for private addresses included; never by
  default, stated in the confirmation and on the page. The confirmation advises keeping the network's resolver on a
  company network, and says that at a captive portal the relay through the network's DNS comes after up to 30 s then
  up to 5 minutes without filtering (review of #167, R6);
- **browsing data** (PR 7.5a): only the last 50 **blocked** names are kept, 24 h, in
  `filtrage-etat.json` (protected folder); no relayed name is recorded; none of this goes into `etat.json` or into
  the API;
- what a local standard account can do with it: target the parser with forged packets, saturate the resolver (local denial
  of service that it can already cause otherwise), bypass filtering (possible: it is not a barrier;
  changing the DNS of the adapters requires being an administrator, and DNS-002 reports it). DNS-002 does not report
  the change that filtering itself makes or undoes: it is recognised by comparison with the original state that
  filtering recorded (`filtrage-origine.json`, protected folder), family by family, never by a general allowance of
  the loopback. What is not reported: a program that sets, while filtering is active (or within one inventory after
  it is turned off), exactly the value that filtering sets (`127.0.0.1` then the recorded original servers, `::1`
  then the recorded original IPv6 servers; `127.0.0.1` alone when the recorded state has no usable IPv4 server), or,
  from the loopback, exactly the recorded original servers. Anything else still raises DNS-002, including a foreign
  server on a family that was automatic at origin.

## Attackers considered

### Local standard account
Wants to read the monitoring data (command lines, sessions, traffic), modify the configuration or the
lists to blind the service, hijack a SYSTEM operation (link, junction, pre-created file), or pass itself off
as the service on the channel.

- Phase 4 (PR 4.2): it can neither close nor modify an incident (`incident` command reserved to administrators,
  author read from the client's token). It can trigger alerts on many entities to saturate tracking
  (500 incidents not closed): only closed ones are removed, the surplus is counted (SAN-012, PR 4.4) and stays in
  `alertes.json`.
- Measures: data folder protected and verified, fail-closed; channel reserved to administrators; file operations
  by handle; restore under the user's identity; PowerShell started by its absolute path (a
  bare name was searched in the machine PATH); service log without control characters (fake lines).
- Proven in CI (3a, 3b) before the proof of creation, scenarios adapted since and to be proven again: writing, creating and commands refused everywhere; pre-created folder, files with an empty
  DACL, file held open, configuration booby-trapped during an upgrade: discarded, never loaded; junctions:
  refused, canaries intact.
- Residual risks: a file set aside in `ecartes`, or left in a `deR4Tizer.ecarte-*` folder, stays modifiable by its author (never read); the
  scenario with a standard account signed in at the console is not run (VM); the
  check-create race of the restore is not reproduced.
- Published command lines (ATT&CK coverage, batch 1): since reading 4688 events, the process chains of
  `etat.json` can show the first 300 characters of the command line of processes of other accounts, SYSTEM
  included, to reader accounts (which the WMI trace already allowed for a process still alive). A secret passed
  as an argument (password on the command line) can appear there; the number of nodes of a chain was not bounded
  (audit of #244): since T-20 (step 1, lab-tested), 300 processes at most per published chain, the rest counted
  (`NoeudsTronques`). T-20 also publishes, for the same chains, the reason of each signal (same masked text as
  `Raisons`, 90 characters), creation and end times, the parent PID and the entity of the chain (head path, which can
  contain the account folder, as already in the CHA-001 alerts); nothing that the tree did not already hold, no new
  collection (`docs/detection/modele-evenement.md`). Size: the `Chaines` part of `etat.json` is kept under a 3 MiB
  budget, signals then processes of the chains with the lowest score removed first, `ChainesTronquees` set (audit of
  #323, S323-01: before, a built worst case reached 547 MB, read whole by the API); `Raisons` and `Chemin` of the
  published chains are cut at 1,000 and 1,024 characters. Feedback on detection (audit of #323, S323-02): `Lien` and
  `Signaux` tell reader accounts, and so any program running under the console account, what the detection sees:
  why a chain was cut at its head (`pid-reutilise`, `parent-termine`, `parent-service`...) and which rule codes fired
  on which process. This helps an attacker tune an evasion (check which command line stops raising a code; since
  D-13, on main after v4.4, unit tests green in the build VM, a reused parent PID no longer cuts the chain of a child already
  followed, within one hour after the parent was last seen and 4,096 previous holders; beyond, or when an ended process has
  no followed child, its signals are still lost); it opens no new evasion, since the rule itself is public in the repository and
  unchanged. Same category as the published blind spots (collections), accepted on the same basis. The SIEM also keeps 400 characters of the command line of each process creation (4688),
  all accounts, 30 days, readable by reader accounts, and the syslog export or the API transmits them. Since the audit
  of 2026-11-23 (A-6-1, fixed in the lab), recognized secrets are masked (`***`) before any storage or publication:
  SIEM, alerts (alertes.json, exports, notifications), chains and connections of `etat.json`, autostart commands of
  `demarrage.json` (review of #324, A324-6: they were kept unmasked; detection reads the unmasked command, kept in
  memory only; a reference written unmasked by an earlier version is masked as soon as it is read, so it is never
  written back unmasked, even while the task scan is incomplete, review of #328, S328-03), the target of each
  autostart entry (`Cible` of `demarrage.json`, `chemin` and `processus` of PER-001/PER-002 alerts: published masked,
  the unmasked target kept in memory for the signature and the remarks; a command that does not start with a drive or
  network path (or with an unresolved `%variable%`, review of #328, E3) no longer has its target extended across
  blanks to a later file name, review of #328, S328-01), the error output of the tools the service runs (curl of notifications, update and list downloads, schtasks
  of the relaunch, PowerShell of the blocking cleanup, gpupdate: A324-3, masked before being cut, test
  `sortie_d_outil_masquee_puis_coupee`); detection analyzes the whole line beforehand. The DPI keeps in `dpi.json` the
  path of each cleartext HTTP request without its query string, which is never stored, masked then cut at 200
  characters, the whole target being masked before the cut at `?` (A324-5, A324-2, review of #328, S328-04, test
  `dpi_chemin_sans_requete_masque_puis_coupe`). Autostart changes inside a masked zone (review of #328, D2 and
  S328-02, S328-07, A324-8): `demarrage.json` keeps, for each entry, a keyed fingerprint (`Empreinte`,
  `v2-` followed by HMAC-SHA256 of the exact location of the entry, a 0x00 byte and the whole unmasked command)
  instead of a plain hash. The location is the precise source, never the displayed name: hive and SID, key path and
  value name for the registry (32-bit view marked), task path and action number, file path of a Startup folder item,
  WMI consumer class and name. The same command placed elsewhere therefore gives another fingerprint: a reader account
  that adds its own Run values with guessed commands cannot compare fingerprints to guess the secret of an entry of
  another account (online chosen-text oracle, review of #328, S328-07). The key is 32 random bytes created by the
  service in `cle-empreintes.txt` in the data folder, owned by SYSTEM, protected DACL with entries for SYSTEM and
  Administrators only (like the API token and the notification secrets; administrators already control the
  computer), so reader accounts cannot read it and the file cannot serve as an offline dictionary oracle; the hourly
  reset of the data folder rights keeps it as it is. PER-002 compares the fingerprints, so a change inside a masked
  value (a secret, or a PowerShell subexpression such as `-Token "$(…)"`) is raised, also after a restart of the
  service. The marker of a scheduled task command longer than 4,096 characters changed from `[tronquée, sha256 …]`
  (plain SHA-256 of the unmasked command, an offline oracle) to `[tronquée, hmac-sha256 v2-…]` (the same keyed
  fingerprint as the entry); such a command is compared by its fingerprint only. Update: entries written before this
  version have no fingerprint, or one without location (`v2-` missing); it is recorded silently once at the first
  reading (no wave of alerts). A key that is missing, malformed or whose rights changed is replaced, and the
  fingerprints read are then recorded again silently (a change made between the last reading and that restart is not
  raised); if the key cannot be written it is kept in memory, and if the Windows random generator fails no fingerprint
  is kept (comparison of the masked texts). The state of the key is shown in the health of the Persistance collection
  (review of #328, E1): new key (created or replaced) in its detail; key kept in memory or missing: collection
  partial. An autostart entry whose masked zone contains execution syntax of cmd or PowerShell (`&`, `|`, `<`, `>`,
  `^`, `%`, `!`, `;`, backtick, parentheses, line break) gets the remark "valeur masquée contenant une syntaxe
  d'exécution (cmd ou PowerShell)": the published text may hide a command that runs (`set A_TOKEN='x & other.exe'`,
  the single quote protects nothing for cmd; `-Token "$(Start-Process …)"`, review of #328, S328-08). A set of
  characters rather than "anything but a plain token": an ordinary password (letters, digits, `-_.:/+=~@#*`) raises
  nothing; a password that contains one of these characters (`--password "a&b"`, a URL-encoded `%40`) gets the remark,
  an accepted false positive. One-time noise after the update (review of #328, E2): entries whose command starts with
  `cmd`, `powershell`, `wscript` or `mshta` without a path now resolve to that interpreter and carry the remark "lancé
  via …", and entries with a masked zone as above carry the new remark; each such entry that had no remark before
  raises one PER-002 "DEVENU SUSPECT" alert at the second reading after the update. Masking is applied to the whole text before any cut (pre-review of #323): a line cut first
  (PRC alert line at 300 characters, tree copy of a 4688 at 1,024, process cache at 8,192, scheduled task command at
  4,096, response event fields at 300, "downloaded from" address of a file's Mark of the Web at 120, also published
  as the `Origine` of connections in `etat.json`) could lose the `@` of an address cut before it, and its password was
  then published; every cut now only removes text that is already masked, and a cut cannot rebuild a secret (tests
  `alerte_processus_masque_avant_de_couper`, `copies_bornees_4688_masquees_avant_de_couper`,
  `chaines_ligne_masquee_avant_de_couper`, `commande_tache_masquee_avant_de_couper`,
  `evenement_reponse_masque_avant_de_couper`, `origine_internet_masquee_avant_de_couper`). Detection keeps reading the
  unmasked text (COR-R5 and COR-R10 too since the audit of #337, S337-02: the text of an installed service is kept in
  memory for them, never written nor published, test `cor_r5_lit_le_texte_d_origine`; the service name itself, shown as
  the program of the event and in the entity of the incident, is not masked; the other correlations still read the masked
  text: words hidden by a mask can bring two detections to the same COR-R6 key): a scheduled task longer than 4,096 characters is published masked, but its remarks and target are
  computed on the same command bounded and unmasked, never written (review of #324, test
  `tache_longue_detection_sur_commande_non_masquee`). Each 4688 line is masked once, and masking costs linear time
  (a 32,768-character line built to slow it down is masked in a few milliseconds, test
  `masquer_secrets_cout_lineaire`; a line that names all the tools with a secret cost 17 to 24 times more, measured by
  the audit of 2026-11-29 outside the service, D-23: on main after v4.4 the common tables are read once per word, cost guard by counter
  added, green in the build VM on 2026-11-30, time not measured). Alerts and response events written before this version keep the pieces of a
  secret cut before its `@` until they leave the history. Masking follows known patterns: for any tool (`net use`, `net user`, `/pass:`,
  `/password:`, `--password`, `-Password`, `-Credential`, `ConvertTo-SecureString`, `PGPASSWORD=` and similar
  variables, `compte:motdepasse@` in an address; since the review of #324, A324-1: the value of an `Authorization:`
  header after its scheme, and since D-6 (audit of 2026-11-29: an unlisted scheme was masked and the secret after it
  kept) its whole value up to the closing quote when the header or its value is in a quote closed on the line, escaped
  quotes included (a listed scheme, `$variable` and what follows `$(` are kept), or the word after an unlisted scheme
  outside quotes; since D-20, values with blanks (name or value in a closed quote, connection string `;Password=a b;`).
  The zones of the patterns before D-6 are still masked, the new ones are only added, and what word masking finds with
  and without them is united, so that a masked tool name does not uncover what follows (tests
  `audit_d_6_autorisation_masquee`, `audit_d_20_valeurs_a_blancs_masquees`, `masquage_d_6_jamais_moins_qu_avant`,
  `masquage_d_6_commande_qui_suit_lisible`, `masquage_d_6_cout_lineaire`), `-Token`, `--token`, `--api-key`, `-AccessToken`, `-NuGetApiKey`, the `token=`,
  `access_token=`, `api_key=`, `apikey=`, `client_secret=`, `password=` and `sig=` parameters, the `*_TOKEN=`,
  `*_SECRET=`, `*_API_KEY=`, `*_ACCESS_KEY=`, `*_PASSWORD=` variables and `https://token@host`, linear cost kept,
  tests `masquer_secrets_jetons_http`, `masquer_jetons_cout_lineaire`; a quote never closed stops at the end of its
  line: when it holds the value of a recognized secret form, that value is masked up to there, and in any case the
  text after the quote is read again as a command line, so the secret forms it contains are masked; an apostrophe
  inside a word (`O'Brien`, `d'Arc`) opens no quote, only a quote glued to `-p`, `-P` or `-u` does, A324-7, review of
  #328, D1, tests `masquer_secrets_guillemet_non_ferme`, `masquer_secrets_apostrophe_dans_un_mot`), and only for the tools that use them this way (`/p` and `/rp` of
  schtasks and of remote Windows tools, `-p` of mysql, psexec, sshpass, 7-Zip and RAR, `-pw` of the PuTTY tools, `-P`
  of sqlcmd, zip and unzip, `-pass` of openssl, `-u` of curl, `-U` of smbclient; list `OPTIONS_PAR_OUTIL`, review of
  #269: elsewhere `/p` is a flag and `-p` a port). A secret passed in another form, or to a tool absent from the
  list, stays readable by reader accounts (review of #328, S328-06, S328-05): custom headers such as `X-Api-Key:` or
  `X-Auth-Token:`, `Cookie:` values, presigned address parameters such as `X-Amz-Signature=`, `signature=` or
  `code=`, options such as `--secret`, `-Key` or `/token`, variables not ending in a listed suffix such as `GH_PAT=`, a
  request body, a bare positional value, and a secret carried by the path of an address (Teams webhook, ntfy topic)
  if a tool error ever quoted it (curl receives these addresses through its parameter file, not on its command line,
  and its usual errors give the host only; not checked on every curl version). Writings of the masked forms that stay
  readable too (review of #337):
  `$h["Authorization"] = …`, `.Add("Authorization", …)` or `=>`; an unquoted SigV4 or Digest header beyond its first
  parameter; an unquoted second word that starts with `(`, or that is the name of a tool masking needs; a header in
  a quote that is never closed (first word only) or that does not start right after its quote (first word, and the
  second one after an unlisted scheme); text after a doubled quote (`""`); a connection-string password that
  contains `&` or `|` (`;Password=P4s&S;`) or a quote, or named `;Pwd=`; the words after the first one in `cmd /c
  "set DB_PASSWORD=a b"`; `$env:X_TOKEN = 'y'` (blanks around `=`). Masking a text twice gives the same text in the
  tested cases, not for every mix of unbalanced quotes. Over-masking is accepted for
  readability only (detection reads the unmasked text): `sig=1`, `authorization=granted`, `password=` in ordinary text,
  the user name of `https://user@host`. A command can be hidden that way from the people who read the published text
  (SIEM, alerts, chains): inside a closed quote, `cmd /c "authorization:x & evil.exe"` and `'token=x & evil.exe'` show a
  mask up to the closing quote. The PRC rules read the unmasked line and the child process has its own event; the
  correlations other than COR-R5 and COR-R10 read the masked text. A `\"` read as escaped (`app "C:\dir\" "token=a b"`)
  shifts the quotes: the words after the first one stay readable there, as before. Masking twice is not always stable on
  hostile lines (measured on a Python port only, not on the Rust binary). and the SIEM files written before this version
  keep their whole lines until they are purged (30 days). The first account seen at the console becomes a reader;
  since A-6-2 (fixed in the lab), the Settings page and the first-run setup summary display the reader accounts and
  what they can read; no command removes a reader yet (to be planned: it would be a new privileged
  path).
- Published blind spots (phase 3, state of the collections): `etat.json` is readable by reader accounts, including the account
  signed in at the console by default. A program running under this account reads there which collections are missing
  (`Collectes`, `ReglesSansCollecte`, `ReglesDegradees`: Sysmon absent, log unreadable, PRC rules degraded under
  WMI) and can choose a technique that the service does not see. The reverse also exists: Sysmon read without event 1 and the
  audit of creations off, the rules are published as covered although only WMI remains (up to v4.4, nothing remains).
  Duplicates are merged by PID, program and rule: WMI reads the command line in the memory of the process, which its
  author can rewrite, so an alert carrying a false line can replace, for that creation, that of the 4688 or of Sysmon (same
  rule, same severity). If an exception of an administrator covers the false behaviour, no alert above Info remains. Already
  true without Sysmon; new compared with v4.4 on a computer where Sysmon delivers event 1. The "Source" field of the processes already showed it in
  part. Deliberate choice: the user must see what is not monitored; the published reasons carry no
  account name. Reserving these fields to administrators remains possible (maintainer's decision).

### Device on the local network
Wants to exploit the parsers (captured packets, UPnP answers), query the API, listen to the export, or poison
name resolution.

- Measures: parsers bounded and tested; API disabled by default, token, allowed addresses; NDR detection
  (ARP, DHCP, LLMNR/NBNS/mDNS), experimental.
- Residual risks: the syslog export goes out in clear text; the "deR4Tizer capture" rule allows all inbound traffic to
  the service (required for capture). API token fail-closed and `/api/v1/sante` without the machine name
  (PR #14), tested in the lab only.

### Compromised GitHub account
Wants to publish a malicious version that the computers would install.

- Measures: signing key pinned in the binaries already installed (a new key is only accepted by
  the binaries compiled with it); compilation by the CI ("a-signer" artifact), no signing in CI: the
  Certum key is in SimplySign and signing happens on the maintainer's computer (`signer-version.ps1` checks the hash
  of the artifact published by GitHub, the compiled key and the version); immutable releases enabled on the repository on
  2026-11-23 (from v4.4 on; v4.3 stays modifiable: a compromised account could replace the
  MSI and the notes there, which a first manual installation would only see in the publisher's name, A-3-1); the
  "tags-version" ruleset active on tags (seen on 2026-10-22, content not verified); `main` protected (PR mandatory, no force push; mandatory CI checks
  removed while GitHub Actions was disabled, from 2026-10-22 to 2026-11-17, and not yet restored: the CI
  runs, but a merge does not require it to be green); version read
  from the signed package, more recent than the installed one.
- Rollback: the MSI accepts an older version (`AllowDowngrades`, required for rollback); refusing
  an older version is ensured by the service, for the automatic update only: an administrator
  can always install an older version by hand (`capability-matrix.md`, installation).
- Residual risks: an attacker who controls the maintainer's account can have code of their choice compiled by the
  CI; they only get it signed if the maintainer signs that artifact. Signing computer: a trust boundary in its
  own right. The executables wait in a temporary folder of the maintainer's account between the hash check and
  the signing, and a program of that account during the SimplySign session can have whatever it wants signed: only
  the hygiene of that computer covers it. No independent rebuild. A-3-3 fixed (PR #284 for `ci.yml`, a
  separate PR for `publication.yml`, authorized by the maintainer on 2026-11-23): Rust toolchain pinned
  (`service-rs/rust-toolchain.toml`, 1.100.0, installed explicitly by both workflows) and `cargo test` and
  `cargo build` with `--locked` in `ci.yml` and `publication.yml` (proof: local trial of a modified `Cargo.toml` without
  `Cargo.lock`, refused, see `docs/testing/baseline.md`; `publication.yml` only runs on a `v*` tag: its
  change has not yet gone through a real run). MSI built on the maintainer's computer. An unreachable revocation list makes the signature be refused (PR #12; proven by 3c in
  Windows Sandbox, then in CI in run 44480286774 (PR #205, `cd36ee4`, 2026-11-19)). First signed version published: v4.3 (2026-11-23), latest v4.4 (2026-11-29). The automatic update,
  inoperative in the test versions 4.2 and 4.3 installed by hand (fixed by PR #26, included in v4.3),
  only starts from the signed v4.3, toward a later version.
- Choice of certificate: pinning relies on the public key. Certificate chosen by the maintainer on 2026-11-11:
  Certum Open Source, in the maintainer's name; its public key is pinned (`CLE_SIGNATURE`). Pinning would
  also accept a package signed by this same key for another project of the same holder (the `UpgradeCode` and the version
  remain checked). The certificate is valid until
  2027-11-17. v4.3 and v4.4 pin only one key: the next one must be pinned in a version published before that date,
  otherwise the computers will no longer be able to update themselves. SignPath Foundation (certificate in the foundation's name,
  possibly shared by several projects) and Azure Trusted Signing (key that would change at each renewal) were
  ruled out: they made pinning useless or impossible. The behavior of revocation with an expired certificate
  and a timestamped signature was to be tried with the real certificate before any publication: not done, v4.3 and v4.4 published
  before (departures decided by the maintainer, 2026-11-23 and 2026-11-28). Risk: after 2027-11-17, if revocation of the old
  certificate no longer answers, the rollback package, signed by it, would be refused, and no update would
  install any more (A-3-H1, to be verified in a VM).

### Corrupted threat list
A compromised or erroneous source publishes legitimate addresses (public DNS, update service, the provider's
server).

- Measures: download over HTTPS, bounded loading; a list that would cover more than 2^27 IPv4 addresses or
  2^48 IPv6 /64 networks or more (a /16) is rejected entirely (IPv6 bound: PR 6.15); Feodo Tracker only accepts
  single addresses, no network (PR 6.15); automatic blocking limited to Spamhaus DROP and Feodo
  Tracker, and to 30 per hour (a standard account can reach that on purpose: one-hour stop, alerts kept); a
  manual unblock takes precedence for 7 days; blocks lifted when the address leaves the list or at expiry.
- Residual risks: an automatic block of a legitimate address cuts a service until the next update
  of the list.

PID reuse: kill, suspend and resume require the PID and the creation time, compared on the handle used to act.

Standard account against suspension on decoy: a program named like a known software, signed by its publisher, no longer escapes suspension from a Program Files folder opened by a third-party installer (rights of the program and of its folders required, and SYSTEM or administrator account, since 2026-11-21: S110-14, S114-01, S228-01). Still open at the publication of v4.3: a hollowed process started from an allowed binary, under SYSTEM or an administrator, keeps that status (S114-02); the alert remains, at level Info.

Standard account against the decoys themselves: they are placed in `Documents`, `Pictures` and `Desktop` at their real location, read from the user's hive (OneDrive folder backup, redirection; A-7-2, fixed). The value read is written by the user: it is only accepted under their profile or, elsewhere, in a folder of a fixed local drive (as seen by SYSTEM) that they own, never on a network share nor with ".." or an unknown variable; a decoy with several names (hard link to another file) is neither audited nor tracked (S268-01); and creation stays by handle, without following links, under their identity. Remaining: user without a session (hive not loaded) or folder redirected to a share: decoy in the default folder, refusal logged. Under the load of an encryption, suspension depends on the priority of the 4663 thread, now above normal (A-8-1, fixed, effect not measured). Copies of the Windows installer (R-11): a file with a decoy's name under `$WINDOWS.~BT` or `$WINDOWS.~WS` of the system drive no longer gets the installer suspended (logged once per root and per program and per 24 h), but only when that root folder is owned by SYSTEM, TrustedInstaller or Administrators and closed to writing (only SYSTEM, Administrators, TrustedInstaller or a service account may write to it). A plain copy made by a standard account carries no audit (no 4663), but a hard link to a decoy or a folder moved under the root keeps it, and the root of the system drive lets a standard account create a folder there and modify it: a root created that way is owned by the account, and a root owned by SYSTEM but inheriting "Authenticated Users: modify" is writable; neither counts (counter-audits of R-11, S1, S2, S5); unreadable permissions, missing root, reparse point or reading out of time also mean the decoy. Only a negative answer is kept (5 minutes): an admitted root is read again at each event under it, so a root deleted and created again is not believed on an old answer (S4), except once after an admitted answer that came back out of time (S7). Only the root is checked, not the folders under it, and any program is tolerated there: if the profile copies under `NewOS\Users\<account>` keep the user's write right (not measured), a standard account can, during a feature update only, write to a real decoy through a hard link placed there, without suspension or alert (S6, low). Remaining: if the root left by Windows Setup during an update fails this check, the installer is suspended as before (to be verified in a VM). A standard account that creates `$WINDOWS.~BT` before a feature update could get the installer suspended (denial of the update, no loss of protection). Anywhere else (backup, renamed folder, `Windows.old`), a file with a decoy's name is still treated as the decoy. The table that limits these log lines is bounded, so a flood of 4663 cannot grow the service's memory without end.

Privileged operations, audit of 2026-11-23: the local GPO is read fail-closed before any write (file unreadable, truncated or not understood: refusal, nothing is written) and written in one block without changing its rights (a file whose rights are not inherited is rewritten in place, not atomically; D-17, in the repository, in no released version: original copied before and put back on failure; leftover copy that differs from the file, or empty file written by deR4Tizer for applied rules: apply and revert refused before any write; the revert done by the uninstall is refused too, the uninstall goes on and the rules stay: said by a report in `%SystemRoot%\Temp` and an Application event, which the local accounts can read; no path of a profile expected in it, secrets and profile paths masked; silent cases listed in the README; a standard account that runs the command itself can write both: that account owns the file, the event names no account; read in the code, not tried); cancelling leaves a value hardened since then by a third party (A-2-2 and A-2-3, fixed; tested in the lab, to be verified in a VM), registry values only up to v4.4, audit settings and size of the Security log included in the repository (D-18), in no released version; up to v4.4, the `audit.csv` written by the "logging" profile sets to 0 six default subcategories, and the next forced policy update those absent from it, and neither the revert nor the uninstall undoes it (D-03, measured in a VM): loss of audit events. In the repository, in no released version (lot DL, unit tests and one pass per case in a VM, 2026-11-30): the file is no longer created; a file of an earlier version, recognised byte for byte, is copied then removed by SYSTEM, at the request of an administrator only, by the handle already compared, refused when it changed, cannot be read, or at the slightest doubt on its origin; SAN-016 names the six read at 0. Accepted in exchange: no automatic application by the policy engine, a drift lasts until the next start of the service (BAS-001 reports it). D-17 and D-18: unit tests and a VM trial with an unsigned build, 2026-11-30, crash during a rewrite not tried; remaining limits (D-03, D-06, S-D4 to S-D12) in the capability matrix. Fixed afterwards (batch 4b; tested in the lab, to be tried in a VM): the service no longer opens any network path, path without a letter or with an unknown drive type (local removable drives, CD-ROMs and RAM disks are still read: they contact no host) to read the signature, the catalog, the hash or the mark of a program (decision `natif::lisible_en_systeme`, applied before any access in `natif::lecture_fichier`; such a program is read as "unsigned"): the machine account is no longer sent to another host (A-5-2, `audit_a_5_2_aucun_chemin_reseau_lu_en_systeme`); a path missed by this fix, the target of a startup entry tested on disk by the startup survey, is closed on main after v4.4 (D-5, audit of 2026-11-29, `audit_d_5_cible_reseau_du_releve_jamais_ouverte`; CI tests; VM trials, once each, on three commits of the branch, 7da4901, bd156b0 and the merged head 11e137b: 1 attempt each, as without deR4Tizer, so none attributed to the service; limits: the listing of the Startup folders follows a link that replaces one of them, and a link placed inside one of them, shortcut included); a path that goes through a link (symbolic link, junction) is not traversed either: the identity is read by a descent element by element without following links, and a timed read on such a path returns "not read" (S277-04, `audit_s277_04_lien_du_chemin_jamais_traverse`); declared drivers and source of a quarantine on such a path: not read, quarantine refused (S277-03); limit: the signature, the catalog and the hash are then read through the path, a folder replaced by a link in between would be followed (race). The package sets the rights of the program folder (SYSTEM and administrators full control, Users read and execute, inheritance cut); the service reads them back at startup, by handle without following links, along with those of each parent folder up to the root of the volume (renaming the folder requires "delete child" on the parent; folder creation tolerated on the root only, S277-01): critical alert INT-003 and update refused if they allow another account to write, delete a child or change the rights, or if they are unreadable (A-4-1, `audit_a_4_1_dossier_installation_protege`, `tests\test-msi.ps1`). The content of the program folder is also listed (D-4, audit of 2026-11-29, partial hardening, D-4 not closed): anything other than the two programs and the update folder, or with another owner or rights, gives INT-003 and refuses the update (`audit_d_4_contenu_du_dossier_d_installation`). DLL search of the service: its own imports are searched in System32 only (`/DEPENDENTLOADFLAG:0x800`, MSVC toolchain, `audit_d_4_dll_importees_cherchees_dans_system32`), and so are DLLs requested by name from the first instruction of `main` (`SetDefaultDllDirectories`, `audit_d_4_dll_posee_a_cote_de_l_executable_non_chargee`). The service embeds a minimal manifest (MSVC toolchain, A3-1, `audit_a3_1_manifeste_incorpore`). In the repository, in no released version: the package always rewrites its two programs (`REINSTALLMODE=amus`, which an administrator can override on the command line) and sets the owner and permissions of each (`tests\test-msi.ps1`; tried once in a VM with an unsigned build, in a folder chosen with INSTALLFOLDER: program rewritten, owned by Administrators, closed permissions; repair and upgrade to be tried on the signed build). Limits: a file held open during the installation, and a handle opened before it, are not covered; the linker flag holds for the imports of the module that carries it, not for those of the DLLs it loads, and the process-wide setting only counts from `main`; INT-003 is a report after the fact, read at startup and before an update, and reading owner and rights does not see a handle opened before the installation; the content of the update folder is not read by this check; INSTALLFOLDER outside Program Files stays allowed (maintainer's choice); these two settings do not apply to the interface `deR4Tizer.exe` nor to its elevated helper (.NET Framework), for which another file next to the program, `deR4Tizer.exe.config` included, is only reported by INT-003. To be tried in a VM: DLLs loaded by other DLLs, and the two forms of redirection next to the executable (`.local`, `.manifest`). Windows tools started by their full path in the service and the interface (A-2-1, A-5-3). The signature caches (connections, learning, VOL-001) are keyed by the identity of the file read by handle with its USN number, or the SHA-256 hash of the content without USN (64 MB at most, otherwise no cache), instead of the path and modification date that a standard account can set back identically (B-2-01, second audit, `audit_b_2_01_programme_remplace_meme_date_reverifie`).

Privileged operation added by R-5 (in this repository, in no released version; maintainer agreement of 2026-12-02): the service, as SYSTEM, sets audit subcategories with `auditpol` (System32 path, by GUID). Bounds: only on a `baseline` command of an administrator client (a non-administrator client is refused before validation), in two steps on the existing `baseline` action, no new action: `defautsApercu` reads and returns the list without writing anything (read outside the monitor lock), `defautsAppliquer` must carry exactly that list (names of the six subcategories of SAN-016, each once, in the order shown), recomputed by the service, which sets nothing if it differs. Only the six GUIDs, each only when read at 0, read again just before it is set and left as it is if it changed in the meantime, to fixed values compiled in the binary; refused while an `audit.csv` is in place, when it or the rollback backup cannot be read, when the data folder protection fails, on a managed computer and before Windows 11. A standard account can at most start the elevated helper with this command: the confirmation window shows the list read from the service, and nothing is set without "Continue". Trace: one service log line per subcategory and one SIEM response event. Residual risks: an administrator, or a program that gets the click, raises auditing that the user had set to 0 on purpose after the earlier `audit.csv` (more events, never fewer); the values were measured on one build only; no automatic undo. Unit tests, interface rendering tests, and a VM trial passed on 2026-12-02.

## Outside the model

- A program under the user's account can close or suspend the interface: the scheduled task restarts it (5 min at most), SAN-010 and SAN-011 report an absence or repeated stops, a suspended interface is not seen; monitoring and reporting continue. The task, set by SYSTEM after deleting any task with the same name, with its rights and read back afterwards, cannot be modified by a standard account once set. In the repository, in no released version: its definition is written to a new file of the system profile (SYSTEM and administrators only), not followed if it is a link and removed afterwards, no longer in the install folder; the read-back accepts a single action, a single group and the two triggers set, whatever the layout returned by `schtasks` (`relance_fichier_de_definition_neuf_et_retire`, `relance_relue_une_seule_action`; tried once in a VM with an unsigned build, install folder chosen with INSTALLFOLDER; repair and upgrade to be tried on the signed build). An administrator who removes the Run value cuts SAN-010 and SAN-011 (they can also stop the service).
- An attacker who is already administrator or SYSTEM: they can stop the service, modify its files and its rights. Since phase 4 (PR 4.4b), when reporting is configured, the daily heartbeat stops: the provider can see
  that a computer no longer answers, without knowing why (service stopped, computer off, network cut).
  deR4Tizer complements Microsoft Defender, it does not replace it.
  Process chains (CHA-001, audit of 2026-11-23, T-1): the programs that the service starts (auditpol, wevtutil,
  powershell, curl, icacls, netsh, gpupdate, schtasks, conhost, recognized by their exact path under System32) and their
  descendants leave the chains. An administrator who creates a process with the service as parent (T1134.004)
  does not leave them: a child of the service outside this list stays in the chains and carries a signal there (probable spoofed
  parent, T1134.004). Limits: if they choose one of these programs as parent while it runs (a few seconds),
  their chain leaves CHA-001 without a signal; if they take the service as parent by starting one of the programs of the
  list themselves (for example `powershell.exe` from System32), that program is treated as a program of the service and its chain
  leaves CHA-001 without a signal. Planned closure: the service will remember the PIDs it starts itself (registry of the
  PowerShell instances started by the service, phase 4104, reservation R3); not done.
- Preserving traces against this attacker, or after an intrusion discovered late. A standard account that creates
  processes in a loop no longer pushes the previous days out of the SIEM (A-6-3, fixed in the lab): the file of the day
  is never deleted, and beyond its ceiling (1 GB / 30) the events of the day are no longer written but counted;
  it can therefore still silence the SIEM for the rest of the day, and make its queue overflow: finding SAN-013 says so
  (first loss, first ceiling, first purge by size; since D-21, audit of 2026-11-29, also the first event whose file of
  the day cannot be opened or written, on main after v4.4, unit tests added, green in the build VM on 2026-11-30). The service log rotates over 5 generations
  (A-8-3, fixed in the lab): provoked noise must write more than 10 MB to erase a line. A reader account that holds
  `journal.txt` or one of its generations open without delete sharing made generations disappear (four out of five with `journal.txt` held) and, with `journal.txt` held, the file
  grow without bound (D-7); one that holds it without write sharing silenced it without a trace (D-22). On main after v4.4, a refused
  rotation replaces no generation by a newer one, `journal.txt` stops at 4 MB (28 MB in all at worst, unless a file was already
  larger before this limit), and a line that cannot be
  written is counted and reported by SAN-013; the Windows event log (Application), readable by every interactive account,
  receives only a running count (possibly behind) and the reason, never the text of a line, at most once per minute; unit tests added,
  green in the build VM on 2026-11-30, and tried once in a VM on 2026-11-30 with an installed unsigned build, locks set by an administrator, not by a reader account: 10 checks passed out of 10, signed v4.4 with the same script 4 (seven lines lost without a trace, four generations out of five gone). An event in the Application log is never a proof (any account can write
  one under the same source), and a loss under a lock that lasts until the service stops is not said afterwards. Such an account can still make the service lose the text of the
  lines written while it holds `journal.txt` (or beyond 4 MB while it holds a generation), make the threads that write a
  line wait with an oplock (present before this change, not covered, the counter of unwritten lines does not rise), and the Application log can be pushed out by noise. The SIEM (`siem\`, 30 days
  and 1 GB at most) and the service log (`journal.txt`, 2 MB, then `journal.1.txt` to `journal.5.txt`, each
  rotation stating the interval covered) stay on the monitored machine: an administrator can
  erase them, and an intrusion older than these limits is no longer there. Only a copy already sent elsewhere escapes this,
  and none is complete: the syslog export, if configured, only sends the alerts, in clear text (without TLS), without
  guarantee of receipt; reporting (ntfy, Teams, SMTP), encrypted in transit, only sends grouped and
  capped alerts; the export API, if a third-party tool reads it, also gives the SIEM events, in clear text (HTTP) on
  the local network. No encrypted and complete export of the traces exists.
- Code injection into a legitimate process (data theft is detected by the identity of the program that
  reads the files).
