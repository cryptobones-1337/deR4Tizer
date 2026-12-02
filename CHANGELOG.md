# Changelog

## Unreleased

- Data folder: a folder restored file by file or moved (new file identifier) whose owner and permissions are still as
  expected, and that a previous run had taken over, is no longer set aside with nothing copied: its files are copied
  into the new folder with the checks of the upgrade from 4.4, the old folder is kept as `deR4Tizer.ecarte-*`, and the
  baseline backup comes with them, so `RacineEcartee` no longer blocks the baseline in that case (finding R-1 of the
  review of the 4.5, seen in a VM). A folder created by a standard account is set aside with nothing copied as long as
  its permissions stay its own (a restore tool that rewrites them makes it conforming; limits in the README). Unit tests (decision table and real folders); not yet tried in a VM.
- Alerts kept in memory only are now said (R-4). An account allowed to read the data could hold `alertes.json` open: the
  service kept the new alerts in memory and forwarded them if alert forwarding is set up and their level reaches the
  minimum forwarding level, but the file, read by the interface, stayed as it was and nothing said so. `etat.json` now publishes their number and the time of the first write that did not succeed (a write
  held back by a pending set-aside counts too); the interface shows a banner above the list of alerts and a line on the
  Health page (the banner is in the default WPF interface only, the classic interface has the Health line); after 60
  seconds SAN-013 ("history of alerts", Critical) is raised once per episode, then once per 24 h at most, and goes to
  the Windows Application log. The alerts themselves are still not shown until the file is written. Unit
  tests, and a VM trial (a reader account holds the file: the count in `etat.json`, SAN-013 Critical at the local
  receiver and in the Application log about one minute after the first alert not written, the decoy alert forwarded
  meanwhile, the file written and the count back to 0 within a minute of the release).
- Security baseline: from the Baseline page of the default interface (not in `--classique`), an administrator can set the six default audit subcategories of Windows
  that SAN-016 names back to the Windows 11 defaults (R-5). The service first returns the list of those still read at 0
  (nothing is written), the window shows it, and the exact list is sent back; recomputed, it sets nothing if it has
  changed; each one is read again just before it is set and left as it is if no longer 0. Only these six, each only read at 0; refused while an `audit.csv` is in place, when the data folder protection
  fails, on a managed computer and before Windows 11. Values measured on one build (26300); one service log line per
  subcategory and one SIEM response event; never undone by deR4Tizer, left by the uninstall (`auditpol /set` changes
  them). Unit tests, interface rendering tests, and a VM trial (profile applied in 4.3, upgrade, `audit.csv` removed:
  the five subcategories still at 0 set back, one set by hand to 2 left as it was, a changed list refused, values held
  after `gpupdate /force` and a restart, SAN-016 no longer raised).
- Anti-ransomware decoys: a decoy is recognised by its full path (the list written when the decoys are placed, kept in
  memory), no longer by its file name alone (review of the 4.5, R-11). Up to v4.4, a Windows feature update froze:
- Anti-ransomware decoys: a Windows feature update no longer freezes (review of the 4.5, R-11). Up to v4.4,
  `SetupHost.exe` writes to the copy of the profiles that the installer makes in `C:\$WINDOWS.~BT\NewOS`, decoys included,
  and was suspended until resumed by hand (VM, signed v4.4 and a 4.5 build; 34 min without deR4Tizer). A file with a
  decoy's name under `$WINDOWS.~BT` or `$WINDOWS.~WS` of the system drive (copies of the Windows installer) is neither
  suspended nor alerted, but only if that root folder itself is owned by SYSTEM, TrustedInstaller or Administrators AND
  closed to writing (only SYSTEM, Administrators, TrustedInstaller or a service account may write to it): a standard
  account may create a folder at the root of the system drive, so a root it created (owned by that account) or a root it
  can write to does not count, and permissions that are unreadable or read too late, a missing root or a root that is a
  link mean the decoy, as before. One log line per root and per program and per 24 h, without account or folder name. Anywhere else, a file with a decoy's name is still treated as the decoy, as before (backup or tool copy,
  renamed folder, `Windows.old`). The table that keeps these log lines and the VOL-001 alerts once per 24 h is now
  bounded. Unit tests only; VM trial to come.
- Known limits: six low findings of the review of the 4.5 (2026-12-02) are written in the README, without a code
  change: the folder hold at uninstall does not stop a permission change through an older handle (R-2), a folder
  created between the two renames of a set-aside (R-3), PRC-002 cut by four line breaks (R-7), a second alert for a
  process start seen late by Sysmon (R-8), a signal lost when a listed process ID is taken over (R-9), INT-003 at
  every start outside the system drive (R-10). (#359)
- Uninstall: when the cancelling of the security baseline fails, or leaves in place the `audit.csv` that deR4Tizer
  wrote, a report in `C:\Windows\Temp` and an event in the Application log say it, with the fact that the rollback backup is deleted
  afterwards (unless `GARDER_DONNEES=1`). Up to v4.4 `msiexec` ended in success and nothing was said. The settings are
  not given back by this change. Tried once in a VM with an unsigned build (file held: report and event;
  complete cancelling: neither); the case where `audit.csv` cannot be removed but can be rewritten was not
  tried: code and a unit test of its wiring only. Not reported: a crash, a missing backup and other cases
  listed in the README. (#350)
- Security baseline: two rules that share a policy value (controlled folder access) reverted together no longer leave
  Defender's controlled folder access in block mode (finding N-2). Tried in a VM with an unsigned build, the signed
  v4.4 as a control; the uninstall uses the same function, not played with this build (details in the README limits). An entry already left by v4.4 is not removed. (#354)
- Process rules: a Sysmon that does not record process creations no longer silences them. Up to v4.4, as soon as the log
  of Sysmon was readable, the audit (4688) and WMI were not listened to, and the Health page said Sysmon active: 0
  detections out of 5 in a VM. All three are now listened to, duplicates merged (5 out of 5, unsigned build); a Critical
  alert is no longer hidden by a weaker one of the same rule, a chain keeps a signal of Sysmon that comes before the 4688
  (unless the PID is still in its tree: reused within the hour) and the strongest of two signals of the same reason,
  and Sysmon is shown as the source only if it delivers creations. Guide and minimal configuration in the README.
  Remaining: if the audit of process creations (4688) is off and Sysmon delivers no event 1, only WMI remains: short-lived programs are missed; the source shown becomes WMI after 10 minutes at most (read in the code, not tried), but the collection Sysmon stays "Active" and the rules are not published as degraded; cost not measured under load; Sysmon stopped not measured.
  (#348)
- Process rules: some line breaks in a command line no longer hide a pattern. PRC-002 is read across lines when the line is
  that of PowerShell (at most three line breaks in the middle of a pattern); PRC-004 for its browsers; PRC-003 and PRC-005
  for certutil, rundll32 (comsvcs) and vssadmin on their own line, and for a text passed to diskshadow by PowerShell (not
  cmd). More multi-line PowerShell scripts alert; the fingerprint of such a line, and of a connection of that PowerShell
  (RES-002 gains the clue `ligne-commande`), can change: an exception or a learned behaviour set on the old one no longer
  applies (cautious direction). Still hidden, among others: base64 cut by a line break, a pattern written on more than four
  lines, PowerShell only named in the line of another program. Unit tests green in a VM (red without the fix); rules not tried on a
  real event.
  (#356)
- Security baseline: the "logging" profile no longer creates `audit.csv`; its audit settings are made with `auditpol`,
  so a new installation no longer sets six default audit subcategories of Windows to 0, and the uninstall gives back
  every audit setting (except one set since by a third party, kept) and the effective size of the Security log, read
  again after the policy update (D-03, lot DL). The file of an earlier version, recognised byte for byte, is copied then
  removed only by a cancelling or an application asked by an administrator; at the slightest doubt it is kept. SAN-016
  names the six read at 0 on a machine upgraded from v4.4: they are not put back. The file of a third party is still
  completed, then given back. Exchanged for it: Windows no longer applies the settings again at each policy update.
  Remaining: `gpt.ini` and `Registry.pol` stay after the uninstall; a file held by another program during the uninstall
  stays and Windows applies its settings again at the next restart (signed v4.4 too). Tried in a VM with unsigned
  builds, one pass per case, the signed v4.4 as a control; a periodic policy refresh was not observed, so not tried
  (details: `docs/testing/baseline.md`). (#347)
- Security baseline: before a local Group Policy file is rewritten in place, its original is copied next to it, and put
  back if the write fails (if that fails too, the copy stays); a leftover copy that differs, or a file found empty although deR4Tizer wrote it, makes
  applying and cancelling refuse before any write (D-17). Cancelling leaves an audit setting, or a size of the Security
  log, changed since by a third party (D-18). The audit policy is read as bits, no longer in the translated text of
  `auditpol`. Tried once in a VM with an unsigned build: 12 checks passed, 1 failed (signed v4.4: 8 and 5). The failed
  check, with this build: a third-party audit setting kept by the cancelling is set to 0 by the next
  `gpupdate /force`. Not fixed by this change, in v4.4 too (see the entry above): the "logging" profile sets six default audit subcategories of Windows to 0
  and never gives them back; `audit.csv` and `Registry.pol`, absent before, stay after the uninstall; the effective
  size of the Security log stays at 1 GB after the cancelling. Not tried: a crash or a write failure during a
  rewrite, the refusals at the cancelling and at the uninstall (other limits: `docs/testing/baseline.md`). (#345)
- Documentation: a repair by a standard account is refused by Windows, not by the launch condition of the package, which
  refuses nothing (finding N-1). No change of behaviour. (#355)
- Service log and mini-SIEM: a rotation of `journal.txt` refused because a file is held open replaces no generation by
  a newer one, and the file stops at 4 MB, the lines after that being lost until it is released (D-7); a line that cannot be written is counted, said by the next line, by
  SAN-013 and by the Windows Application log (count and reason, never the text) (D-22); an event whose file of the day
  cannot be opened or written is counted and reported by SAN-013 (D-21); the common masking tables are read once per
  word, same masking (D-23). The lock itself is not prevented, and a lock that makes the open wait (oplock) is not
  covered. Tried once in a VM with an unsigned build, for the service log (D-7, D-22), locks set by an administrator
  and not by a reader account: 10 checks passed out of 10 (signed v4.4: 4). (#344)
- Process chains (CHA-001): an ended ancestor whose process ID is taken over keeps its place and its signals in the
  chain, for one hour and 4,096 such ancestors at most; its signals are those attached before the new holder was created
  (D-13). A living program whose name or parent differs between its creation event (4688) and the process list is no
  longer taken for another one when its creation time proves it is the same (S13-01); a program that is not an `.exe`
  keeps its extension in the chains (`x.scr`). The interface refuses to kill or suspend a chain process whose end is
  published. Remaining: an ended process without a followed child still loses its signals; two processes of a chain can
  have the same process ID, which the interface does not tell apart; a process ID taken over between the display and the
  click is still acted on; cost not measured; not tried in a VM. (#357)
- Process chains (CHA-001): an unreadable process list no longer ends every process of the chains (D-14), and a chain
  keeps one identity and one incident entity from its first alert, while its head is kept (D-15). Unit tests only, not
  yet tried with an installed service. (#343)
- Exposure: a public address on a network adapter without a default gateway (Hyper-V internal or private switch) no
  longer makes the PC "exposed to the Internet" (RES-004 and the exposure badge); the diagnostic and the interface
  say "on an adapter with a default gateway". Not counted either: an adapter with only partial routes (OpenVPN
  `def1`) and no default route, or a segment to which the upstream routes a public prefix. (#333)
- Process rules: PRC-002 recognises PowerShell by the name of its program when the command line does not name it
  (D-12); PRC-005 sees common forms of the deletion of shadow copies through `rcim`, `rwmi`, `% Delete`,
  `-MemberName Delete` and line breaks (D-16). One more possible false positive at the Critical level: a multi-line
  script that reads the shadow copies and deletes something else further down. For PRC-002 a line break still hid
  the pattern (partly fixed by #356). Unit tests only, not yet tried in a VM on a real event. (#340)
- Correlation: COR-R5 and COR-R10 read the original text of a service installation, not its masked copy, which could
  make them miss it; the original text is kept in memory only,
  never written nor published; the service name itself, shown as before, is not masked. (#338)
- Security: masking extended to quoted `Authorization:` headers, to the word after an unknown scheme and to quoted
  values with blanks, designed and tested not to mask less than before (D-6, D-20); more of a command line can be hidden
  from the reader (inside a closed quote, up to that quote). Text already stored is not rewritten; known remaining readable forms: README and
  threat model. (#337)
- Security: the startup survey (PER-001, PER-002) no longer opens the network target named by a startup entry: a value set by a
  standard account no longer makes the SYSTEM service connect to the address it names (D-5). Such a target now reads
  as unsigned, so a legitimate start from a share can raise one PER-002 "DEVENU SUSPECT" alert after the update. Test
  VM, same value, once each: signed v4.4 5 connection attempts, 4 more than without deR4Tizer; this fix 1, as without.
  Limit: the Startup folders and their shortcuts are still read through links. (#336)
- Event logs: each window of a followed log is read from a bookmark instead of a range query on record numbers,
  which scanned the whole log every time; a full 1 GB Security log (the size set by the baseline) should no longer
  make the Security collection unavailable, which also left the canary, data-theft and correlation rules without
  their source. Measured once in the test VM on a full 1 GB log: 88 unavailable and 2 partial readings out of 90 with
  the signed v4.4, 90 active out of 90 with an unsigned CI build of main
  (collection state only; limits in the rule sheet). (#332)
- Interface: the Overview page keeps its scroll position when it refreshes (it jumped back to the top every few
  seconds). (#331)

## 4.4 · 2026-11-28

- Security: secrets masking extended. HTTP and API tokens are masked (`Authorization:` header value, `--token`,
  `-Token`, `--api-key`, the `token=`, `access_token=`, `api_key=`, `apikey=` and `sig=` parameters, the `*_TOKEN=`,
  `*_SECRET=` and `*_API_KEY=` variables, `https://token@host`); the text after a quote that is never closed is still
  read and masked, and an apostrophe inside a word no longer hides what follows. Autostart commands and targets in
  `demarrage.json`, and the error output of the tools the service runs, are masked before being stored or cut;
  `dpi.json` no longer stores the query string of cleartext HTTP requests. `demarrage.json` keeps a keyed HMAC-SHA256
  fingerprint of the exact location and unmasked command of each autostart entry (local key readable by SYSTEM and
  administrators only), so a change hidden in a masked value still raises PER-002 after a restart and the fingerprint
  cannot be used to guess another entry's secret; the truncated task marker changes from `sha256` to
  `hmac-sha256 v2-`. The masked-zone remark covers cmd and PowerShell execution syntax; the state of the fingerprint
  key is shown in the health of the Persistance collection. After the update, entries newly resolving to an
  interpreter or carrying the new remark raise one PER-002 "DEVENU SUSPECT" alert each. (#328)
- RES-005 "PC exposed to the Internet" no longer fires on the computer's own broadcast and multicast packets (NetBIOS,
  mDNS, game discovery), for example on an internal virtual switch. Only packets whose source is one of the computer's
  addresses and whose destination is a broadcast (general, or the subnet's from the adapter prefix) or multicast are
  set aside; the computer's address in a unicast packet still alerts. (#326)
- DNS-002 no longer fires when deR4Tizer's own domain filtering sets a card to its local resolver or gives it back;
  the change is logged as an event. Any other servers, `127.0.0.1` set by another program included, still raise
  DNS-002. (#326)
- Chains page as an analysis dossier (T-20, step 2): "Graph" / "Text" switch (the text view is the previous page). The
  graph view shows five boxes (level, processes running and exited, signals, first signal, linked alert found by its
  incident entity), a summary built from the signals only (English label per rule code), "What to do" from the linked
  alert, filters by node type with counts, and a layered graph of who launched what: identical repeats grouped "×N",
  dotted line for an approximate parent time, dashed line to a ghost box when the parent of the head is not followed
  (with the reason), "+N more" beyond 40 boxes in a layer; keyboard (Tab, arrow keys, Enter) and screen-reader names;
  detail panel with state, creation time, link, path, command line and signals. Truncations and limits are said on the
  page; with an older service the page states what is not published. Read-only: no new command, no setting. (#325)
- Chains page (both views): kill and suspend are no longer offered for a process seen exited; no quarantine, isolation
  or location action on a path cut by the service ("…"). (#325)
- Security: secret masking of command lines (A-6-1) is now applied to the whole text before any cut: an address
  `account:password@host` cut before its `@` (PRC alert line at 300 characters, chain tree and process cache copies of
  a 4688, scheduled task command over 4,096 characters, response events) no longer leaves the beginning of the
  password in alerts, the SIEM, the API or `etat.json` (pre-review of #323). The "downloaded from" address of a file's
  Mark of the Web is masked the same way, in flow reasons and in the `Origine` of connections in `etat.json`, which
  was never masked before. Masking a command line now takes linear time (a 32,768-character line built to slow down
  the 4688 thread took about 160 ms, now a few ms) and runs once per 4688. Detection of a scheduled task longer than
  4,096 characters still reads its unmasked command. After the update, such a task whose first 4,096 characters
  contain a recognized secret can raise one PER-002 "modified" alert, because its stored command is now masked; the
  "before:" text of that alert repeats the old stored prefix, cut then masked, so a secret cut before its `@` at
  character 4,096 can appear there once. Alerts and response events written before this version keep any such pieces
  until they leave the history. (#324)
- Process chains in `etat.json` (T-20, step 1, read-only): per process the parent PID, creation time (exact or
  approximate), alive or not, upper bound of the end, nature of the link to the parent (closed code), name of the
  parent of the head, and the signals (code, score, time of attachment, ATT&CK techniques, masked reason; 20 per
  process); per chain its stable identity and the same incident entity as its CHA-001 alert. No new collection, no
  command, no setting; detection unchanged. (#323)
- `etat.json`: a published process chain is limited to 300 processes (the rest is counted in `NoeudsTronques`);
  before, it had no limit. The `Chaines` part is kept under 3 MiB (signals, then processes of the chains with the
  lowest score removed first; `ChainesTronquees` says so), and the `Raisons` and `Chemin` of published chains are cut
  at 1,000 and 1,024 characters. (#323)
- Traffic page: interactive map (T-19, step 2). Hovering a country shows received and sent volume, destinations,
  recent throughput and its three largest programs; a click or Enter filters the lists and the details panel on that
  country (filter written above the lists, with its cross; cleared by Esc, a second click or leaving the page). Zoom 1
  to 12 (wheel, buttons, keyboard), drag, double-click, "World view". Legend with the logarithmic scale, the origin of
  the arcs (Windows regional setting) and the volume without country; arcs to the 20 countries with the highest recent
  throughput, width by the square root. Countries of flagged connections outlined in red, with "Open in Connections"
  (Suspicious tab). Keyboard through the countries with traffic; the Country tab drives the map. The Destinations view
  shows the country name instead of the raw code. With an older service: no arcs and no per-country detail. (#322)
- Local DNS resolver: its sockets were inheritable. A program started by the service while the resolver was running
  (for example a list download) kept port 53 bound after "filtrage off" and could block re-activation. Sockets are now
  created non-inheritable. (#321)
- Tests: `t1_comportement_repete_sous_le_meme_parent` no longer depends on the test process PID (it could collide with
  a synthetic PID and split the chain); service PID fixed in synthetic process trees. (#320)
- Documentation: capability matrix states that the domain filtering lists are consulted by the local resolver since
  PRs 7.3 and 7.4 (previously "still to come"); COR sheet no longer lists the COR-R3 matching as an open limit (fixed
  by B-5-02, S-13 to be measured again in a VM); "VP" replaced by "TP" in the validation reports. (#319)
- Documentation: `docs/roadmap/capability-matrix.md` translated into English (lot 5a); same structure, identifiers,
  figures and state labels. (#318)
- Documentation: `docs/detection/regles.md` (detection rule sheets) translated into English (lot 5b); the forms read
  by the Rust tests are kept as they are. (#317)
- Documentation: the threat model (`docs/security/threat-model.md`), the event model
  (`docs/detection/modele-evenement.md`) and the DNS filtering domain lists (`docs/detection/listes-domaines.md`) are
  now in English; the README no longer says the capability matrix, the validation reports, the rule list and the
  language inventory are in French. (#316)
- Documentation: the validation reports and the ATT&CK map in `docs/validation` (14 files, all but
  `campagne-kali-phase1.md`) are now in English (lot 4). (#315)
- Documentation: `docs/validation/campagne-kali-phase1.md` translated into English (lot 3 of the documentation
  translation). (#314)
- Documentation: architecture, interface language, local signing, response policy, interface, phase 4, phase 6 and
  test baseline documents translated into English (lot 2). (#313)
- Documentation: `CLAUDE.md` translated into English; language rule: documentation in English since 2026-11-24, code,
  code comments and commit messages in French; a retired validation campaign is removed from the work queue. (#312)
- Traffic: `trafic.json` now publishes, per country, the programs with their volumes (10 at most), the main
  destinations (10 at most, for the 30 largest countries) and the recent throughput (about 10 s), plus the countries
  of flagged connections (50 at most); read-only data for the upcoming interactive map, no new collection (T-19, step
  1). (#311)
- Interface: "Protections" panel on the Overview (T-18): for each protection feature, the state published by the
  service (on and verified, off by choice, on without effect or recommended and off, information, cannot be verified)
  and a link to its page; no "turn everything on" button, no overall verdict; the experimental IPS is never
  recommended; an older service is shown as "cannot be verified", never "on". (#310)
- Interface: counts fixed (T-4): unread critical alerts and open critical incidents counted as "to handle" on the
  Overview, Incidents counter in the navigation; Connections subtitle uses the threshold of the "Suspicious" tab;
  traffic with no program shown as "Unidentified program", with its reasons. (#310)
- Tests: the level-3 integration scenario no longer reads a failed `blocages.json` or firewall query as "not blocked";
  the registry and the firewall rule are re-read for up to 30 s and the failure message names what is missing. (#309)
- Service: the state files now publish what is really in effect, read-only (T-18, T-4, step 1): effective state of the
  ransomware auto-response and of automatic blocking from threat lists, syslog and export API state (`etat.json`), a
  stable status code, "auto applied", "installable" and "previous install failed" for updates (`maj.json`), a stable
  code for the domain filtering state (`filtrage-etat.json`), and why traffic has no program, by reason
  (`trafic.json`). No new command, setting or collection; older files still read. (#308)
- Interface: the elevated confirmation now describes each learning-mode command exactly ("oublier-perimees" deletes
  only exceptions from a previous version; an unknown value is shown as unknown), and always states what happens to
  the SMTP password, trimmed like the service does, even when the e-mail channel is off (A305-1, S307-02). An
  interface running with an administrator token no longer queries %LOCALAPPDATA% (first-run marker, language file,
  last-read alert file; command folder resolved without verification) (A304-2, S307-01). (#307)
- Uninstall keeps a non-empty quarantine (quarantined copies, `quarantaine.json`, `prise-en-charge.json`), reserved to
  SYSTEM and administrators and checked through handles (never taken over: kept only if already owned by SYSTEM or
  Administrators), so that files put aside can be restored after a reinstall; if their permissions cannot be checked
  they are deleted with the rest. The report in `%SystemRoot%\Temp` and the event log say what is kept and how to
  delete it (audit of 2026-11-23, A-4-3). (#306)
- Uninstall removes the read auditing set on browser and wallet folders in user profiles (only entries identical to
  deR4Tizer's, through handles that follow no link) and older deR4Tizer reports in `%SystemRoot%\Temp` written by
  SYSTEM; reports younger than one hour (those of the current uninstall) and `deR4Tizer.ecarte-*` folders are left and
  documented; an audit list with a conditional or resource-attribute entry is never rewritten (audit of 2026-11-23,
  A-6-4). (#306)
- Interface: Settings page redone (finding T-15): section navigation with a short state per section, one section at a
  time, one card per block, state banners (forwarding, learning, updates from the code in `maj.json`), a switch per
  forwarding channel, input errors under the field, destructive actions set apart in red with their consequence,
  exceptions from a previous version counted from `etat.json`; secrets never shown again ("saved" or "not set"); same
  commands, fields and validations as before. (#305)
- Security: the interface no longer applies the test data folder option (`--dossier`) when it runs with administrator
  rights, so a non-elevated program can no longer make the elevated interface read its settings and data from a folder
  of its choice (such as a network share); without elevation the option is accepted only on a local fixed drive, the
  same rule as the elevated helper's command file (audit of #298, A298-3). (#304)
- Correlation COR-R3 (new administrator account) now matches the created account and the account added to Administrators
  by SID when both are known, otherwise by exact name; it no longer matches on a substring ("adm" vs "admin2"), and it
  now fires for local accounts, whose group-membership event carries only the SID (audit of 2026-11-23, B-5-02; Kali
  scenario S-13 to be re-measured in the VM). (#300)
- Connections already open when the service starts lose their "pre-existing" mark once they close, so a later
  reconnection gets the "direct IP" indicator again (audit of 2026-11-23, B-1-01). (#300)
- The Windows drive letter is derived from SystemRoot without a slice that could panic on an empty, one-byte or
  multi-byte value (audit of 2026-11-23, A-5-1). (#300)
- Test S295-02 now fails in CI when it cannot make its real network connection, instead of passing silently. (#300)
- Interface: language decided in one place for the interface, the classic interface, the elevated helper and the
  notifications; per-user setting with three values (automatic, French, English), applied at the next launch; a
  "Français" chosen by an earlier version under a non-French Windows has to be chosen again; the elevated helper follows
  the language of the interface that starts it; Firewall page: "no issue found" instead of "not found"; levels and
  notifications translated; inventory of the service's texts (finding T-17, step 1). (#299)
- Export API (audit A-1-3): when the API is opened to the local network, connections from the computer itself get at
  most 4 of the 16 places, so a local program can no longer starve the SIEM; refusals for lack of room are logged and
  written to the SIEM (source `api`, type `connexions-refusees`) at most once every 10 minutes. API listening on
  127.0.0.1 only: no quota can tell clients apart (declared limit), the signal still applies. (#297)
- Command pipe (audit A-1-4): administrators get FILE_GENERIC_READ | FILE_WRITE_DATA (0x12008B) instead of generic read
  and write, so only SYSTEM can create a pipe instance; the interface, the update script, `mettre-a-jour.ps1` and test
  scripts now open the pipe with ReadData | WriteData (a client asking for GENERIC_WRITE is refused). (#297)
- Interface: the confirmation window of the elevated helper takes the dark theme and the icon of the interface. It shows
  a short title taken from a fixed table, the command text in a read-only area with the consequences as a list, a red
  banner for commands that weaken protection, and the remaining seconds on "Continue". Its height follows the text up to
  70% of the screen, then the area scrolls (finding T-16). What is shown and sent, the delays and "Cancel" as the
  default are unchanged. (#296)
- Automatic updates: a manifest older than the installed version is no longer reported as "up to date": it now reads
  "older manifest than the installed version" and shows as "to check" on the Health page (audit of 2026-11-23, A-3-2).
  (#294)
- Automatic updates: after a failed manifest read, new attempts after 15 min, then 1 h, then daily (was: 24 h); a 404
  reads "manifeste introuvable (404)"; a check failing for 24 h or more (kept across restarts) shows as "to check" on
  the Health page (T-12). (#294)
- CI update job: older manifest, package signed by a second pinned key, certificate expired after a timestamped
  signature (expected accepted) and without timestamp (refused, control) (A-3-4). Pipe held by another process (A-8-2)
  still declared not run. (#294)
- Interface: a single icon (finding T-14). The sidebar logo is the image of the application icon, produced by
  `icone.ps1`, like the executable, the title bar, the MSI, the notification area and the notifications; the elevated
  helper window and two dialogs also carry this icon; 40 px image added. (#291)
- Data folder root (audit of 23 November 2026, C-1, confirmed in the test VM on the signed v4.3: a junction placed at
  `C:\ProgramData\deR4Tizer` by a standard account and held open made the service write its log, state, alerts, SIEM
  and secrets into that account's folder): until the root has been opened without following links, its final path
  checked and its owner and rights set and read back through that handle, the service writes nothing in or under it
  (one "root safe?" decision for the log and every data file), reports the failure in the Windows event log
  (Application, source `deR4Tizer`, no registry write) and in `%SystemRoot%\Temp`, does not start monitoring and
  retries every minute; the hourly check uses the same handle. The root's rights are no longer set by path. The
  installer refuses to install, upgrade or repair while the data folder is a link (read-only JScript action, fail-closed
  launch condition). Uninstalling without `GARDER_DONNEES=1` now keeps the root, empty and reserved to SYSTEM and
  administrators (the MSI component is permanent), so that no junction can be placed there before a reinstall; a root
  that is a link is removed (the link only) and recreated. A root set aside gets an unpredictable name (date and unique
  id). Unit tests and a CI scenario (`installation.ps1`, "C-1"); to be replayed in the VM. (#288)
- Data folder content (C-2): on the first take-over of a pre-existing folder (marker `prise-en-charge.json`; a folder
  from an earlier version, recognised by a trusted `etat.json`, is kept), everything is set aside in `ecartes`
  whatever its owner; a file with more than one hard link is set aside at sorting time and refused when read. (#288)
- Data files read once (C-8): owner, hard-link count and content are read through the same handle, and a file absent at
  the check is not read. (#288)
- Present but unreadable data files (C-3): `commun::lire` tells "absent" from "present but not loaded" (bounded retry);
  a file not loaded is never rewritten until it is read again (configuration, blocks, "known" baselines, firewall
  history…). `config.json` not loaded at start: default configuration, no rewrite until the next start, settings
  commands refused, new Health line and SAN-014. (#288)
- CI: `publication.yml` uses the pinned Rust toolchain of `service-rs/rust-toolchain.toml` (1.100.0) and `--locked` on
  `cargo test` and `cargo build`, like `ci.yml` (A-3-3, follow-up of PR #284). (#290)
- Process chains (CHA-001), false positives found on a developer workstation (audit of 23 November 2026, T-1 and T-3):
  about a hundred critical alerts in one hour, with impossible chains (`grep → pwsh`, `tail → bash`, the service's own
  `auditpol` leading to `git`). A finished process is kept one hour in the tree and its process ID is soon reused: a child
  was attached to whatever process later got its parent's ID. Each process now carries its creation time (TimeCreated of
  event 4688, to 100 ns; otherwise the time the process list first showed it) and the time it was seen gone; a parent is
  kept only if it was born before the child and still alive when the child was created, otherwise the child heads its
  own chain. A reused process ID starts with no signals even under the same name. Programs started by the service (and
  their children) are left out of chains; the service is recognised by its own process ID, never by a name. The same
  behaviour repeated at the same place of a chain counts once, so a tool that starts `pwsh -EncodedCommand` hundreds of
  times no longer raises the score (and an alert) each time; at most 3 CHA-001 alerts per chain and per hour when they bring
  nothing new, the rest counted in `mesures.json` (`chaines.alertes_plafonnees`); an alert that brings a new ATT&CK
  technique or a strong signal (PRC-001, PRC-005, comsvcs, canary) always goes through (`chaines.alertes_hors_plafond`).
  Only the programs the service starts (exact path under System32) leave chains; any other child of the service
  (parent process spoofing, T1134.004) stays in its chain with a signal. A signal on an unknown process ID no longer publishes a
  nameless "PID n" chain. The incident entity of a chain is its first program (its path, or its ID and creation time when
  the path is unknown or is a generic interpreter or launcher such as cmd or powershell),
  no longer the chain text, so a growing chain stays one incident. Tested in the lab, not yet tried in the VM. Still
  open, for the maintainer to decide: a signed developer tool that encodes its PowerShell commands still raises PRC-002
  on each launch (proposals in the PR, not implemented). (#289)
- Static analysis in CI, batch 1 (CI tooling only, no product change): new `dependances` job running
  cargo-audit 0.22.2 on `service-rs/Cargo.lock` and cargo-deny 0.20.2 (advisories, licenses, sources) with
  `service-rs/deny.toml`. Rust toolchain pinned to 1.100.0 (`service-rs/rust-toolchain.toml`) and `cargo test` /
  `cargo build` run with `--locked` in `ci.yml` (audit finding A-3-3, partly fixed: `publication.yml` still lacks
  `--locked`, change proposed). First measurement (run 45175958903): no RustSec advisory, sources all from crates.io,
  one license error: the service crate itself declared no license. Following the maintainer's decisions of
  23 November 2026, the service now declares `license = "EUPL-1.2"` and the license allow list is validated
  (Apache-2.0, EUPL-1.2, MIT, Unicode-3.0, Unlicense); the job is green (run 45184585387). These checks are not an
  independent review. (#284)
- Process rules PRC-003 and PRC-005 (finding T-2 of 23 November 2026, a false positive seen by the maintainer on v4.3;
  tested in the lab, not yet tried in the VM): their patterns now apply to the program actually launched, not to any
  text in a command line. `bash`, `git`, `grep` or `echo` with the words of a pattern in an argument (for example a
  commit message mentioning `certutil -urlcache`) no longer raise an alert. A pattern is read on the line of its own
  tool (`vssadmin.exe`, `wbadmin.exe`, `bcdedit.exe`, `certutil.exe`, `bitsadmin.exe`, `mshta.exe`, `regsvr32.exe`,
  `rundll32.exe`, `wmic.exe`, `msiexec.exe`, `diskshadow.exe`), recognised by the file name of the process image or,
  with Sysmon, by the original file name (renamed copy); the PowerShell forms of PRC-005 (WMI or CIM) only on a
  PowerShell process. A tool started at the head of a command by `cmd /c`, `powershell -c` or `pwsh -c` (or after
  `&`, `|`, `;` or a parenthesis) is still seen on the interpreter's line, in addition to its own process. A renamed
  copy of a tool without Sysmon is a declared blind spot. The process information cache used to score connections
  ("suspicious command line" indicator of RES-002) is now used only when its entry describes the program holding the
  connection (same full path); before, an entry kept for an hour under a reused process ID could lend the command line
  of an earlier `cmd` running PowerShell to a later program (seen on the maintainer's machine as "obfuscated
  PowerShell" on a `gh` connection). (#286)
- Domain-name filtering, audit of 23 November 2026 (findings T-9, T-10, B-3-01, C-4, C-6, C-7, C-10, C-11, C-12;
  tested in the lab, not yet tried in the VM). Only hardware Ethernet and Wi-Fi cards are set when filtering is turned
  on: the service reads the HardwareInterface and ConnectorPresent flags of each card from Windows (`GetIfEntry2`),
  never its name, so Hyper-V switch cards ("vEthernet"), WSL, Docker and VPN TAP cards are left alone; a card whose
  flags cannot be read is treated as virtual. The cards that would be set are published before activation
  (`CartesARegler` in `filtrage-etat.json`); the confirmation window does not show them yet. Windows' default
  site-local IPv6 DNS servers (`fec0:0:0:ffff::1` to `::3`, and all of `fec0::/10`) and link-local addresses are no
  longer used as upstream or fallback, and the 10-minute trial tries IPv4 servers first. If setting a card fails and
  restoring it fails too, the resolver keeps port 53 (relay only) and the restore is retried every 5 minutes, instead
  of stopping and reporting "cards restored". The list guard is no longer one-way: a copy above 500,000 entries is
  always refused (first download included), and a list refused for its size is accepted after 3 downloads in a row give
  the same size (within 10%), so an inflated copy no longer locks out the healthy list; such a replacement is shown in
  the published filtering state (`Remplacement` field of the list in `filtrage-etat.json`, kept until the service
  restarts), not only in the log. A list file larger than 32 MB is
  refused before being read. A TCP exchange with the upstream now has a 4 s overall deadline. The upstream is declared
  silent (filtering suspended, cards restored) only when the service's own probe gets no answer either: queries chosen
  by a local program are no longer enough. A random-generator failure now stops relaying instead of using zero values.
  A name with an invalid label is judged as its longest valid parent, so it no longer escapes its domain's block.
  Review of the change (S281-01, S281-02): a card whose DNS registry values cannot be read counts as still pointing to
  the resolver (port 53 kept) and is never reported as restored; a relay that fails on the computer itself (busy
  dynamic UDP ports, random-generator failure) is counted and logged apart and never declares the upstream silent;
  after 8 random source ports, the relay falls back to a port chosen by Windows (the query ID stays random). (#285)
- Privileged operations, audit of 23 November 2026 (A-5-2, A-1-1, A-1-2, A-1-5, A-5-3, A-2-1, A-4-1, B-2-01; tested in
  the lab, not yet tried in the VM). The service never opens a network path (`\\host\...`, WebDAV, `\\?\UNC\...`,
  `\\.\...`, network drive, drive of unknown type or missing as seen by SYSTEM) to check a program's signature, catalog, hash or
  download mark: such a program is treated as unsigned (logged once), so the computer account is no longer sent to
  another host. The elevated helper accepts only its own command file, `%LOCALAPPDATA%\deR4Tizer\commande-<hex>.json`
  of the session user or of the elevating account, judged on the path text (local fixed drive, no `..`, no stream)
  before any disk access, so an administrator's credentials are no longer sent to a share; "Open file location" in
  the interface skips network paths too. For a command that weakens protection, the elevated confirmation says at the
  top that the request may not come from you and keeps "Continue" disabled for 2 seconds. Confirmation texts are
  cleaned per code point (tags, variation selectors and combining marks beyond U+FFFF, lone surrogates). `sc.exe`,
  `explorer.exe`, `curl.exe`, `icacls.exe`, `wevtutil.exe`, `netsh.exe` and `ping.exe` are started by their full path
  (a structure test reads every service source file). The installer sets the permissions of the program folder
  (SYSTEM and Administrators full control, Users read and execute, inheritance cut); the service checks the folder and
  its programs at start, raises the new critical local alert INT-003 if another account can write there, and refuses
  automatic updates. The signature caches (connections, learning, VOL-001) are now keyed by the file identity read
  through a handle with its NTFS change journal number (USN), or by the SHA-256 of the content when there is no USN,
  instead of path and modification date: a program replaced at the same path with its date set back is checked again
  and no longer inherits the former publisher; a value read while the file changes is not kept.
  After the audit of PR #277: the install folder check also reads every parent folder up to the drive root, through
  handles (renaming the install folder needs "delete child" on its parent; S277-01); more commands count as weakening
  in the elevated confirmation (alert exception, unblock, resume, panic mode off, filtering domains and categories,
  syslog and API settings, read access for an account; S277-02); declared drivers and quarantine sources on a network
  path are not read (S277-03); the file identity and timed reads follow no symbolic link or junction in the path
  (S277-04). Local drives that are not fixed (USB stick, CD-ROM, RAM disk) are read again: they contact no host, and a
  signed program on a USB stick was shown unsigned. Without an NTFS change journal, the SHA-256 key is used for files of
  64 MB at most; a larger file is checked each time, never cached.
- Canaries in the real folders (audit of 23 November 2026, A-7-2): `Documents`, `Pictures` and `Desktop` are resolved
  from the user's own "User Shell Folders" registry values (OneDrive folder backup, redirection to another local fixed
  drive), with `%USERPROFILE%` and `%OneDrive%` expanded for that user; network shares, removable drives, unknown
  variables and `..` are refused (default folder kept, refusal logged). When the user's registry is not loaded (not
  signed in), the default folder is used as before. Creation failures are logged once and make the `Leurres` collection
  partial; the health status publishes "n placed out of m expected" (new `Detail` field of the collection). A canary
  left in a former folder stays watched while it exists and is removed on uninstall, as are canaries in redirected
  folders. Outside the profile, only a folder on a local fixed drive owned by the user is accepted, and a canary with more
  than one name (hard link) is neither audited nor watched (link count, audit and hash read through a single handle;
  former locations are checked again); at most 3 former locations are watched per canary. Canaries
  in a OneDrive-synced folder may be uploaded to the user's cloud storage, and OneDrive is suspended if it writes to or
  deletes one; not yet tried in a VM.
- Static analysis in CI, batch 3 (documentation only, no product change): GitHub code scanning with CodeQL 2.27.5
  (default setup, enabled by the maintainer on 23 November 2026: Actions, C#, Python, Rust; default query suite;
  build mode none on ubuntu-latest). First report on `main`: 6 open alerts (2 critical, 4 high), all triaged as false
  positives, none dismissed yet (left to the maintainer); C# analysis runs on all 11 files but below CodeQL's quality
  thresholds without a build. Steps to configure code scanning and dismiss an alert are written in `CLAUDE.md`
  (section 6). Not an independent review.
- Service priority (A-8-1): the service process now runs at normal priority instead of below normal; heavy periodic
  threads (startup entries, Defender and baseline checks, threat lists, LOLDrivers download, sensitive-data audit) run
  in background mode, and the canary event thread (4663) and the command pipe thread run above normal. The effect on
  the delay between the canary event and the suspension under load is not measured.
- IDS (experimental) and incident tracking, second audit (findings B-4-01, B-4-02, B-5-01; tested in the lab, not yet
  tried in the VM). An IDS rule whose `content` options are all negated now evaluates them: it fires only when none of
  them is present (before: on its header alone); as in Suricata, a rule with any `content` never matches a packet
  without payload (SYN, ACK), so an IPS `drop` rule with negated contents cannot block a plain ACK. The standard address and port variables of Suricata 7's default
  `suricata.yaml` (`$HTTP_SERVERS`, `$SMTP_SERVERS`, `$AIM_SERVERS`, `$SHELLCODE_PORTS`, `$MODBUS_PORTS`…) now take
  their default values; any other header variable makes the rule ignored and counted, instead of meaning "all
  addresses" or "all ports". An incident with more than 20 status changes now still gets its timeline recalculated: the total number of
  changes is counted (`NombreTransitions`), while only the last 20 are kept.
- Process detection, audit of 23 November 2026 (findings A-7-1, A-7-3, A-7-5, A-7-7, A-7-8, A-7-9; tested in the lab,
  not yet tried in the VM). PRC-002 now sees `irm … | iex`, every abbreviation of `-EncodedCommand` (`-e`, `-ec`,
  `-enco`, `/e`…), `iwr … -OutFile`, `Start-BitsTransfer`, and a renamed copy of PowerShell when Sysmon gives the
  program's original file name (not without Sysmon); a command-line download to an http(s) address alerts even without
  `iex`. PRC-005 sees shadow copies removed from PowerShell (WMI or CIM), `vssadmin resize shadowstorage` below
  1,000 MB, `wbadmin delete backup`, `bcdedit … bootstatuspolicy ignoreallfailures` and `diskshadow … delete shadows`.
  PRC-003 sees an LSASS memory dump through comsvcs.dll (Critical, T1003.001), rundll32 on a DLL from a user-writable
  folder (T1218.011), msiexec from an http(s) address (T1218.007), mshta and regsvr32 on a UNC path, `regsvr32 -i:` and
  `certutil -verifyctl -f … http`. PRC-001 counts hh, msiexec, forfiles, cmstp, odbcconf, regasm, regsvcs and msxsl as
  interpreters and the new Outlook (olk.exe) as a document. PRC-004 covers Vivaldi, Opera, Yandex and Arc. Process
  chains (CHA-001) stop only at a system launcher identified by its exact path under the Windows folder, no longer by
  its name: a fake `svchost.exe` in a temporary folder no longer cuts the chain. Still not seen: a parent chosen at
  process creation (parent process spoofing).
- Baseline (audit of 23 November 2026, A-2-2 and A-2-3): the local Group Policy files (`Registry.pol`, `audit.csv`,
  `gpt.ini`) are read fail-closed before anything is written; a file held by another program, truncated or not
  understood stops applying, cancelling or uninstalling the baseline, and the message says so, instead of erasing the
  other local policies (an audit subcategory line in an unexpected form or listed twice is refused). Each file is
  written in one block without changing its permissions, and leftover temporary files from a crash are removed; the
  original copy of the local policy is checked. Cancelling keeps a value changed or deleted outside deR4Tizer since
  it was applied: deR4Tizer's policy entry is removed and that value is set back after the policy update (the rule
  stays recorded if this fails); a current value that cannot be read (unreadable key, failed read, unexpected type)
  is never taken as deleted: nothing is changed for it and the rule stays recorded; a value set by a stricter rule still applied is not reported as someone else's. If
  uninstall cannot cancel the baseline, its rollback backup is still deleted without `GARDER_DONNEES=1` (known limit). `wevtutil`, `auditpol` and `gpupdate` are started from System32 by
  their full path (A-2-1, baseline first; the rest of the service in the entry above). To be checked in the VM.
- Data (audit of 23 November 2026, batch 5): known secret arguments in command lines (`net use` and `net user`
  passwords, `/pass:`, `/password:`, `--password`, `-Password`, `-Credential`, `ConvertTo-SecureString`, `PGPASSWORD=`
  and similar variables, `user:password@` in an address, and, for the tools that use them only, `/p` and `/rp`
  (schtasks and other remote Windows tools), `-p` (mysql, psexec, sshpass, 7-Zip, RAR), `-pw` (PuTTY tools), `-P`
  (sqlcmd, zip, unzip), `-pass` (openssl), `-u user:password` (curl), `-U user%password` (smbclient)) are masked (`***`) before being stored in the SIEM, in alerts (alert history, syslog
  and API exports, notifications) and in process chains and connections shown by the interface; detection rules still
  read the full command line (A-6-1). The SIEM never deletes the current day's file: beyond a daily cap (1 GB / 30),
  that day's events are counted and not written, the size purge only removes previous days, and a new health finding,
  SAN-013, reports dropped events, the daily cap and size purges (A-6-3). The service log rotates over 5 files
  (`journal.1.txt` to `journal.5.txt`) and each rotation writes the time span of the rotated file (A-8-3). Settings and
  the first-run summary say that reader accounts can read the history of every account (A-6-2).
- Documentation after the audit of 23 November 2026 (done by Claude, so not an independent review): v4.3 is now
  recorded as published with three unmet conditions (no independent review, D4-1 trials, revocation trial after
  certificate expiry); open findings declared as known limits (canaries and OneDrive folder backup, PowerShell forms
  missed by PRC-002 and PRC-005, process chains, SIEM command lines, local Group Policy, install folder, domain-joined
  computers); threat model updated (date, signing workstation, service restart, pipe availability); NDR, DPI and IDS/IPS
  marked experimental in the roadmap; uninstall the 4.3 test build before installing the signed v4.3.
- Installer license: says that the released installer and programs are signed (Certum certificate) and that only a build you compile
  yourself shows "unknown publisher"; the v4.3 installer still said the binaries were not signed.

## 4.3 · 2026-11-23

First signed release (tag `v4.3`, commit `46243f7`): executables and MSI signed with the Certum certificate (key
pinned in the service), then batch 3d passed in the test VM on this signed MSI, with Microsoft Defender fully active
(all scenarios passed, no detection). Published before the deferred D4-1 trials (interface restart in a Remote Desktop
session and on fast user switching), which remain to be run (README, "Known limits"). Builds 4.2 and 4.3 installed by
hand earlier were unsigned test builds and do not update on their own (README, "Known limit").

Main changes since the unsigned test build 4.3, most recent first:

- Local signing: `signer-version.ps1` no longer stops when reading the MSI version (the path built by `Join-Path`
  was refused by the Windows Installer COM call). Found by the signing rehearsal on a private copy; the CI now reads
  the version of the MSI it builds.
- PRC-002 (obfuscated or downloading PowerShell) now carries T1027 Obfuscated files or information only when an
  obfuscation pattern was seen (`-EncodedCommand` with a long payload, `FromBase64String`); a download, a string
  execution or a hidden window carries T1059.001 PowerShell alone. Its behaviour code names the patterns seen, so an
  exception set on a PRC-002 alert stops applying, once.
- When the exceptions file could not be loaded at startup, the Health page says so ("Exceptions", in memory only)
  and setting an exception says it will be lost when the service restarts; a malformed file that could not be set
  aside is never overwritten. The PRC-003 behaviour code names every tool seen, like its techniques (exceptions set
  on a two-tool alert stop applying, once).
- Local signing: before signing, `signer-version.ps1` checks that the certificate's key is one of the keys compiled
  into the service (the compiled value is joined to the build artifact and found again inside the executable), so a
  release that installed machines would refuse can no longer be signed.
- Alerts carry only the ATT&CK technique actually observed: PRC-003 the technique of the tool seen (certutil T1105,
  bitsadmin T1197, mshta, regsvr32 and rundll32 T1218, wmic T1047), PER-001 and PER-002 the technique of the startup
  entry type (Run key T1547.001, service T1543.003, scheduled task T1053.005, WMI subscription T1546.003); RES-002 and
  RES-003 keep T1071.001 and DNS-001 T1071.004 only. The ATT&CK map does not change. The PRC-003 behaviour code now
  names the tool whose pattern matched, not the first tool name seen in the command line: an exception set on such an
  alert can stop applying (the alert comes back).
- Exception fingerprints no longer depend on ATT&CK techniques or advice: they use the rule and a stable behaviour
  code set by the code that raises the alert (tool seen, startup entry type, connection indicators, IDS rule…), so
  editing the technique tables or moving to a new ATT&CK version no longer voids any exception. Exceptions from the
  previous fingerprint format cannot be converted: they are kept aside, counted, and shown in the Health page
  ("Exceptions" line, to set again, cleared by "Clear exceptions from a previous version" in the settings), never
  dropped silently; the old file is copied aside before the migration. Known limit: going back to an older build
  erases the exceptions set in the new format (their alerts come back).
- ATT&CK technique taken from the detection rule (one table next to the rule registry, ATT&CK v20.1), never from words
  in the alert text; attack chains carry the techniques of their own signals instead of a default one; an alert can
  carry several techniques, each translated in the interface.
- Process rules without Sysmon: PRC-001 to PRC-005 and process chains read the Security log's process creation events
  (4688), which carry the command line and the parent even after a short-lived program has exited; WMI is used only
  when this audit is off. New collection "Process creation auditing (4688)" in the Health page (active, partial when
  the command line is missing, disabled or unavailable, with the WMI fallback stated); one alert per process creation
  whatever the source.
- ATT&CK map of the "ransomware and opportunistic intrusion, small organisation" profile published
  (`docs/validation/carte-attack.md`, ATT&CK v20.1).
- Response register (`reponses.json`): an administrator's command waits for its copy to be written only after releasing
  the monitor lock, so a slow disk no longer delays the monitoring cycle.
- Canary files: a known, signed backup tool is spared only if its folder can be written to by administrators, SYSTEM,
  TrustedInstaller or services alone, and it runs as SYSTEM or an elevated administrator; sync clients running under
  the user's account (OneDrive, Dropbox, Box...) are no longer listed as known and are suspended if they touch a canary
  file; checked in a test VM with real permissions and tokens.
- Elevated confirmation: the publisher shown is read from the signature check itself, never by reading the file again;
  checked in a test VM for a signed and an unsigned program.
- Release signature check: the certificate chain must build with no error (or only "expired" when timestamped); the
  check script is run by the CI on real test packages.
- `reponses.json` that cannot be read is never overwritten; it is written by a dedicated thread.
- README and project page: real screenshots of the current interface, taken in the test VM, including a critical alert
  raised by a harmless demo attack.
- Release workflow: nothing is published unless the MSI and both executables carry a valid, timestamped signature from
  a pinned key; the tag name is validated and never inserted into a script; approval required on publishing.
- Security baseline review (November 2026): the rollback copy is written and read back before any change; a computer
  whose management cannot be read is treated as managed (read-only); Defender rules count as compliant only when
  Defender actually applies them ("no effect" state); LSA protection without the UEFI lock (Windows 11 22H2 or later);
  event logs are never shrunk; reverting restores the original values (checked rule by rule in a test VM); side effects
  (Remote Desktop, UAC prompts, guest shares) are stated before applying, and the full profile leaves Remote Desktop on
  when it is in use.
- Messages and logs: every form of a user profile path is masked.

Earlier work (phases 1 to 7, interface redesign, Kali lab campaign) is described in the README roadmap and in
[docs/validation/](docs/validation/).
