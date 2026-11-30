# Builds the ATT&CK matrix of index.html from docs/validation/carte-attack.md (main).
# Usage: python -I attack-matrix.py <carte-attack.md> <index.html> "<date of the map>"
# Fails on a missing, unused or outdated short text (TEXTES), on an unknown status, on a row that cannot be read, or if the counts differ from the "Assessment" table.
import hashlib, html, re, sys
from collections import Counter

carte, page, date = sys.argv[1:4]
t = open(carte, encoding="utf-8").read().replace("\r\n", "\n")
corps = t[t.index("## The map"):t.index("## Assessment")]

# class, word shown in the cell, row of the "Assessment" table
STATUTS = [
    (r"^Lab-tested, consolidated", "g2", "proven (10/10)", "Lab-tested, consolidated"),
    (r"^Lab-tested, in part", "g1", "detected, in part", "Lab-tested, not consolidated"),
    (r"^Lab-tested", "g1", "detected", "Lab-tested, not consolidated"),
    (r"^Partial", "o", "seen in part", "Partial"),
    (r"^Rule, (not tested|lab-tested)", "o", "rule, not tried", "Rule, not tested"),
    (r"^Seen without alert", "o", "seen, no alert", "Seen without alert"),
    (r"^Defect fixed", "o", "fixed, to retry", "Open defect (T1136.001)"),
    (r"^Prevention only", "n", "blocked only", "Prevention only"),
    (r"^No rule", "r", "no rule", "No rule"),
    (r"^Out of reach", "n", "out of reach", "Out of reach"),
]
SIGNE = {"g2": "✔✔", "g1": "✔", "o": "◐", "r": "✕", "n": "·"}


# Short text of each row: identifiers, fingerprint of the row of the map it was written from, Detects, Tested (empty:
# computed from the status), Not yet. A row of the map that changed stops the script: read it again, correct the text,
# then replace the fingerprint it prints.
TEXTES = {
    "T1566.001": ("07112bd497", "an Office document that starts a script interpreter", "", "a trial in the campaign"),
    "T1566.002": ("c67155403b", "a lookup of a domain on a threat list", "in the lab, a few trials", "domains that are not on a list"),
    "T1133": ("2018b44f85", "Internet sessions and incoming connections, Remote Desktop turned on, a port opened on the router", "", "10 trials"),
    "T1078.003": ("85bb71cdf7", "a session opened after failed attempts, or from an Internet address", "in the lab, a few trials", "a logon without failures from the local network"),
    "T1091": ("3b1ecd9dae", "nothing; the security baseline blocks it", "", "a rule for programs run from a removable drive"),
    "T1059.001": ("f692248811", "encoded and download-and-run commands", "in the lab, with Sysmon only", "script content (only the command line is read), renamed copies without Sysmon"),
    "T1059.003": ("5c354908e7", "a suspicious chain of programs that includes it", "", "script content (only the command line is read), renamed copies without Sysmon"),
    "T1059.005 / .007": ("952c8dcc0b", "an Office document that starts a script", "", "scripts started in another way"),
    "T1204.002": ("6266b84a0a", "an Office document that starts an interpreter, a suspicious chain, a first Internet connection", "", "a trial in the campaign"),
    "T1047": ("64c82fc44d", "a process created with the wmic command", "", "a trial, and programs started by the WMI service"),
    "T1053.005": ("2087d02c1e", "a new scheduled task", "", "other ways to write a task"),
    "T1569.002": ("8eb72b941b", "a service installed from a suspicious location", "in the lab, a few trials, in part", "a service started from a system folder"),
    "T1218": ("b3086462ba", "misuse of Windows tools such as certutil, mshta or rundll32", "", "a trial, and the installutil tool"),
    "T1547.001": ("66d78b52f1", "a new program in the Run keys or the Startup folder", "in the lab, 10 out of 10 (Run key only)", "a trial of the Startup folder"),
    "T1543.003": ("8b21b12a3f", "a new service, or one installed from a suspicious location", "in the lab, a few trials, in part", "10 trials"),
    "T1546.003": ("0e7b4c5b98", "a new WMI subscription", "", "a trial in the campaign"),
    "T1136.001": ("8655d75099", "a new administrator account", "in the lab before a fix, where another alert fired", "a trial after the fix"),
    "T1098": ("14ab592ba5", "an account added to the administrators", "", "10 trials"),
    "T1176.001": ("c5537cf5bb", "a new browser extension", "", "a trial in the campaign"),
    "T1197": ("7b52f62685", "download jobs created with bitsadmin", "", "jobs created from PowerShell"),
    "T1548.002": ("481537688f", "nothing; the security baseline sets the strictest prompt", "", "a rule for the known bypasses"),
    "T1068": ("cbae564e6f", "a known vulnerable driver, present or installed", "", "a trial in the campaign"),
    "T1055": ("a5efe4ba28", "nothing", "", "not feasible without a driver or a sensor the project refuses"),
    "T1685": ("aaf5644749", "Defender turned off, weakened or given an exclusion", "", "a trial: the project never weakens Defender, even in a VM"),
    "T1685.001": ("c7668126ab", "event logging weakened", "", "10 trials"),
    "T1686.003": ("f6813706d4", "firewall rules added, changed or all deleted", "", "a trial in the campaign"),
    "T1685.005": ("c1f0bd173f", "a cleared event log", "", "10 trials"),
    "T1112": ("617bb9ce80", "changes to the security settings and startup entries it tracks", "", "any other registry change"),
    "T1027": ("19e7284b84", "encoded commands", "in the lab, with Sysmon only", "script content (only the command line is read)"),
    "T1036": ("a743749b94", "nothing; unsigned programs are only labelled", "", "copied or renamed system tools"),
    "T1110": ("83c9eb4f1e", "a series of failed passwords", "", "nothing missing in this scenario"),
    "T1555.003 / T1539": ("2f58657bd7", "another program reading browser secrets, a browser started in remote debugging", "", "10 trials"),
    "T1003.001": ("b5b2675607", "one dump command only; direct access raises no alert", "in the lab, direct access seen by Sysmon without alert", "a rule for direct access, a trial of the dump command"),
    "T1003.002": ("0fd69dba78", "nothing", "", "copies of the password database"),
    "T1557.001": ("83e3db31c9", "spoofed name answers on the local network", "", "10 trials, and passive NetBIOS"),
    "T1557.002": ("eedd291ce2", "ARP spoofing on the local network", "", "10 trials"),
    "T1046": ("98f62d5f42", "nothing", "in the lab, not detected", "a rule reading the firewall log"),
    "T1087, T1018, T1135": ("1147232299", "nothing", "", "a score for discovery commands"),
    "T1021.001": ("14e7d22345", "a session from an Internet address, Remote Desktop turned on", "", "a session from the local network"),
    "T1021.002": ("a8140bb56e", "a session from an Internet address", "in the lab, a few trials", "access to the shares themselves"),
    "T1570": ("7ca222dbe5", "nothing", "", "a program written to an administrative share"),
    "T1560.001": ("220d5e155b", "nothing", "", "archiving of user folders from the command line"),
    "T1123, T1125": ("698a5cdcbb", "a program using the camera or microphone for the first time", "", "a trial in the campaign"),
    "T1056.001": ("1754eee769", "nothing", "", "not feasible without a driver or a sensor the project refuses"),
    "T1071.001": ("ad3f1e15b4", "listed addresses, suspicious or first connections of a program, regular beacons", "", "10 trials, and a first trial of beacons"),
    "T1071.004": ("83b15f482e", "a lookup of a domain on a threat list, DNS tunnelling (experimental)", "in the lab, a few trials (listed domain only)", "a trial of DNS tunnelling"),
    "T1105": ("98e4ecefc9", "the connection, and downloads by misused Windows tools", "in the lab, a few trials (connection only)", "the content, and a trial with Windows tools"),
    "T1219": ("8ec4173a63", "a remote control tool running", "", "a trial in the campaign"),
    "T1572, T1090": ("4b959e8118", "the ngrok tunnel, by its program name", "", "other tunnels, a renamed one, a trial"),
    "T1041": ("dea2984f07", "a suspicious connection, not the volume sent", "in the lab, a few trials", "the volume sent by each program"),
    "T1567.002": ("c13ce9fc5d", "nothing", "", "cloud copy tools and unusual uploads"),
    "T1486": ("668ec1685f", "a program touching a canary file, then suspended", "", "10 trials"),
    "T1490": ("131c23a8f3", "commands that delete backups", "", "a trial in the campaign"),
    "T1489": ("f3e10f6e46", "security services stopped", "", "several services stopped in a row"),
}
ESSAIS = {"g2": "in the lab, 10 out of 10", "g1": "in the lab, a few trials"}


def texte(s):
    s = html.escape(s.strip().replace("\\|", "|"), quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    return re.sub(r"\*\*([^*]+)\*\*", r"\1", s)


tactiques, comptes, classes, perimes = [], Counter(), Counter(), []
for l in corps.split("\n"):
    if l.startswith("### "):
        tactiques.append((l[4:].strip(), []))
    elif l.startswith("| T1"):
        cases = [c.strip() for c in re.split(r"(?<!\\)\|", l)[1:-1]]
        if len(cases) != 4:
            sys.exit(f"row not read: {l[:80]}")
        tech, regle, statut, manque = cases
        m = re.match(r"^(T\d{4}(?:\.\d{3})?(?:\s*[,/]\s*(?:T\d{4}(?:\.\d{3})?|\.\d{3}))*)\s+(.+)$", tech)
        if not m:
            sys.exit(f"technique not read: {tech}")
        nu = statut.replace("*", "")
        for motif, classe, mot, ligne in STATUTS:
            if re.match(motif, nu):
                break
        else:
            sys.exit(f"unknown status: {statut}")
        empreinte = hashlib.sha256(l.strip().encode()).hexdigest()[:10]
        if m[1] not in TEXTES or TEXTES[m[1]][0] != empreinte:
            perimes.append(f"{m[1]}: {empreinte}")
            continue
        _, detecte, essai, reste = TEXTES[m[1]]
        comptes[ligne] += 1
        classes[classe] += 1
        tactiques[-1][1].append((m[1], m[2], classe, mot, detecte, essai or ESSAIS.get(classe, "not tested yet"), reste))

if perimes:
    sys.exit("short text missing or written from another version of the row: " + " ; ".join(perimes))
vus = {x[0] for _, lignes in tactiques for x in lignes}
if set(TEXTES) != vus:
    sys.exit(f"short text without a row: {set(TEXTES) - vus}")

total = sum(comptes.values())
bilan = t[t.index("## Assessment"):]
bilan = bilan[:bilan.index("\n## ", 3)]
attendu = {a.strip(): int(n) for a, n in re.findall(r"^\| ([^|*]+?) \| (\d+) \|$", bilan, re.M)}
if dict(comptes) != attendu:
    sys.exit(f"counts differ from the Assessment table: {dict(comptes)} / {attendu}")

LEGENDE = [
    ("g2", "Proven (10/10)"),
    ("g1", "Detected"),
    ("o", "Partial"),
    ("r", "No rule"),
    ("n", "Out of scope"),
]
o = ['<!-- ATTACK MATRIX: generated by attack-matrix.py, do not edit by hand -->',
     '  <section id="attack">', '    <div class="wrap">',
     '      <p class="eyebrow">Attack campaign</p>',
     '      <h2>What was detected, technique by technique</h2>',
     f'      <p class="section-lead">{total} rows of MITRE ATT&amp;CK® chosen for ransomware and opportunistic intrusion on a small organisation’s Windows workstation, not the whole of ATT&amp;CK. Open a cell for details.</p>',
     '      <div class="am-bar" aria-hidden="true">' + "".join(f'<i class="{c}" style="flex:{classes[c]}"></i>' for c, _ in LEGENDE) + '</div>',
     '      <ul class="am-key">']
for c, mot in LEGENDE:
    o.append(f'        <li class="{c}"><span aria-hidden="true">{SIGNE[c]}</span><b>{classes[c]}</b> {mot}</li>')
o += ['      </ul>',
      '      <p class="am-note" style="margin:-14px 0 26px">Detected: fewer than 10 trials, or some variants only. Partial: seen in part, or a rule not tried yet. Out of scope: not feasible without a driver, or only blocked by Windows settings.</p>',
      '      <div class="am">']
for nom, lignes in tactiques:
    o.append(f'        <div class="am-tac"><h3>{html.escape(nom)}</h3>')
    for ids, titre, classe, mot, detecte, essai, reste in lignes:
        titre = texte(titre)
        o.append(f'          <details class="am-cell {classe}"><summary><span class="id">{html.escape(ids)}</span><span class="nm">{titre}</span><span class="st"><span aria-hidden="true">{SIGNE[classe]}</span> {mot}</span></summary>'
                 f'<dl><div><dt>Detects:</dt> <dd>{texte(detecte)}.</dd></div><div><dt>Tested:</dt> <dd>{texte(essai)}.</dd></div><div><dt>Not yet:</dt> <dd>{texte(reste)}.</dd></div></dl></details>')
    o.append('        </div>')
o += ['      </div>',
      f'      <p class="am-note">Neither a coverage nor a validation. The trials were carried out by an AI agent in a closed lab, neither human nor independent, on versions before v4.4. <a href="https://github.com/cryptobones-1337/deR4Tizer/tree/main/docs/validation" target="_blank" rel="noopener">Evidence</a>, map of {html.escape(date)}.</p>',
      '      <p class="am-note">Identifiers and names: ATT&amp;CK Enterprise v20.1, sometimes shortened or grouped. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&amp;CK® is a registered trademark of The MITRE Corporation; deR4Tizer is not affiliated with MITRE.</p>',
      '    </div>', '  </section>', '<!-- /ATTACK MATRIX -->']
bloc = "\n".join(o)

CSS = '''  /* ATT&CK matrix (generated block, attack-matrix.py) */
  .am-bar{display:flex; gap:3px; height:12px; margin:0 0 18px}
  .am-bar i{border-radius:3px; background:var(--c)}
  .am-key{list-style:none; padding:0; margin:0 0 30px; display:flex; flex-wrap:wrap; gap:8px 22px; font-size:14.5px; color:var(--muted)}
  .am-key span{display:inline-block; min-width:1.9em; color:var(--c); font-weight:700}
  .am-key b{color:var(--txt)}
  .g2{--c:var(--ok); --f:34%} .g1{--c:var(--ok); --f:13%} .o{--c:#e58a17; --f:22%} .r{--c:var(--danger); --f:15%} .n{--c:var(--faint); --f:10%}
  .am-bar .g1{opacity:.5}
  .am{columns:4; column-gap:16px}
  .am-tac{break-inside:avoid; margin:0 0 22px}
  .am-tac h3{font-size:14.5px; margin:0 0 8px; padding-bottom:6px; border-bottom:1px solid var(--line2)}
  .am-cell{border:1px solid color-mix(in srgb, var(--c) 45%, transparent); border-left:4px solid var(--c); background:color-mix(in srgb, var(--c) var(--f), transparent); border-radius:7px; margin:0 0 6px}
  .am-cell summary{cursor:pointer; list-style:none; padding:7px 10px; display:grid; gap:1px; line-height:1.35}
  .am-cell summary::-webkit-details-marker{display:none}
  .am-cell .id{font-family:var(--mono); font-size:11.5px; color:var(--txt)}
  .am-cell .nm{font-size:13.5px; font-weight:600}
  .am-cell .st{font-size:12px; color:var(--txt)}
  .am-cell dl{margin:0; padding:8px 10px 10px; border-top:1px solid var(--line); font-size:12.5px; line-height:1.45; overflow-wrap:anywhere}
  .am-cell dt,.am-cell dd{display:inline; margin:0} .am-cell dt{color:var(--txt); font-weight:600} .am-cell dd{color:var(--txt)} .am-cell dl div+div{margin-top:3px}
  .am-note{color:var(--muted); font-size:13.5px; max-width:90ch; margin:14px 0 0}
  @media (max-width:980px){ .am{columns:2} }
  @media (max-width:520px){ .am{columns:1} }
  /* /ATT&CK matrix */
'''
p = open(page, encoding="utf-8", newline="").read()
nl = "\r\n" if "\r\n" in p else "\n"
p = p.replace("\r\n", "\n")
p = re.sub(r"  /\* ATT&CK matrix \(generated.*?/\* /ATT&CK matrix \*/\n", "", p, flags=re.S)
p = re.sub(r"<!-- ATTACK MATRIX:.*?<!-- /ATTACK MATRIX -->\n\n", "", p, flags=re.S)
ancre = "  <!-- STATUS -->\n"
if p.count(ancre) != 1 or p.count("</style>") != 1:
    sys.exit("anchor not found in the page")
p = p.replace("</style>", CSS + "</style>").replace(ancre, bloc + "\n\n" + ancre)
open(page, "w", encoding="utf-8", newline="").write(p.replace("\n", nl))
print(total, dict(classes))
