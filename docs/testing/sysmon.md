# Sysmon: trials

2026-11-30, test VM (build 26300), snapshot of the Kali campaign with Sysmon 15.22 and deR4Tizer 4.3, upgraded by the MSI
named, Microsoft Defender active. Not a campaign trial, made by a Claude agent. Each trial: a copy of PowerShell in a
new folder runs a short, harmless encoded command (scenario S-10), five times per case; "detected" means an alert PRC-*
for its PID within 60 seconds, without checking its path: an alert of an earlier trial under the same PID would count too. "Renamed" means that the copy is named `outil.exe`.

| Case | signed v4.4 | 805364f (unsigned) | b37100f (unsigned) | 81efb8c (unsigned) | 343ad3e (unsigned) | f78dc79 (unsigned, two runs) |
|---|---|---|---|---|---|---|
| Sysmon with event 1 (campaign configuration) | 5/5, three times | 5/5 | not tried | 5/5 | 5/5 | 5/5, twice |
| Sysmon without event 1, after a restart | **0/5, three times**, shown as "Sysmon", active | 5/5, shown as "Audit 4688" | not tried | 5/5, shown as "Audit 4688" | 5/5, shown as "Audit 4688" | 5/5, twice, shown as "Audit 4688" |
| Sysmon uninstalled, after a restart | 5/5, twice | 5/5 | 5/5 | 5/5 | 5/5 | 5/5, twice |
| Sysmon uninstalled, renamed | 0/5 | not tried | 0/5 | 0/5 | 0/5 | 0/5, twice |
| `docs/sysmon/sysmon-minimal.xml`, after a restart | 5/5 | not tried | 5/5 | 5/5 | 5/5 | 5/5, twice |
| `docs/sysmon/sysmon-minimal.xml`, renamed | 5/5 | not tried | 5/5 | 5/5 | 5/5 | 5/5, then 30/30 |

Duplicates, counted by PID 40 seconds after the last trial of each case: 81efb8c and 343ad3e, one PRC-* alert for each of
the 25 detected creations; v4.4, 20 out of 20; no CHA-001 in any run. First run of f78dc79: 24 out of 25, one PID with two
alerts, whose detail was not kept. The second run kept it: 48 of 50 detected creations had one, and the two PIDs with two alerts had been
used by an earlier trial (another path, two or more minutes before): one alert per creation. The case of the first run is probably
the same, not proven. This count cannot prove the merging itself: another filter (same severity, program, parent and
reason within 24 hours) would hide a duplicate anyway; only unit tests prove it. Not tried: a creation that raises two
different rules, or one rule at two severities (unit tests only).

Cost, one reading per case and per run, so an order of magnitude and not a comparison; the load of the host was not
controlled, and was high during the last run. Processor time of the service about 4.5 minutes after its start (81efb8c,
343ad3e, f78dc79 twice, v4.4): with the campaign configuration 6.9, 8.3, 8.4, 8.7 and 6.3 s; with the minimal
configuration 8.1, 10.6, 9.9, 10.1 and 8.1 s; without Sysmon 6.0, 7.4, 7.1, 7.9 and 5.7 s. The later builds are higher in
these cases, without Sysmon too, and f78dc79 although its `processus.rs` is that of 81efb8c apart from comments: cause not
examined, so a cost is neither shown nor excluded. Working set over the run: 27 to 41, 26 to 41, 28 to 41, 26 to 43 and
22 to 26 MB. The gap with v4.4 also exists without Sysmon (40 to 43 and 25 MB in the first case without Sysmon): other
changes since v4.4 may explain it, not examined.

The guide was followed by a script, with the licence accepted by an option and not at the prompt. The log of Sysmon kept
the events of the campaign, so that the counts by event after the installation do not show what the minimal
configuration filters.

The commits named are working commits (the merge rewrites them). Unit tests in the build VM: 8e77faa (tests only) 734 passed, 2 failed as expected; 805364f 736 passed, 0 failed; b37100f
(rebased on main) 746 passed, 0 failed; 6b83853 (tests only) 744 passed, 3 failed as expected; 81efb8c 747 passed, 0
failed; 6909765 (tests only) 747 passed, 2 failed as expected; 343ad3e 749 passed, 0 failed. 99a0dac changes two
texts of the interface only: compiled in the build VM with the MSI of 343ad3e, not displayed.

After 343ad3e, its change of the cache (a WMI reading no longer replaced a recent entry) was removed, because it could
lend the command line of a finished process to a new one with the same PID and program. f78dc79 is the code without it:
1470ef4 (tests only) 747 passed, 1 failed as expected; f78dc79 748 passed, 0 failed. A run of f78dc79 was stopped by a
lack of memory on the host, after its first two cases (5/5 and 5/5, not in the table), and replayed whole (the second
run). The branch "Sysmon present" of `tests/integration/installation.ps1` has run nowhere: no Sysmon in the CI.

Not measured: Sysmon stopped (Windows refused, to an administrator, the change of its running service: not forced),
Sysmon without event 1 and the audit (4688) off, the cost under load, Sysmon not removed before the installation of the
guide, another version of Sysmon. Detections of Defender listed at the end of the runs: they date from the campaign and
from the restoration of the snapshot, before the installation; the files were not read.
