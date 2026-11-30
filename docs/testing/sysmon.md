# Sysmon: trials

2026-11-30, test VM (build 26300), snapshot of the Kali campaign with Sysmon 15.22 and deR4Tizer 4.3, upgraded by the MSI
named, Microsoft Defender active. Not a campaign trial, made by a Claude agent. Each trial: a copy of PowerShell in a
new folder runs a short, harmless encoded command (scenario S-10), five times per case; "detected" means an alert PRC-*
for its PID within 60 seconds. "Renamed" means that the copy is named `outil.exe`.

| Case | signed v4.4 | 805364f (unsigned) | b37100f (unsigned) | 81efb8c (unsigned) | 343ad3e (unsigned) |
|---|---|---|---|---|---|
| Sysmon with event 1 (campaign configuration) | 5/5, three times | 5/5 | not tried | 5/5 | 5/5 |
| Sysmon without event 1, after a restart | **0/5, three times**, shown as "Sysmon", active | 5/5, shown as "Audit 4688" | not tried | 5/5, shown as "Audit 4688" | 5/5, shown as "Audit 4688" |
| Sysmon uninstalled, after a restart | 5/5, twice | 5/5 | 5/5 | 5/5 | 5/5 |
| Sysmon uninstalled, renamed | 0/5 | not tried | 0/5 | 0/5 | 0/5 |
| `docs/sysmon/sysmon-minimal.xml`, after a restart | 5/5 | not tried | 5/5 | 5/5 | 5/5 |
| `docs/sysmon/sysmon-minimal.xml`, renamed | 5/5 | not tried | 5/5 | 5/5 | 5/5 |

Duplicates: in the runs of 81efb8c and 343ad3e, 40 seconds after the last trial of each case, each detected creation had exactly one
PRC-* alert (25 out of 25 in each run) and no CHA-001 alert was present; the same in the run of v4.4 (20 out of 20). Not tried: a
creation that raises two different rules, or one rule at two severities (unit tests only). This count cannot prove the
merging itself: another filter (same program, parent and reason within 24 hours) would hide a duplicate anyway; only unit
tests prove it.

Cost, one reading per case, idle VM apart from the trials, so an order of magnitude and not a comparison. Processor time
of the service about 4.5 minutes after its start (81efb8c, 343ad3e, v4.4): with the campaign configuration 6.9, 8.3 and
6.3 s; with the minimal configuration 8.1, 10.6 and 8.1 s; without Sysmon 6.0, 7.4 and 5.7 s. The two builds differ by
as much as a build and v4.4, without Sysmon too: the noise of one reading hides a small cost. Working set over the run:
27 to 41, 26 to 41 and 22 to 26 MB. The gap with v4.4 also exists without Sysmon (41, 40 and 25 MB), where this change does little:
other changes since v4.4 may explain it, not examined.

The guide was followed by a script, with the licence accepted by an option and not at the prompt. The log of Sysmon kept
the events of the campaign, so that the counts by event after the installation do not show what the minimal
configuration filters.

The commits named are working commits (the merge rewrites them). Unit tests in the build VM: 8e77faa (tests only) 734 passed, 2 failed as expected; 805364f 736 passed, 0 failed; b37100f
(rebased on main) 746 passed, 0 failed; 6b83853 (tests only) 744 passed, 3 failed as expected; 81efb8c 747 passed, 0
failed; 6909765 (tests only) 747 passed, 2 failed as expected; 343ad3e 749 passed, 0 failed. 99a0dac changes two texts of the interface only: not compiled in the VM, left to the CI.

Not measured: Sysmon stopped (Windows refused, to an administrator, the change of its running service: not forced),
Sysmon without event 1 and the audit (4688) off, the cost under load, Sysmon not removed before the installation of the
guide, another version of Sysmon. Detections of Defender listed at the end of the runs: they date from the campaign and
from the restoration of the snapshot, before the installation; the files were not read.
