# Wazuh detection lab

Status: v1 complete (15 December 2026)

A small detection lab on Google Cloud: a Wazuh 4.14.11 server, an Ubuntu victim
running the Wazuh agent and Suricata, and an attacker VM, all in one VPC with no
external IP addresses. Every attack in this repository was self-generated from
the attacker VM or on the victim, against lab machines only. The repository holds
the custom Wazuh rules written from the results, their tests, the check scripts
and the triage reports.

## Architecture

An action is recorded on the victim, collected by the Wazuh agent and matched
against rules on the server. Three of the seven custom rules, from action to alert:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/alert-path-dark.svg">
  <img alt="Diagram: a SYN scan from lab-attacker is matched by Suricata, a new user given sudo is written to the system log, and a new cron file is seen by file integrity monitoring, all on lab-victim. The Wazuh agent sends all three to the Wazuh manager on wazuh-server, which raises alerts 100130 (level 8), 100100 (level 12) and 100120 (level 10)." src="docs/diagrams/alert-path.svg">
</picture>

The three VMs share one VPC network. Administrators reach them through
Identity-Aware Proxy (IAP), and they reach the internet through Cloud NAT:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/network-dark.svg">
  <img alt="Diagram: the administrator connects through IAP by SSH on tcp:22 to lab-attacker, lab-victim and wazuh-server, which have no external IP addresses. lab-attacker sends scans and SSH attempts to lab-victim, lab-victim sends agent events to wazuh-server on ports 1514 and 1515, and all three VMs reach package repositories outbound only through Cloud NAT." src="docs/diagrams/network.svg">
</picture>

Details: [docs/setup.md](docs/setup.md).

## Baseline results

Eleven tests ran against the shipped Wazuh and Suricata rules before any custom
rule was written. Six fired and five were missed. Full table, predictions and
latencies: [docs/attack-tests.md](docs/attack-tests.md).

| Test | What was run | Result | Reason when missed |
|---|---|---|---|
| T1 | SSH invalid-user loop (x8) from the attacker | Fired (5710, 5712) | |
| T2a | `nmap -sS` with the default ruleset | Missed | The `ET SCAN NMAP -sS window` signatures ship commented out in ET Open |
| T2b | Same scan after enabling those signatures | Fired (86601) | |
| T3 | New user added to group sudo | Fired (5901, 5902, 2947) | |
| T4 | `sudo -u labtest whoami` | Fired (5407) | |
| T5 | User crontab and `/etc/cron.d` file | Fired (2832) | The `/etc/cron.d` half was missed: FIM on `/etc` was scheduled, not real time |
| T6a | Change under `/etc` with default FIM | Missed | Scheduled FIM (every 43,200 s), `/etc` not real time |
| T6b | Same change with real-time FIM on `/etc` | Fired (550, 553, 554) | |
| T7 | `groups; id` (account discovery) | Missed | No command-execution logging; no rule matches |
| T8 | Clear shell history in the current shell | Missed | Shell-local, nothing written to disk; osquery not installed |
| T9 | `hostname` | Missed | Read-only, produces no log line |

## Custom rules

Seven rules in [rules/local_rules.xml](rules/local_rules.xml), described with
their tests and limits in [docs/custom-rules.md](docs/custom-rules.md).

| Rule | Detects | ATT&CK |
|---|---|---|
| 100100 | New user added to group sudo within 120 s of creation | T1136.001, T1098.007 |
| 100110 | Crontab replaced for a non-root user | T1053.003 |
| 100120 | File added or changed on a persistence path (cron, systemd units, init scripts) | T1053.003, T1543.002, T1037.004 |
| 100121 | `/etc/hosts` or `/etc/resolv.conf` modified | T1565.001 |
| 100130 | Suricata nmap SYN scan signatures | T1046 |
| 100131 | Suricata SSH scan signature (five SYNs to port 22 from one source) | T1046 |
| 100200 | Noise suppression: the two Go user-agent signatures to the metadata server, set to level 0 | none |

100200 removes the alerts caused by the VM guest agent polling the metadata
server. In a 20-minute window without the rule, the victim's `eve.json` held 12
such events and the server raised 12 alerts (rule 86601). In a 20-minute window
with the rule, `eve.json` held 6 and the server raised 0.

## Triage reports

- [reports/01-ssh-bruteforce.md](reports/01-ssh-bruteforce.md)
- [reports/02-nmap-syn-scan.md](reports/02-nmap-syn-scan.md)
- [reports/03-new-sudo-user.md](reports/03-new-sudo-user.md)
- [reports/04-user-crontab.md](reports/04-user-crontab.md)
- [reports/05-initd-dpkg-new.md](reports/05-initd-dpkg-new.md)

Alert evidence for each report is in [reports/evidence/](reports/evidence/).

Verdicts: true positive means the behaviour happened without authorisation; benign true positive means it happened and was authorised or expected; false positive means it did not happen.

## Dashboard screenshots

Alerts from the 9 and 10 December 2026 attack runs, shown in the Wazuh dashboard; addresses are masked.

![Wazuh Threat Hunting dashboard for 9 to 10 December 2026: alert totals, alert level evolution, top MITRE ATT&CK techniques and top agents](docs/screenshots/02-threat-hunting.png)

Threat Hunting: 6,139 alerts across both days, by level, technique and agent.

![Wazuh MITRE ATT&CK dashboard for 9 to 10 December 2026: alerts over time by technique, top tactics, and tactics and techniques by agent](docs/screenshots/03-mitre-attack.png)

MITRE ATT&CK: the same alerts mapped to tactics and techniques.

![Wazuh events table filtered to rule IDs 100100, 100110, 100120, 100121, 100130 and 100131, listing timestamp, agent, description, level and rule ID](docs/screenshots/04-custom-rules-events.png)

Custom rules: 28 alerts from the six detection rules in this repository.

![Wazuh file integrity monitoring events for paths under /etc on lab-victim, listing path, event type, description, level and rule ID](docs/screenshots/05-fim-integrity-etc.png)

File integrity monitoring: 827 events for paths under `/etc`.

## Reproduce

1. Build the VMs, Wazuh, the agent and Suricata, enable the nmap signatures and
   real-time FIM, and deploy the rules: [docs/setup.md](docs/setup.md).
2. Run the baseline tests: [docs/attack-tests.md](docs/attack-tests.md).
3. Run the checks (each prints one PASS, FAIL or SKIP line per check):
   - [checks/check_infra.sh](checks/check_infra.sh) `all`: account, VMs, firewall, NAT, Wazuh services, agent, sshd alert, repository hygiene.
   - [checks/check_suricata.sh](checks/check_suricata.sh) `all`: HTTPS apt sources, attacker VM, Suricata, agent input, Suricata alerts.
   - [checks/check_attacks.sh](checks/check_attacks.sh) `obs`, `expect`, `clean`: alerts in a test window, prediction comparison, test leftovers.
   - [checks/check_rules.sh](checks/check_rules.sh) `c1` to `c5`: static rule checks, unit cases through `wazuh-logtest`, live tests, deployed-file hash, leftovers.
   - [checks/triage.sh](checks/triage.sh): triage report fields and evidence files.

   The leftover check (`check_attacks.sh clean`, also run by `check_rules.sh c5`)
   compares the victim's `/etc/hosts` hash and syscheck `/etc` entry with
   `runs/baseline-hosts-sha.txt` and `runs/baseline-syscheck-etc.txt`, which are
   not in the repository: after setup and before the first test, save the output
   of `sha256sum /etc/hosts` and of
   `sudo grep -E '<directories[^>]*>[^<]*/etc(,|<)' /var/ossec/etc/ossec.conf | sed 's/^[[:space:]]*//'`
   on `lab-victim` to those two files (until then both comparisons are reported as
   not recorded).

Teardown: stop the three VMs after each session; at the end delete the VMs,
`lab-nat`, `lab-router` and the project SSH key ([docs/setup.md](docs/setup.md#teardown)).

## Limits

- The rules were tested only against the lab's own traffic: one victim, one
  attacker in the same VPC, and the actions listed in the docs.
- Each published latency comes from a single recorded live run, and the VM
  clocks were not compared, so latencies under a second are given as "under 1 s".
- 100120 and 100121 depend on real-time FIM on `/etc`, and 100120 also fires on
  package upgrades that write `*.dpkg-new` files under `/etc/init.d`.
- 100200 also silences a malicious Go client that uses the default user agent
  against the metadata server; the event stays in `eve.json`.
- No command auditing, so discovery commands and in-memory actions (T7 to T9)
  stay invisible.

More in [docs/custom-rules.md](docs/custom-rules.md#known-limits).

## Note on tools

Built with Claude Code and reviewed with Claude. The triage reports were drafted
with Claude Code from the sanitised evidence and reviewed by the author.

## Licence

MIT. See [LICENSE](LICENSE).
