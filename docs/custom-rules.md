# Custom Wazuh rules

Seven custom rules in `rules/local_rules.xml` (deployed as
`/var/ossec/etc/rules/local_rules.xml` on the Wazuh 4.14.11 server, group
`local,custom,`, ids 100100–100299). Each builds on a rule from the shipped
ruleset and is tested two ways:

- **Unit cases** (`tests/rules/r*.cases`) run through `wazuh-logtest` on the
  server by `checks/check_rules.sh c2`. The log lines are real lines from the lab's own
  attack traffic (for the Suricata rules, `eve.json` alert lines with
  addresses replaced by documentation addresses and HTTP URLs redacted); a few
  benign variants change one value of a real line.
- **Live test** by `checks/check_rules.sh c3`: the attack runs on the victim (host
  rules) or from `lab-attacker` (network rules), then a benign action at least
  60 s later, or longer when a Suricata threshold window applies. The check passes only if the custom rule
  id is alerted for the victim within [start, end + 20 s] of the attack and not
  within the same interval of the benign action.

ATT&CK ids and names were checked on attack.mitre.org (ATT&CK content v20.1).

## Rules

| Rule | Level | Builds on | Log source | ATT&CK (v20.1) | Attack that triggers it | Benign case that must stay quiet | Measured latency |
|---|---|---|---|---|---|---|---|
| 100100 | 12 | 2947 (user added to group sudo) after 5902 (new user added) within 120 s | journald (`useradd`, `usermod`) | T1136.001 Create Account: Local Account; T1098.007 Account Manipulation: Additional Local or Domain Groups | `useradd -m labtest && usermod -aG sudo labtest` | New user added to group `users`; new user added to `sudo` 150 s after creation (2947 fires, 100100 does not) | under 1 s |
| 100110 | 8 | 2832 (crontab entry changed), target not root | journald (`crontab`) | T1053.003 Scheduled Task/Job: Cron | `echo '* * * * * /bin/true' \| crontab -u labtest -` | `crontab -u labtest -l`; root's own crontab (`REPLACE (root)`) stays with 2833 | under 1 s |
| 100120 | 10 | 554 (file added) or 550 (checksum changed) on a persistence path | FIM (syscheck, real time) | T1053.003 Scheduled Task/Job: Cron; T1543.002 Create or Modify System Process: Systemd Service; T1037.004 Boot or Logon Initialization Scripts: RC Scripts | `echo '* * * * * root /bin/true' \| tee /etc/cron.d/labtest` | `touch /etc/labtest-benign.conf` (554 fires, 100120 does not) | under 1 s |
| 100121 | 9 | 550 (checksum changed) on `/etc/hosts` or `/etc/resolv.conf` | FIM (syscheck, real time) | T1565.001 Data Manipulation: Stored Data Manipulation (same id as rule 550) | Marker line appended to `/etc/hosts` | Line appended to `/etc/labtest-benign.conf` | under 1 s |
| 100130 | 8 | 86601 (Suricata alert), `alert.signature` starts with `ET SCAN NMAP -sS window` | Suricata `eve.json` | T1046 Network Service Discovery | `nmap -sS -p 1-1000 -T4` from `lab-attacker` | One SSH connection attempt from `lab-attacker` | under 1 s |
| 100131 | 8 | 86601, `alert.signature` is exactly `ET SCAN Potential SSH Scan` (sid 2001219) | Suricata `eve.json` | T1046 Network Service Discovery | Eight SSH connection attempts from `lab-attacker` | One SSH connection attempt; the `OUTBOUND` variant (sid 2003068) on the same packet stays at 86601 | 2.3 s |
| 100200 | 0 | 86601, signature `ET USER_AGENTS Go HTTP Client User-Agent` or `ET INFO Go-http-client User-Agent Observed Outbound`, and `dest_ip` exactly `169.254.169.254` (Google's fixed link-local metadata server address) (anchored, dots escaped) | Suricata `eve.json` | none (suppression) | Guest-agent polling of the metadata server (not alerted) | `curl -A "Go-http-client/1.1"` from the victim to a temporary HTTP server on `lab-attacker` stays at 86601 | — |

100130 and 100131 use T1046 (ATT&CK content v20.1). The SSH signature counts
SYN packets to port 22 (five from one source within 120 s); it cannot see
whether a login was attempted, so Brute Force (T1110) would claim more than the
alert shows, and Active Scanning (T1595.001) describes scanning from outside
before access. Discovery of a reachable SSH service from inside the network is
what the signature records.

Suricata thresholds limit how often these signatures fire: the four
`ET SCAN NMAP -sS window` signatures alert at most once per destination per
60 s, and `ET SCAN Potential SSH Scan` at most once per source per 120 s. Tests
of the same signature are spaced by the window plus 30 s; a repeat inside the
window is held back by Suricata and never reaches Wazuh.

Persistence paths for 100120: `/etc/cron.d`, `/etc/cron.daily`,
`/etc/cron.hourly`, `/etc/cron.weekly`, `/etc/cron.monthly`, `/etc/crontab`,
`/etc/systemd/system`, `/etc/init.d` and `/etc/rc.local`. The rule matches the
decoded `file` field, which the alert stores as `syscheck.path`.

Latency is the alert timestamp on the server minus the action's start time on
the victim (or on `lab-attacker` for 100130 and 100131), from one recorded live run
of each rule. The clocks were not compared, so values under a second are given
as "under 1 s".

## Test coverage

| Rule | Unit cases (wazuh-logtest) | Live test |
|---|---|---|
| 100100 | 1 positive, 3 benign (sudo add alone, other group, 150 s gap) | Fired on the attack; quiet on both benign actions |
| 100110 | 2 positive (labtest, a user name that starts with "root"), 1 benign (root) | Fired on the attack; quiet on the benign action |
| 100120 | none: live only | Fired on the attack; quiet on the benign action |
| 100121 | none: live only | Fired on the attack; quiet on the benign action |
| 100130 | 2 positive (window 1024; window 2048, derived), 2 benign (SSH Scan line gives 100131, not 100130; SSH Scan `OUTBOUND` line stays at 86601) | Fired on the scan; quiet on one SSH attempt |
| 100131 | 1 positive, 2 benign (`OUTBOUND` variant, nmap line) | Fired on eight SSH attempts; quiet on one |
| 100200 | 2 positive (both signatures to the metadata server), 7 benign (both signatures and the `Inbound` one to another host; another signature to the metadata server; three derived addresses testing the anchors and escaped dots) | Go user agent to `lab-attacker` gave 86601 and no 100200 |

`wazuh-logtest` decodes text log lines. An agent's FIM event is not a text log
line, and a FIM alert's text fed to it matches no decoder, so 100120 and 100121
are tested only live.

Each check was also broken once on purpose (a duplicate rule id, a broken
regex in 100110, a wrong expected rule id, a rules file whose hash differs from
the deployed one); each break made its check fail. The Suricata rules were
broken the same way: 100130 narrowed to window 1024, 100131 without its end
anchor, 100200 with its address unanchored and unescaped, and 100200 without the
`dest_ip` condition. Each break made `checks/check_rules.sh c2` fail.

## Metadata-server noise before and after 100200

Two 20-minute windows with no tests running, counting the two Go user-agent
signatures to the metadata server by the `eve.json` event timestamp:

| Window | Rules deployed | Length | `eve.json` (victim) | `alerts.json` (server) |
|---|---|---|---|---|
| Before | without 100200 | 20 min | 12 (6 + 6) | 12 (all 86601) |
| After | with 100200 | 20 min | 6 (3 + 3) | 0 |

The guest agent's polling rate differed between the windows; the point of the
comparison is that every event still reaches `eve.json` and none becomes a
Wazuh alert.

## Known limits

- **100100 correlates per agent and log source, not per user.** `useradd` and
  `usermod` log the account name in different decoded fields, so the rule uses
  `same_location`: any new user followed by any sudo-group addition on the same
  agent within 120 s fires it. A sudo addition more than 120 s after account
  creation is not caught.
- **One `usermod` writes two log lines.** Adding a user to a group logs the
  change to the group and to the shadow group (`add 'labtest' to group 'sudo'`
  and `add 'labtest' to shadow group 'sudo'`), so 100100 alerts twice for one
  action.
- **100120 and 100121 depend on real-time FIM on `/etc`.** With the default
  scheduled scan (every 12 hours) a change is reported late or, if an agent
  restart's scan takes it as the new baseline, not at all.
- **`/etc/resolv.conf` is a symbolic link on Ubuntu** (to the systemd-resolved
  stub file under `/run`). Changes made through the link to the target are not
  seen by FIM on `/etc` unless symbolic links are followed; only replacing the
  link itself is.
- **The benign case for 100121 creates a new file (rule 554),** so it shows the
  rule ignores other files under `/etc`, not that it ignores a checksum change
  on another existing file.
- **100200 hides a malicious Go client talking to the metadata server.** Any
  process on the victim that uses Go's default user agent and requests the
  metadata server (for example to read a service-account token) is silenced at
  the Wazuh level. The event remains in `eve.json` on the victim. A client that
  sets another user agent was never matched by these signatures in the first
  place.
- **100131 counts SYNs, not logins, and tracks by source.** Each IAP SSH
  session to the victim is also a SYN to port 22 from the IAP range, so five
  administrative sessions from one IAP address within 120 s would fire it. In
  the test session every SSH Scan alert came from `lab-attacker` (3 from
  `lab-attacker`, 0 from IAP, 0 from other sources), so it was not tuned.
- **One alert per threshold window.** A scan repeated within 60 s (nmap) or
  120 s (SSH) of the last alert from the same destination or source produces no
  new alert; Wazuh cannot see what Suricata held back.
- **Package upgrades fire 100120.** Unattended upgrades on the victim
  (2026-12-10, 19 packages) wrote `*.dpkg-new` files under `/etc/init.d`, and
  100120 alerted on three of them (dbus, iscsid, open-iscsi). The same upgrade
  run restarted the Wazuh agent twice. Not tuned.
- **Only the window 1024 nmap signature was seen live.** The 2048 case is a
  derived unit case; the other window values depend on the scanner's TCP window.
- **No command auditing.** The rules see the logs and file changes the actions
  leave behind, not the commands. A crontab written directly into
  `/var/spool/cron/crontabs` produces no `crontab` log line and is outside FIM.
