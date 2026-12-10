# Attack tests: predictions vs. Wazuh detections

This note records a set of harmless attacks run against the lab (one Ubuntu
victim running a Wazuh 4.14.11 agent and Suricata, one attacker VM, one Wazuh
server), each with an outcome predicted from the shipped ruleset *before* the
attack and then compared with what Wazuh actually alerted on. The aim is to see
which techniques the out-of-the-box configuration catches, which it misses, and
why. It is the baseline before any custom rule was written; the custom rules
built on these results are described in [custom-rules.md](custom-rules.md).

ATT&CK technique ids below are the ones **Wazuh reports** in each rule's
`rule.mitre.id`. Wazuh 4.14.11 does not state which ATT&CK version its ids
follow, so they are given as-is.

## Results

| Test | ATT&CK (as Wazuh reports) | What was run | Predicted | Observed | Wazuh rule id / level | Suricata signature | Latency (s) | Why missed |
|---|---|---|---|---|---|---|---|---|
| T1 | T1110.001, T1021.004; T1110 | SSH invalid-user loop (×8) from the attacker | FIRED | FIRED | 5710 / 5, 5712 / 10 | — (also ET SCAN Potential SSH Scan via 86601 / 3) | 1.7 | — |
| T2a | — | `nmap -sS -p 1-1000 -T4` (default ruleset, from the setup scan; not rerun) | MISSED | MISSED | none | — | — | The four `ET SCAN NMAP -sS window` rules ship commented out in ET Open, so a plain SYN scan matches no enabled rule |
| T2b | — | Same scan after enabling those four rules | FIRED | FIRED | 86601 / 3 | ET SCAN NMAP -sS window 1024 | 1.8 | — |
| T3 | T1136 | `useradd -m labtest` then `usermod -aG sudo labtest` | FIRED | FIRED | 5901 / 8, 5902 / 8, 2947 / 5 | — | 2.3 | — |
| T4 | T1548.003 | `sudo -u labtest whoami` | FIRED | FIRED | 5407 / 3 | — | 1.3 | — |
| T5 | T1053.003 | `crontab -u labtest` and write `/etc/cron.d/labtest` | FIRED | FIRED | 2832 / 5 | — | 1.3 | Fired on the crontab change. The `/etc/cron.d/labtest` half is a FIM gap: the file write produces no log line and FIM on `/etc` was scheduled, so that half was not alerted |
| T6a | — | `touch /etc/labtest-fim.conf`; append a line to `/etc/hosts` (default FIM) | MISSED | MISSED | none | — | not reported (checked for 441 s) | Scheduled FIM: syscheck frequency 43200 s and `/etc` not real-time. Neither change alerted before T6b; the start scan after the agent restart recorded them as baseline without an alert |
| T6b | T1565.001; T1070.004, T1485 | Same kind of change after enabling real-time FIM on `/etc` | FIRED | FIRED | 550 / 7, 553 / 7, 554 / 5 | — | under 1 s | — |
| T7 | — | Atomic Red Team T1087.001: `groups; id` | MISSED | MISSED | none | — | — | No command-execution log (no command auditing); no rule matches account enumeration via these commands |
| T8 | — | Atomic Red Team T1070.003: clear shell history in the current shell | MISSED | MISSED | none | — | — | Shell-local, writes nothing to disk; the osquery history rule needs osquery, which is not installed |
| T9 | — | Atomic Red Team T1082: `hostname` | MISSED | MISSED | none | — | — | Read-only, produces no log line; no rule matches it |

Every predicted outcome matched the observed one. The three missed host-based
techniques (T7–T9) are discovery or in-memory actions that leave no log the
loaded configuration reads; catching them would need command-execution auditing,
which was deliberately out of scope for the baseline.

## Method notes

T3, T4 and T5 ran 12 to 17 s apart, so their observation windows (start to
end + 60 s) overlapped and alerts from T4 and T5 also fell inside T3's and T4's
windows. The table attributes each alert to the latest test start before it
and reports latency as the offset from that test's own start: 2832 belongs to
T5 (+1.3 s), not to T4. Every predicted rule id appeared at its own test's
offset.

## Changes made to the victim

- **Suricata `EXTERNAL_NET` set to `any`** (set during setup). The attacker
  sits inside the victim's own network, so scan rules written for
  `EXTERNAL_NET` traffic would otherwise never match.
- **Four `ET SCAN NMAP -sS window` rules enabled** through
  `/etc/suricata/enable.conf` (a single `re:` entry) and `suricata-update`.
  These ship commented out in ET Open; enabling them is what turned the SYN scan
  from a miss (T2a) into a detection (T2b). Only the `window 1024` signature
  fired for this scan, because that was the TCP window the probe used; the
  2048/3072/4096 variants match other window values.
- **Real-time file integrity monitoring enabled** by adding `realtime="yes"`
  to the existing syscheck directories entry. That entry lists `/etc`,
  `/usr/bin` and `/usr/sbin` in one directive, so all three are real-time. With the default
  (scheduled) setting a change under `/etc` is only noticed at the next
  scheduled scan; with real time it alerts within about a second (T6a vs. T6b).

All test artifacts (the `labtest` user, its crontab, `/etc/cron.d/labtest`,
`/etc/labtest-*` files and the appended `/etc/hosts` lines) were removed
afterwards; `/etc/hosts` was restored to its original checksum. The two Suricata
changes and the real-time FIM change were left in place.
