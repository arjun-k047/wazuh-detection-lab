# Triage 02: rule 100130

- Alert: rule 100130, level 8, Suricata: nmap SYN scan against the host: ET SCAN NMAP -sS window 1024.
- Time (UTC): 2026-12-10 12:10:44
- Host: lab-victim (192.0.2.10)
- Evidence: evidence/02-nmap-syn-scan-100130.json; evidence/02-context.log (all lab-victim alerts, 2 min before first to 2 min after last)
- Verdict (true or false positive): Benign true positive.
- Severity: Low. Reconnaissance only: one probe packet alerted, recorded as allowed, with no follow-on access from the source in the window.
- ATT&CK technique: T1046 Network Service Discovery (ATT&CK content v20.1, checked on attack.mitre.org 2026-12-14).
- Action: No containment. Link the alert to the live check of rule 100130 (checks/check_rules.sh c3 r5, nmap -sS -p 1-1000 -T4 from lab-attacker), described in docs/custom-rules.md.
- Escalate or close: Close.
- Reasoning: I see Suricata signature 2009582 'ET SCAN NMAP -sS window 1024' on a TCP packet from 192.0.2.20 to 192.0.2.10 port 443 at 12:10:44, with action 'allowed', and rule 100130 raised it at level 8. The flow record, taken at alert time, held one 58-byte packet to the server and none yet to the client, and the only later event from 192.0.2.20 in the window is one invalid-user SSH attempt at 12:12:22 (rule 5710). The alert falls in the window of the live check of 100130 (c3 r5), and the 12:12:22 attempt matches that check's single-SSH benign case. I could not confirm how many ports were probed, because Suricata limits this signature to one alert per destination per 60 s, or from the evidence alone that 192.0.2.20 is lab-attacker.
