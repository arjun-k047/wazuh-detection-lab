# Triage 01: rule 5712

- Alert: rule 5712, level 10, sshd: brute force trying to get access to the system. Non existent user.
- Time (UTC): 2026-12-09 15:11:08
- Host: lab-victim (192.0.2.10)
- Evidence: evidence/01-ssh-bruteforce-5712.json; evidence/01-context.log (all lab-victim alerts, 2 min before first to 2 min after last)
- Verdict (true or false positive): Benign true positive.
- Severity: Medium. Eight SSH attempts for a non-existent user from a host inside the lab network; no successful login from that source in the evidence window.
- ATT&CK technique: T1110 Brute Force (ATT&CK content v20.1, checked on attack.mitre.org 2026-12-14).
- Action: No containment and no account change. Link the alert to test T1 in docs/attack-tests.md; rule 5712 stays as it is.
- Escalate or close: Close.
- Reasoning: I see eight sshd lines 'Invalid user baduser from 192.0.2.20' between 15:11:05 and 15:11:07, and rule 5712 fired on the eighth after seven 5710 alerts. Suricata raised ET SCAN Potential SSH Scan at 15:11:06, and no successful SSH login (5715) appears in the window up to 15:12:42. The alert falls in the window of test T1 in docs/attack-tests.md, which records the activity only as an SSH invalid-user loop of eight attempts from the attacker VM. I could not confirm from the evidence that 192.0.2.20 is lab-attacker, or whether password authentication was offered to these attempts.
