# Triage 03: rule 100100

- Alert: rule 100100, level 12, New user added to the system and then to group sudo within 120 s.
- Time (UTC): 2026-12-10 11:58:58 (two alerts)
- Host: lab-victim (192.0.2.10)
- Evidence: evidence/03-new-sudo-user-100100.json; evidence/03-context.log (all lab-victim alerts, 2 min before first to 2 min after last)
- Verdict (true or false positive): Benign true positive.
- Severity: High. A new local account was created and added to group sudo within about one second, which gives it root-equivalent access.
- ATT&CK technique: T1136.001 Create Account: Local Account; T1098.007 Account Manipulation: Additional Local or Domain Groups (ATT&CK content v20.1, checked on attack.mitre.org 2026-12-14).
- Action: No containment. Treat the two alerts as one event (one usermod logs the group and shadow-group change); labtest was deleted at 11:59:31, and the cleanup check (checks/check_rules.sh c5) run after the tests found no labtest user on lab-victim.
- Escalate or close: Close.
- Reasoning: I see labadmin run 'sudo useradd -m labtest' at 11:58:57 (rules 5901 and 5902) and 'sudo usermod -aG sudo labtest' at 11:58:58, and rule 100100 fired twice, on the group and shadow-group lines of that one usermod. labadmin then ran 'sudo userdel -r labtest' at 11:59:31 (rule 5903), and no login by labtest appears in the window. The sequence falls in the window of the live check of 100100 (checks/check_rules.sh c3 r1), whose benign case is the later useradd at 12:00:06 followed by a 'users' group addition that raised no 100100. I could not confirm who is behind 192.0.2.99, the source of labadmin's public-key sessions.
