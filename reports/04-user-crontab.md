# Triage 04: rule 100110

- Alert: rule 100110, level 8, Crontab replaced for non-root user.
- Time (UTC): 2026-12-10 12:04:34
- Host: lab-victim (192.0.2.10)
- Evidence: evidence/04-user-crontab-100110.json; evidence/04-context.log (all lab-victim alerts, 2 min before first to 2 min after last)
- Verdict (true or false positive): Benign true positive.
- Severity: Medium. A crontab was installed for a new non-privileged account; the job itself is not in the evidence, so what it would run is unknown.
- ATT&CK technique: T1053.003 Scheduled Task/Job: Cron (ATT&CK content v20.1, checked on attack.mitre.org 2026-12-14).
- Action: No containment. The crontab and the account were removed at 12:06:15. If this recurs outside a test, read the user's file under /var/spool/cron/crontabs to see the job.
- Escalate or close: Close.
- Reasoning: I see labadmin create labtest with useradd at 12:04:34 and in the same second run 'sudo crontab -u labtest -', which logged '(root) REPLACE (labtest)' and fired rule 100110. labadmin listed that crontab at 12:05:42, removed it with 'crontab -r -u labtest' and deleted the account at 12:06:15, and no login by labtest appears in the window. The alert falls in the window of the live check of 100110 (checks/check_rules.sh c3 r2); the /etc/cron.d/labtest write at 12:06:31 raised its own 100120 alert and belongs to the next check (c3 r3). The documented command for that check installs '* * * * * /bin/true', which does nothing harmful; the evidence records the replacement, not the job, so it does not show what was installed or whether it ran.
