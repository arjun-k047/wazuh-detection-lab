# Triage 05: rule 100120

- Alert: rule 100120, level 10, File added or modified on a persistence path (/etc/init.d/dbus.dpkg-new, /etc/init.d/iscsid.dpkg-new, /etc/init.d/open-iscsi.dpkg-new).
- Time (UTC): 2026-12-10 11:42:30 to 11:46:51 (three alerts)
- Host: lab-victim (192.0.2.10)
- Evidence: evidence/05-initd-dpkg-new-100120.json; evidence/05-initd-dpkg-new-dpkg.log (dpkg.log lines 2026-12-10 11:40:00 to 11:52:00)
- Verdict (true or false positive): Benign true positive.
- Severity: Low. Three root-owned init scripts written by dpkg while it upgraded the dbus and open-iscsi packages.
- ATT&CK technique: None fits: the activity is a vendor package upgrade, not adversary behaviour. The rule's mapping T1037.004 Boot or Logon Initialization Scripts: RC Scripts (ATT&CK content v20.1, checked on attack.mitre.org 2026-12-14) would apply only to a planted script.
- Action: No containment. Proposed tuning, not implemented or tested: a child rule of 100120 for paths ending in .dpkg-new that lowers the alert level instead of suppressing it, because a planted file could use the same suffix.
- Escalate or close: Close.
- Reasoning: I see three FIM 'added' events, /etc/init.d/dbus.dpkg-new at 11:42:30 and iscsid.dpkg-new and open-iscsi.dpkg-new at 11:46:51, each owned by root with mode rwxr-xr-x. dpkg.log shows dbus upgraded from 1.14.10-4ubuntu4.1 to 1.14.10-4ubuntu4.2 and unpacked at 11:42:30, and open-iscsi upgraded from 2.1.9-3ubuntu5.5 to 2.1.9-3ubuntu5.6 and unpacked between 11:46:49 and 11:46:51, so each file was added while one of those packages was being unpacked. The run upgraded 19 packages between 11:42:02 and 11:49:57, which docs/custom-rules.md records as unattended upgrades. I could not confirm that the file hashes match the files shipped in those package versions, because I did not compare them with the package contents.
