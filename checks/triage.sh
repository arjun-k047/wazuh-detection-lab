#!/usr/bin/env bash
# Checks for the triage reports in reports/ (or the directory given).
#
# Usage:
#   checks/triage.sh [reports-dir]
#
# For each NN-*.md report:
#   T1  each of the ten fields is present and not empty: Alert, Time (UTC), Host,
#       Evidence, Verdict (true or false positive), Severity, ATT&CK technique,
#       Action, Escalate or close, Reasoning.
#   T2  the rule id in the Alert field ("rule NNNNN, ...") equals the rule id of
#       every alert in each evidence JSON file named in the Evidence field.
#   T3  every evidence file named in the Evidence field exists and holds no IPv4
#       address other than 192.0.2.10, 192.0.2.20, 192.0.2.99 and the metadata
#       server 169.254.169.254, no email address, no project id, no password
#       hash and no local or account login name (labadmin is used instead).
#
# Login names and the project id are read from the local account, git and
# gcloud configuration and are never printed.
set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${1:-$REPO/reports}"
export PATH="$HOME/google-cloud-sdk/bin:$PATH"

git_email="$(git -C "$REPO" config user.email 2>/dev/null)"
gc_account="$(gcloud config get-value account 2>/dev/null)"
NAMES="$(printf '%s\n%s\n%s\n' "$(id -un)" "${git_email%%@*}" "${gc_account%%@*}")" \
PROJ="$(gcloud config get-value project 2>/dev/null)" \
python3 -I - "$DIR" <<'PY'
import glob, json, os, re, sys
d = sys.argv[1]
names = {n.strip().lower() for n in os.environ.get("NAMES", "").split("\n") if n.strip()}
proj = os.environ.get("PROJ", "").strip()
fields = ["Alert", "Time (UTC)", "Host", "Evidence", "Verdict (true or false positive)",
          "Severity", "ATT&CK technique", "Action", "Escalate or close", "Reasoning"]
allowed = {"192.0.2.10", "192.0.2.20", "192.0.2.99", "169.254.169.254"}
ipv4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
email = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
pwhash = re.compile(r"\$(?:1|2[abxy]?|5|6|y|gy|7)\$[./A-Za-z0-9]")
fails = 0
def out(ok, check, rep, detail):
    global fails
    fails += not ok
    print("%s %s %s %s" % (check, "PASS" if ok else "FAIL", rep, detail))

reports = sorted(glob.glob(os.path.join(d, "[0-9][0-9]-*.md")))
if not reports:
    out(False, "T0", "-", "no NN-*.md reports in " + d)
for path in reports:
    rep = os.path.basename(path)
    vals = {}
    for line in open(path):
        m = re.match(r"- (.+?):(.*)$", line.rstrip("\n"))
        if m and m.group(1) in fields:
            vals[m.group(1)] = m.group(2).strip()
    for f in fields:
        if f not in vals: out(False, "T1", rep, "%s missing" % f)
        elif not vals[f]: out(False, "T1", rep, "%s empty" % f)
        else: out(True, "T1", rep, "%s filled" % f)
    m = re.match(r"rule (\d+),", vals.get("Alert", ""))
    want = m.group(1) if m else None
    ev = re.findall(r"evidence/[\w.-]+", vals.get("Evidence", ""))
    if not ev: out(False, "T2", rep, "no evidence file named")
    for e in ev:
        p = os.path.join(d, e)
        if not os.path.isfile(p):
            out(False, "T3", rep, "%s missing" % e); continue
        if e.endswith(".json"):
            try:
                got = sorted({a["rule"]["id"] for a in json.load(open(p))})
            except (ValueError, KeyError, TypeError) as x:
                out(False, "T2", rep, "%s unreadable: %s" % (e, x)); got = None
            if got is not None:
                out(bool(want) and got == [want], "T2", rep, "%s rule ids %s, report rule %s" % (e, ",".join(got) or "none", want))
        t = open(p, errors="replace").read()
        bad = []
        if any(i not in allowed for i in ipv4.findall(t)): bad.append("IPv4")
        if email.search(t): bad.append("email")
        if proj and proj in t: bad.append("project id")
        if pwhash.search(t): bad.append("password hash")
        if any(n in t.lower() for n in names): bad.append("login name")
        out(not bad, "T3", rep, "%s scan %s" % (e, ", ".join(bad) or "clean"))
print("SUMMARY fail=%d" % fails)
sys.exit(1 if fails else 0)
PY
