#!/usr/bin/env bash
# Checks for the custom Wazuh rules in rules/local_rules.xml.
#
# Usage:
#   checks/check_rules.sh c1 [rules-file]
#       Static check: the file parses as XML, every rule id is unique and in
#       100100-100299, every rule has a description, and every ATT&CK id named
#       in a description is listed in that rule's <mitre>. Rules 100130, 100131
#       and 100200 must exist as children of 86601 with their expected level and
#       ATT&CK ids.
#   checks/check_rules.sh c2 <r1..r7> [rules-file]
#       Unit cases from tests/rules/<rule>.cases through wazuh-logtest on the
#       server. Positive cases must give the expected rule id, level and MITRE
#       ids ("none" for a rule without <mitre>); benign cases must give the
#       expected base rule id and not the custom one. With a rules file, that file is installed as the server's
#       local_rules.xml for the run (wazuh-logtest loads rules per session; the
#       manager is not restarted) and the repo file is put back afterwards.
#       Live-only cases are reported as SKIP.
#   checks/check_rules.sh c3 <r1..r7> [expected-id]
#       Live test: the positive action, then the benign action(s) at least 60 s
#       later (r5 90 s, r6 150 s: the Suricata threshold window plus 30 s). R1-R4
#       act on the victim; R5 and R6 act from lab-attacker; R7 runs a temporary
#       HTTP server on lab-attacker (timeout 120 s, empty directory) and sends it
#       a request with a Go user agent from the victim. PASS only if the expected
#       rule id (default: live_id in the cases file) has an alert for the victim
#       in [START, END+20 s] of the positive action, none in [START, END+20 s] of
#       each benign action, and no rule id listed as absent for a window fired in
#       it (R5/R6 benign: 100130 and 100131; R7 positive: 100200). R7 also needs,
#       in its window, a 86601 alert for each of the two Go user-agent signatures
#       (data.alert.signature) that 100200 covers.
#   checks/check_rules.sh c4 [rules-file]
#       The rules file's sha256 equals the server's local_rules.xml, the manager
#       is active and wazuh-analysisd -t exits 0.
#   checks/check_rules.sh c5
#       No test leftovers on the victim (checks/check_attacks.sh clean) or on
#       lab-attacker (no http.server process, /tmp/lab-http absent or empty).
#
# Account, project and IP values are never printed.
set -u

export PATH="$HOME/google-cloud-sdk/bin:$PATH"
ZONE="${ZONE:-asia-south1-a}"
SERVER="${SERVER:-wazuh-server}"
VICTIM="${VICTIM:-lab-victim}"
ATTACKER="${ATTACKER:-lab-attacker}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
RULES="$REPO/rules/local_rules.xml"
FAILS=0

pass() { echo "$1 PASS $2"; }
fail() { echo "$1 FAIL $2"; FAILS=$((FAILS + 1)); }

# Run a bash script on a VM over IAP SSH. The script is sent base64-encoded so
# quoting survives and nothing reads the local stdin.
rssh() {
  local host="$1" script="$2"; shift 2
  local b64; b64="$(printf '%s' "$script" | base64 -w0)"
  gcloud compute ssh "$host" --zone="$ZONE" --tunnel-through-iap --quiet \
    --command="echo $b64 | base64 -d | bash -s -- $*" </dev/null 2>/dev/null
}

c1() {
  local file="${1:-$RULES}" res
  [ -f "$file" ] || { fail C1 "$file missing"; return; }
  res="$(python3 -I - "$file" <<'PY'
import re, sys, collections
import xml.etree.ElementTree as ET
text = open(sys.argv[1]).read()
try:
    # local_rules.xml holds several top-level <group> elements, so wrap it in one root.
    root = ET.fromstring("<root>" + text + "</root>")
except ET.ParseError as e:
    print("XML parse error: %s" % e); sys.exit()
errs = []; ids = collections.Counter()
rules = root.iter("rule")
n = 0
for r in rules:
    n += 1
    rid = r.get("id", "")
    ids[rid] += 1
    if not rid.isdigit() or not 100100 <= int(rid) <= 100299: errs.append("id %s outside 100100-100299" % rid)
    desc = (r.findtext("description") or "").strip()
    if not desc: errs.append("id %s has no description" % rid)
    mitre = {(i.text or "").strip() for i in r.findall("mitre/id")}
    for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", desc):
        if t not in mitre: errs.append("id %s names %s but <mitre> lacks it" % (rid, t))
    for t in mitre:
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", t): errs.append("id %s bad mitre id %s" % (rid, t))
errs += ["id %s used %d times" % (i, c) for i, c in ids.items() if c > 1]
# Suricata rules: id -> (level, parent rule, ATT&CK ids)
want = {"100130": ("8", "86601", {"T1046"}), "100131": ("8", "86601", {"T1046"}), "100200": ("0", "86601", set())}
byid = {r.get("id"): r for r in root.iter("rule")}
for rid, (lvl, parent, mit) in want.items():
    r = byid.get(rid)
    if r is None: errs.append("id %s missing" % rid); continue
    if r.get("level") != lvl: errs.append("id %s level %s, want %s" % (rid, r.get("level"), lvl))
    if (r.findtext("if_sid") or "").strip() != parent: errs.append("id %s if_sid %s, want %s" % (rid, r.findtext("if_sid"), parent))
    got = {(i.text or "").strip() for i in r.findall("mitre/id")}
    if got != mit: errs.append("id %s mitre %s, want %s" % (rid, sorted(got), sorted(mit)))
if n == 0: errs.append("no rules")
print("; ".join(errs) or "OK rules=%d" % n)
PY
)"
  [[ "$res" == OK* ]] && pass C1 "$(basename "$file") ${res#OK }: XML ok, ids unique in 100100-100299, descriptions present, ATT&CK ids in <mitre>, 100130/100131/100200 level, parent and ATT&CK ids as expected" \
    || fail C1 "$(basename "$file"): $res"
}

# A pause in a case or action prints a dot to stderr every 10 s: an IAP SSH
# session with no traffic for 150 s was closed by the remote side.
# Print the cases of a cases file as one shell-quoted line per case:
# name type expect_id expect_level expect_mitre expect_base expect_not input-script
cases() {
  python3 -I - "$1" <<'PY'
import sys, shlex
cur = None
for line in open(sys.argv[1]):
    line = line.rstrip("\n")
    if line.startswith("#") or not line.strip(): continue
    k, _, v = line.partition(": ")
    if k == "case": cur = {"name": v, "steps": []}
    elif cur is None: continue
    elif k == "end":
        inp = "; ".join("printf '%%s\\n' %s" % shlex.quote(s[1]) if s[0] == "log" else "for i in $(seq %d); do sleep 10; echo . >&2; done" % (int(s[1]) // 10) for s in cur["steps"])
        print(" ".join(shlex.quote(cur.get(x, "-")) for x in ("name", "type", "expect_id", "expect_level", "expect_mitre", "expect_base", "expect_not")) + " " + shlex.quote(inp))
        cur = None
    elif k in ("log", "sleep"): cur["steps"].append((k, v))
    else: cur[k] = v
PY
}

live_id() { sed -n 's/^live_id: //p' "$REPO/tests/rules/$1.cases" | head -1; }

c2() {
  local rule="$1" alt="${2:-}" file="$REPO/tests/rules/$1.cases" script out line
  [ -f "$file" ] || { fail C2 "$rule no cases file"; return; }
  script='set -u
LT() { sudo timeout 400 /var/ossec/bin/wazuh-logtest 2>&1; }
'
  if [ -n "$alt" ]; then
    script+="echo $(base64 -w0 "$alt") | base64 -d | sudo tee /var/ossec/etc/rules/local_rules.xml >/dev/null
echo ALT_INSTALLED=\$(sudo sha256sum /var/ossec/etc/rules/local_rules.xml | cut -c1-12)
"
  fi
  while IFS= read -r line; do
    eval "set -- $line"
    [ "$2" = live-only ] && continue
    script+="echo CASE=$1; { $8; } | LT
"
  done < <(cases "$file")
  if [ -n "$alt" ]; then
    script+="echo $(base64 -w0 "$RULES") | base64 -d | sudo tee /var/ossec/etc/rules/local_rules.xml >/dev/null
echo RESTORED=\$(sudo sha256sum /var/ossec/etc/rules/local_rules.xml | cut -d' ' -f1)
"
  fi
  out="$(rssh "$SERVER" "$script")"
  [ -n "$alt" ] && echo "C2   altered rules installed (sha256 prefix $(sed -n 's/^ALT_INSTALLED=//p' <<<"$out")); repo file restored: $([ "$(sed -n 's/^RESTORED=//p' <<<"$out")" = "$(sha256sum "$RULES" | cut -d' ' -f1)" ] && echo yes || echo NO)"
  while IFS= read -r line; do
    eval "set -- $line"
    local name="$1" type="$2" eid="$3" elev="$4" emit="$5" ebase="$6" enot="$7" blk gid glev gmit
    if [ "$type" = live-only ]; then echo "C2 SKIP $rule $name live-only (wazuh-logtest cannot decode agent syscheck events)"; continue; fi
    # Last Phase 3 block of this case's output: the result for the last input line.
    blk="$(awk -v c="CASE=$name" '$0==c{on=1;next} /^CASE=/{on=0} on' <<<"$out" | awk '/^\*\*Phase 3/{b=""} {b=b $0 "\n"} END{printf "%s", b}')"
    gid="$(grep -m1 -oP "^\s+id: '\K[0-9]+" <<<"$blk")"
    glev="$(grep -m1 -oP "^\s+level: '\K[0-9]+" <<<"$blk")"
    gmit="$(grep -m1 -oP "^\s+mitre.id: '\[\K[^]]*" <<<"$blk" | tr -d "' " | tr ',' '\n' | sort | paste -sd,)"
    local detail="$rule $name got id=${gid:-none} level=${glev:-none} mitre=${gmit:-none}"
    if [ "$type" = positive ]; then
      local want_mit; want_mit="$(tr ',' '\n' <<<"$emit" | sort | paste -sd,)"
      if [ "$gid" = "$eid" ] && [ "$glev" = "$elev" ] && [ "${gmit:-none}" = "$want_mit" ]; then pass C2 "$detail"
      else fail C2 "$detail; want id=$eid level=$elev mitre=$want_mit"; fi
    else
      if [ -n "$gid" ] && [ "$gid" = "$ebase" ] && [ "$gid" != "$enot" ]; then pass C2 "$detail (base $ebase, custom $enot did not fire)"
      else fail C2 "$detail; want base $ebase and not $enot"; fi
    fi
  done < <(cases "$file")
}

# Run one action on a VM (default the victim) and print START=, END= (epoch) and its output.
act() { rssh "${2:-$VICTIM}" "echo START=\$(date +%s.%N); $1; echo END=\$(date +%s.%N)"; }
# Run cleanup on the victim (not timed).
undo() { rssh "$VICTIM" "$1" >/dev/null; }
# Wait until at least $2 seconds have passed since victim epoch $1.
wait_since() { local d; d="$(python3 -I -c "import time,sys; print(max(0, int(float(sys.argv[1]) + float(sys.argv[2]) - time.time()) + 1))" "$1" "$2")"; sleep "$d"; }

c3() {
  local rule="$1" want="${2:-$(live_id "$1")}" o s e; local -a windows=()
  # phase: label kind action cleanup [host] [absent-ids]; cleanup runs after END+25 s so its own events stay out of the window
  run() {
    local label="$1" kind="$2" action="$3" cleanup="$4" host="${5:-$VICTIM}" absent="${6:--}"
    o="$(act "$action" "$host")"
    s="$(sed -n 's/^START=//p' <<<"$o")"; e="$(sed -n 's/^END=//p' <<<"$o")"
    echo "C3   $label $kind START=$s END=$e"
    [ -n "$s" ] && [ -n "$e" ] && windows+=("$label:$kind:$s:$e") && absents+=("$label=$absent")
    sleep 25
    [ -n "$cleanup" ] && undo "$cleanup"
    LAST_START="$s"
  }
  local LAST_START=0 hosts_sha min_windows=2; local -a absents=() requires=()
  local ssh1="ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 baduser@$VICTIM true 2>&1 | grep -v Warning"
  case "$rule" in
    r1)
      run positive pos "sudo useradd -m labtest && sudo usermod -aG sudo labtest" "sudo userdel -r labtest 2>/dev/null"
      wait_since "$LAST_START" 60
      run benign-A ben "sudo useradd -m labtest && sudo usermod -aG users labtest" "sudo userdel -r labtest 2>/dev/null"
      wait_since "$LAST_START" 60
      run benign-B ben "sudo useradd -m labtest && for i in \$(seq 15); do sleep 10; echo . >&2; done && sudo usermod -aG sudo labtest" "sudo userdel -r labtest 2>/dev/null" ;;
    r2)
      run positive pos "sudo useradd -m labtest; echo '* * * * * /bin/true' | sudo crontab -u labtest -" ""
      wait_since "$LAST_START" 60
      run benign ben "sudo crontab -u labtest -l" "sudo crontab -r -u labtest; sudo userdel -r labtest 2>/dev/null" ;;
    r3)
      run positive pos "echo '* * * * * root /bin/true' | sudo tee /etc/cron.d/labtest" "sudo rm -f /etc/cron.d/labtest"
      wait_since "$LAST_START" 60
      run benign ben "sudo touch /etc/labtest-benign.conf" "sudo rm -f /etc/labtest-benign.conf" ;;
    r4)
      hosts_sha="$(rssh "$VICTIM" "sha256sum /etc/hosts | cut -d' ' -f1")"
      echo "C3   hosts_sha256_before=$hosts_sha"
      run positive pos "echo '# labtest-hosts marker' | sudo tee -a /etc/hosts" "sudo sed -i '/^# labtest-hosts marker\$/d' /etc/hosts"
      wait_since "$LAST_START" 60
      run benign ben "echo '# labtest' | sudo tee -a /etc/labtest-benign.conf" "sudo rm -f /etc/labtest-benign.conf"
      local after; after="$(rssh "$VICTIM" "sha256sum /etc/hosts | cut -d' ' -f1")"
      echo "C3   hosts_sha256_after=$after restored=$([ -n "$after" ] && [ "$after" = "$hosts_sha" ] && echo yes || echo NO)"
      [ -n "$after" ] && [ "$after" = "$hosts_sha" ] || fail C3 "$rule /etc/hosts not restored to its recorded sha256" ;;
    r5)
      run positive pos "sudo nmap -sS -p 1-1000 -T4 $VICTIM | tail -3" "" "$ATTACKER"
      wait_since "$LAST_START" 90
      run benign-single-ssh ben "$ssh1" "" "$ATTACKER" "100130,100131" ;;
    r6)
      run positive pos "for i in \$(seq 1 8); do $ssh1; done" "" "$ATTACKER"
      wait_since "$LAST_START" 150
      run benign-single-ssh ben "$ssh1" "" "$ATTACKER" "100130,100131" ;;
    r7)
      # One window: the Go user agent to a non-metadata address must stay at 86601.
      min_windows=1
      # Rule 86601 alone is not enough: other signatures (Inbound, SimpleHTTP banner) give it too.
      requires=("go-ua-to-attacker=ET USER_AGENTS Go HTTP Client User-Agent|ET INFO Go-http-client User-Agent Observed Outbound")
      rssh "$ATTACKER" 'mkdir -p /tmp/lab-http && timeout 120 python3 -m http.server 8000 --directory /tmp/lab-http >/dev/null 2>&1; echo "C3   http.server exit=$?"' &
      local srv=$!
      sleep 20
      run go-ua-to-attacker pos "curl -sS -o /dev/null -w 'http_code=%{http_code}\n' -A 'Go-http-client/1.1' http://$ATTACKER:8000/" "" "$VICTIM" "100200"
      rssh "$ATTACKER" 'pkill -f "[h]ttp\.server 8000"; sleep 1; echo "C3   http.server processes left=$(pgrep -fc "[h]ttp\.server 8000")"'
      wait "$srv" ;;
    *) fail C3 "unknown rule $rule"; return ;;
  esac
  local out
  out="$(rssh "$SERVER" '
sudo python3 -I -c "
import json, sys
from datetime import datetime
agent, want = sys.argv[1], sys.argv[2]
wins = [w.split(\":\") for w in sys.argv[3:]]
hits = {w[0]: [] for w in wins}; base = {w[0]: set() for w in wins}; sigs = {w[0]: set() for w in wins}
with open(\"/var/ossec/logs/alerts/alerts.json\", errors=\"replace\") as f:
    for line in f:
        try:
            a = json.loads(line)
            ts = datetime.strptime(a[\"timestamp\"], \"%Y-%m-%dT%H:%M:%S.%f%z\").timestamp()
        except (ValueError, KeyError):
            continue
        if a.get(\"agent\", {}).get(\"name\") != agent: continue
        for label, kind, s, e in wins:
            if float(s) <= ts <= float(e) + 20:
                rid = a[\"rule\"][\"id\"]; base[label].add(rid)
                if rid == \"86601\": sigs[label].add(a.get(\"data\", {}).get(\"alert\", {}).get(\"signature\", \"-\"))
                if rid == want: hits[label].append((ts, a[\"timestamp\"], a.get(\"syscheck\", {}).get(\"path\", \"-\")))
for label, kind, s, e in wins:
    h = sorted(hits[label])
    print(\"W=%s %s n=%d first=%s latency_s=%s path=%s ids=%s\" % (label, kind, len(h), h[0][1] if h else \"-\", \"%.1f\" % (h[0][0] - float(s)) if h else \"-\", h[0][2] if h else \"-\", \",\".join(sorted(base[label], key=int))))
    for sig in sorted(sigs[label]): print(\"S=%s %s\" % (label, sig))
" "$@"' "$VICTIM" "$want" "${windows[@]}")"
  sed -n 's/^W=/C3   window /p' <<<"$out"
  sed -n 's/^S=/C3   86601 signature in window /p' <<<"$out"
  local bad="" ok_pos=no a ids x
  while read -r label kind n _; do
    n="${n#n=}"
    ids=",$(sed -n "s/^W=$label .* ids=//p" <<<"$out"),"
    for a in "${absents[@]}"; do
      [ "${a%%=*}" = "$label" ] || continue
      for x in $(tr ',' ' ' <<<"${a#*=}"); do
        [ "$x" != - ] && [[ "$ids" == *",$x,"* ]] && bad="$bad $label:$x-fired"
      done
    done
    for a in "${requires[@]}"; do
      [ "${a%%=*}" = "$label" ] || continue
      while IFS= read -r x; do
        grep -qxF "S=$label $x" <<<"$out" || bad="$bad $label:no-86601-'$x'"
      done < <(tr '|' '\n' <<<"${a#*=}")
    done
    if [ "$kind" = pos ]; then [ "$n" -gt 0 ] && ok_pos=yes || bad="$bad $label:missing"
    else [ "$n" -eq 0 ] || bad="$bad $label:fired"; fi
  done < <(sed -n 's/^W=//p' <<<"$out")
  [ "${#windows[@]}" -ge "$min_windows" ] || bad="$bad actions_not_timed"
  if [ -z "$bad" ] && [ "$ok_pos" = yes ]; then pass C3 "$rule rule $want fired on the positive action and stayed quiet on the benign action(s)"
  else fail C3 "$rule rule $want:${bad:- no positive window}"; fi
}

c4() {
  local file="${1:-$RULES}" out rsha
  out="$(rssh "$SERVER" '
echo "SHA=$(sudo sha256sum /var/ossec/etc/rules/local_rules.xml | cut -d" " -f1)"
echo "ACTIVE=$(systemctl is-active wazuh-manager)"
sudo /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1; echo "TEST=$?"')"
  rsha="$(sed -n 's/^SHA=//p' <<<"$out")"
  local lsha; lsha="$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)"
  local d="local=${lsha:0:12} server=${rsha:0:12} manager=$(sed -n 's/^ACTIVE=//p' <<<"$out") analysisd_t_rc=$(sed -n 's/^TEST=//p' <<<"$out")"
  if [ -n "$lsha" ] && [ "$lsha" = "$rsha" ] && grep -qx 'ACTIVE=active' <<<"$out" && grep -qx 'TEST=0' <<<"$out"; then pass C4 "$d"
  else fail C4 "$d"; fi
}

c5() {
  "$REPO/checks/check_attacks.sh" clean | grep -v '^SUMMARY' | sed 's/^CLEAN /C5 /'; [ "${PIPESTATUS[0]}" -eq 0 ] || FAILS=$((FAILS + 1))
  local out p f
  out="$(rssh "$ATTACKER" 'echo "PROCS=$(pgrep -fc "[h]ttp\.server")"; echo "FILES=$(find /tmp/lab-http -mindepth 1 2>/dev/null | wc -l)"')"
  p="$(sed -n 's/^PROCS=//p' <<<"$out")"; f="$(sed -n 's/^FILES=//p' <<<"$out")"
  if [ "$p" = 0 ] && [ "$f" = 0 ]; then pass C5 "$ATTACKER no http.server process, /tmp/lab-http empty or absent"
  else fail C5 "$ATTACKER http.server processes=${p:-?} /tmp/lab-http entries=${f:-?}"; fi
}

case "${1:-}" in
  c1|c2|c3|c4|c5) fn="$1"; shift; "$fn" "$@" ;;
  *) echo "usage: $0 c1 [file] | c2 <r1..r7> [file] | c3 <r1..r7> [id] | c4 [file] | c5" >&2; exit 2 ;;
esac
echo "SUMMARY fail=$FAILS"
[ "$FAILS" -eq 0 ]
