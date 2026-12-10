#!/usr/bin/env bash
# Suricata checks for the Wazuh detection lab: HTTPS apt sources, the attacker VM,
# Suricata on the victim, the agent's eve.json input, and Suricata alerts on the
# Wazuh server.
#
# Usage:
#   checks/check_suricata.sh all                 run every check with default targets
#   checks/check_suricata.sh <function> [args]   run one check (b1..b5), e.g. checks/check_suricata.sh b2 no-such-vm
#
#   b1 [hosts...]                      default: wazuh-server lab-victim lab-attacker
#   b2 [attacker]                      default: lab-attacker
#   b3 [host]                          default: lab-victim
#   b4 [host] [eve path]               default: lab-victim /var/log/suricata/eve.json
#   b5 [agent] [min] [since-epoch] [signature-substring]
#                                      default: lab-victim 1 0, any signature
#                                      (substring match is case-sensitive)
#
# Each check prints one line: "<ID> PASS|FAIL <detail>". The script exits
# non-zero when any check fails. Account, project, and IP values are never
# printed.
set -u

export PATH="$HOME/google-cloud-sdk/bin:$PATH"
ZONE="${ZONE:-asia-south1-a}"
SERVER="${SERVER:-wazuh-server}"
VICTIM="${VICTIM:-lab-victim}"
ATTACKER="${ATTACKER:-lab-attacker}"
EVE="/var/log/suricata/eve.json"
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

b1() {
  [ $# -gt 0 ] || set -- "$SERVER" "$VICTIM" "$ATTACKER"
  local h out bad=""
  for h in "$@"; do
    out="$(rssh "$h" '
echo "HTTP=$(grep -rhsE "^[[:space:]]*(deb |deb-src |URIs:)[^#]*http://" /etc/apt/sources.list /etc/apt/sources.list.d/ | wc -l)"' | sed -n 's/^HTTP=//p')"
    [ "$out" = 0 ] || bad="$bad $h:http_sources=${out:-unreachable}"
  done
  [ -z "$bad" ] && pass B1 "no plain http apt source on: $*" || fail B1 "${bad# }"
}

b2() {
  local name="${1:-$ATTACKER}" res
  res="$(gcloud compute instances describe "$name" --zone="$ZONE" --format=json 2>/dev/null | N="$name" python3 -I -c '
import json, os, sys
name = os.environ["N"]
try:
    d = json.load(sys.stdin)
except ValueError:
    print(name + ": not found"); sys.exit()
errs = []
if d.get("status") != "RUNNING": errs.append(name + ": status " + str(d.get("status")))
if not d.get("machineType", "").endswith("/e2-micro"): errs.append(name + ": machine type not e2-micro")
if d["networkInterfaces"][0].get("accessConfigs"): errs.append(name + ": has external access config")
items = {i["key"]: i.get("value", "") for i in d.get("metadata", {}).get("items", [])}
if "shutdown -h +300" not in items.get("startup-script", ""): errs.append(name + ": no auto-shutdown startup-script")
print("; ".join(errs) or "OK")')"
  [ "$res" = OK ] && pass B2 "$name RUNNING e2-micro, no external IP, auto-shutdown" || fail B2 "$res"
}

b3() {
  local host="${1:-$VICTIM}" out svc test="" rules eve mem i
  # Loading the full ruleset takes minutes and an SSH session held open that
  # long is dropped, so the config test runs detached and its exit code is polled.
  rssh "$host" '
sudo rm -f /run/b3-suricata-test.rc
sudo setsid bash -c "nice -n 10 suricata -T -c /etc/suricata/suricata.yaml >/dev/null 2>&1; echo \$? > /run/b3-suricata-test.rc" </dev/null >/dev/null 2>&1 &' >/dev/null
  for i in $(seq 1 40); do
    sleep 15
    test="$(rssh "$host" 'sudo cat /run/b3-suricata-test.rc 2>/dev/null')"
    [ -n "$test" ] && break
  done
  out="$(rssh "$host" '
echo "SVC=$(systemctl is-active suricata 2>/dev/null)"
echo "RULES=$(sudo grep -cvE "^[[:space:]]*(#|$)" /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0)"
echo "EVE=$(sudo test -f /var/log/suricata/eve.json && echo yes || echo no)"
echo "MEMMB=$(awk "/^MemAvailable/{print int(\$2/1024)}" /proc/meminfo)"')"
  svc="$(sed -n 's/^SVC=//p' <<<"$out")"
  rules="$(sed -n 's/^RULES=//p' <<<"$out")"; eve="$(sed -n 's/^EVE=//p' <<<"$out")"
  mem="$(sed -n 's/^MEMMB=//p' <<<"$out")"
  local detail="$host suricata=${svc:-?} config_test_rc=${test:-?} active_rules=${rules:-?} eve=${eve:-?} mem_available_mb=${mem:-?}"
  if [ "$svc" = active ] && [ "$test" = 0 ] && [ "${rules:-0}" -ge 50 ] && [ "$eve" = yes ] && [ "${mem:-0}" -ge 300 ]; then
    pass B3 "$detail"
  else
    fail B3 "$detail"
  fi
}

b4() {
  local host="${1:-$VICTIM}" path="${2:-$EVE}" out blk svc
  out="$(rssh "$host" '
echo "BLOCK=$(sudo python3 -I -c "
import re, sys
t = open(\"/var/ossec/etc/ossec.conf\").read()
n = 0
for b in re.findall(r\"<localfile>(.*?)</localfile>\", t, re.S):
    loc = re.search(r\"<location>\s*(.*?)\s*</location>\", b)
    fmt = re.search(r\"<log_format>\s*(.*?)\s*</log_format>\", b)
    if loc and fmt and loc.group(1) == sys.argv[1] and fmt.group(1) == \"json\":
        n += 1
print(n)
" "$1" 2>/dev/null)"
echo "SVC=$(systemctl is-active wazuh-agent 2>/dev/null)"' "$path")"
  blk="$(sed -n 's/^BLOCK=//p' <<<"$out")"; svc="$(sed -n 's/^SVC=//p' <<<"$out")"
  if [ "${blk:-0}" -ge 1 ] && [ "$svc" = active ]; then
    pass B4 "$host localfile json $path blocks=$blk wazuh-agent=$svc"
  else
    fail B4 "$host localfile json $path blocks=${blk:-?} wazuh-agent=${svc:-?}"
  fi
}

b5() {
  local agent="${1:-$VICTIM}" min="${2:-1}" since="${3:-0}" sig="${4:-}" out n
  out="$(rssh "$SERVER" '
sudo python3 -I -c "
import json, sys, collections
from datetime import datetime
since = float(sys.argv[2]); want = sys.argv[3] if len(sys.argv) > 3 else \"\"
n = 0; seen = collections.Counter()
with open(\"/var/ossec/logs/alerts/alerts.json\", errors=\"replace\") as f:
    for line in f:
        try:
            a = json.loads(line)
            ts = datetime.strptime(a[\"timestamp\"], \"%Y-%m-%dT%H:%M:%S.%f%z\").timestamp()
        except (ValueError, KeyError):
            continue
        r = a.get(\"rule\", {})
        if a.get(\"agent\", {}).get(\"name\") != sys.argv[1] or \"suricata\" not in r.get(\"groups\", []) or ts < since:
            continue
        sig = a.get(\"data\", {}).get(\"alert\", {}).get(\"signature\", \"-\")
        if want and want not in sig:
            continue
        n += 1
        seen[(r.get(\"id\"), r.get(\"level\"), r.get(\"description\"), sig)] += 1
print(\"COUNT=%d\" % n)
for (i, l, d, s), c in sorted(seen.items()):
    print(\"RULE=id %s level %s x%d: %s | signature: %s\" % (i, l, c, d, s))
" "$1" "$2" "$3"' "$agent" "$since" "$(printf '%q' "$sig")")"
  n="$(sed -n 's/^COUNT=//p' <<<"$out")"
  sed -n 's/^RULE=/B5   rule /p' <<<"$out"
  [ "${n:--1}" -ge "$min" ] && pass B5 "$agent suricata alerts=$n since=$since signature=\"${sig:-any}\" (min $min)" \
    || fail B5 "$agent suricata alerts=${n:-unreadable} since=$since signature=\"${sig:-any}\" (min $min)"
}

if [ "${1:-}" = all ]; then
  b1; b2; b3; b4; b5
elif [[ "${1:-}" =~ ^b[1-5]$ ]]; then
  fn="$1"; shift; "$fn" "$@"
else
  echo "usage: $0 all | b1..b5 [args]" >&2; exit 2
fi
echo "SUMMARY fail=$FAILS"
[ "$FAILS" -eq 0 ]
