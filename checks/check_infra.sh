#!/usr/bin/env bash
# Infrastructure checks for the Wazuh detection lab: account, VMs, firewall,
# Cloud NAT, Wazuh services, agent, package holds, sshd alert and repository hygiene.
#
# Usage:
#   checks/check_infra.sh all                 run every check with default targets
#   checks/check_infra.sh <function> [args]   run one check (a1..a11), e.g. checks/check_infra.sh a4 no-such-vm lab-victim
#
# Each check prints one line: "<ID> PASS|FAIL <detail>". The script exits
# non-zero when any check fails. Account, project, and IP values are never
# printed; they are only compared.
set -u

export PATH="$HOME/google-cloud-sdk/bin:$PATH"
ZONE="${ZONE:-asia-south1-a}"
REGION="${ZONE%-*}"
SERVER="${SERVER:-wazuh-server}"
VICTIM="${VICTIM:-lab-victim}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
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

a1() {
  local accts proj
  accts="$(gcloud auth list --format='value(account)' 2>/dev/null | wc -l)"
  proj="$(gcloud config get-value project 2>/dev/null | grep -vx '(unset)' | wc -c)"
  if [ "$accts" -ge 1 ] && [ "$proj" -gt 1 ]; then
    pass A1 "accounts=$accts project_set=yes"
  else
    fail A1 "accounts=$accts project_set=$([ "$proj" -gt 1 ] && echo yes || echo no)"
  fi
}

a2() {
  local out
  out="$(gcloud services list --enabled --filter=config.name:compute.googleapis.com --format='value(config.name)' 2>/dev/null)"
  [ -n "$out" ] && pass A2 "compute.googleapis.com enabled" || fail A2 "compute.googleapis.com not enabled"
}

a3() {
  local region="${1:-$REGION}" free
  free="$(gcloud compute regions describe "$region" --format=json 2>/dev/null | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print(-1); sys.exit()
q = [x for x in d.get("quotas", []) if x.get("metric") == "CPUS"]
print(int(q[0]["limit"] - q[0]["usage"]) if q else -1)')"
  [ "${free:--1}" -ge 6 ] && pass A3 "$region CPUS free=$free" || fail A3 "$region CPUS free=${free:-unknown} (need >= 6)"
}

a4() {
  local server="${1:-$SERVER}" victim="${2:-$VICTIM}" s v res
  s="$(gcloud compute instances describe "$server" --zone="$ZONE" --format=json 2>/dev/null)"
  v="$(gcloud compute instances describe "$victim" --zone="$ZONE" --format=json 2>/dev/null)"
  res="$(S="$s" V="$v" SN="$server" VN="$victim" python3 -I -c '
import json, os
errs = []
def chk(raw, name, mtype, disk):
    if not raw:
        errs.append(f"{name}: not found"); return
    d = json.loads(raw)
    st = d.get("status")
    if st != "RUNNING": errs.append(f"{name}: status {st}")
    if not d.get("machineType", "").endswith("/" + mtype): errs.append(f"{name}: machine type not {mtype}")
    if disk and str(d["disks"][0].get("diskSizeGb")) != str(disk): errs.append(f"{name}: boot disk not {disk} GB")
    items = {i["key"]: i.get("value", "") for i in d.get("metadata", {}).get("items", [])}
    if "shutdown -h +300" not in items.get("startup-script", ""): errs.append(f"{name}: no auto-shutdown startup-script")
chk(os.environ["S"], os.environ["SN"], "e2-standard-4", 60)
chk(os.environ["V"], os.environ["VN"], "e2-small", None)
print("; ".join(errs) or "OK")')"
  [ "$res" = OK ] && pass A4 "$server e2-standard-4 60GB, $victim e2-small, both RUNNING with auto-shutdown" || fail A4 "$res"
}

a5() {
  local rule="${1:-allow-ssh-iap}" res
  res="$(gcloud compute firewall-rules list --format=json 2>/dev/null | RULE="$rule" python3 -I -c '
import json, os, sys
try:
    rules = json.load(sys.stdin)
except ValueError:
    sys.exit()
by = {r["name"]: r for r in rules}
errs = []
r = by.get(os.environ["RULE"])
if not r:
    errs.append(os.environ["RULE"] + " missing")
else:
    if r.get("sourceRanges") != ["35.235.240.0/20"]: errs.append(r["name"] + " source range wrong")
    if r.get("allowed") != [{"IPProtocol": "tcp", "ports": ["22"]}]: errs.append(r["name"] + " not tcp:22 only")
if "default-allow-ssh" in by: errs.append("default-allow-ssh exists")
def covers(port, spec):
    if "-" in spec:
        lo, hi = spec.split("-"); return int(lo) <= port <= int(hi)
    return int(spec) == port
for x in rules:
    if x.get("direction") != "INGRESS" or x.get("disabled") or "0.0.0.0/0" not in x.get("sourceRanges", []):
        continue
    for a in x.get("allowed", []):
        if a["IPProtocol"] in ("all", "tcp") and (not a.get("ports") or any(covers(p, s) for p in (1514, 1515) for s in a["ports"])):
            errs.append(x["name"] + " exposes 1514/1515 to 0.0.0.0/0")
print("; ".join(errs) or "OK")')"
  [ "$res" = OK ] && pass A5 "$rule tcp:22 from IAP range only; default-allow-ssh absent; 1514/1515 not public" || fail A5 "${res:-firewall list failed}"
}

a11() {
  local router="${1:-lab-router}" nat="${2:-lab-nat}" server="${3:-$SERVER}" victim="${4:-$VICTIM}" r s v res
  r="$(gcloud compute routers describe "$router" --region="$REGION" --format=json 2>/dev/null)"
  s="$(gcloud compute instances describe "$server" --zone="$ZONE" --format=json 2>/dev/null)"
  v="$(gcloud compute instances describe "$victim" --zone="$ZONE" --format=json 2>/dev/null)"
  res="$(R="$r" S="$s" V="$v" RN="$router" NN="$nat" SN="$server" VN="$victim" python3 -I -c '
import json, os
e = os.environ
errs = []
if not e["R"]:
    errs.append(e["RN"] + ": router not found")
else:
    n = [x for x in json.loads(e["R"]).get("nats", []) if x.get("name") == e["NN"]]
    if not n:
        errs.append(e["NN"] + ": nat not on router")
    else:
        if n[0].get("natIpAllocateOption") != "AUTO_ONLY": errs.append(e["NN"] + ": not AUTO_ONLY")
        if n[0].get("sourceSubnetworkIpRangesToNat") != "ALL_SUBNETWORKS_ALL_IP_RANGES": errs.append(e["NN"] + ": not all subnet ranges")
for raw, name in ((e["S"], e["SN"]), (e["V"], e["VN"])):
    if not raw:
        errs.append(name + ": not found")
    elif json.loads(raw)["networkInterfaces"][0].get("accessConfigs"):
        errs.append(name + ": has external access config")
print("; ".join(errs) or "OK")')"
  [ "$res" = OK ] && pass A11 "$router/$nat AUTO_ONLY all ranges; $server and $victim have no external IP" || fail A11 "$res"
}

a6() {
  local host="${1:-$SERVER}" out np mem svc code
  out="$(rssh "$host" '
echo "NPROC=$(nproc)"
echo "MEMKB=$(awk "/^MemTotal/{print \$2}" /proc/meminfo)"
echo "SVC=$(for s in wazuh-manager wazuh-indexer wazuh-dashboard filebeat; do printf "%s:%s " $s $(systemctl is-active $s); done)"
echo "HTTP=$(curl -sk -o /dev/null -w "%{http_code}" https://localhost/)"')"
  np="$(sed -n 's/^NPROC=//p' <<<"$out")"; mem="$(sed -n 's/^MEMKB=//p' <<<"$out")"
  svc="$(sed -n 's/^SVC=//p' <<<"$out")"; code="$(sed -n 's/^HTTP=//p' <<<"$out")"
  # 7.5 GiB = 7864320 kB
  if [ "$np" = 4 ] && [ "${mem:-0}" -ge 7864320 ] && [ "$(grep -o ':active' <<<"$svc" | wc -l)" = 4 ] && [[ "$code" =~ ^(200|302)$ ]]; then
    pass A6 "nproc=$np mem_kb=$mem $svc http=$code"
  else
    fail A6 "nproc=${np:-?} mem_kb=${mem:-?} ${svc:-services=?} http=${code:-?}"
  fi
}

a7() {
  local agent="${1:-$VICTIM}" host="${2:-$SERVER}" out state aver mver
  out="$(rssh "$host" '
L=$(sudo /var/ossec/bin/agent_control -l | grep -F "Name: $1,")
ID=$(sed -n "s/.*ID: \([0-9]*\),.*/\1/p" <<<"$L" | head -1)
echo "STATE=$(awk -F", " "{print \$NF}" <<<"$L" | head -1)"
[ -n "$ID" ] && echo "AVER=$(sudo /var/ossec/bin/agent_control -i $ID | grep -i version | grep -oE "v[0-9]+\.[0-9]+\.[0-9]+" | head -1)"
echo "MVER=$(sudo /var/ossec/bin/wazuh-control info | grep -oE "v[0-9]+\.[0-9]+\.[0-9]+" | head -1)"' "$agent")"
  state="$(sed -n 's/^STATE=//p' <<<"$out")"; aver="$(sed -n 's/^AVER=//p' <<<"$out")"; mver="$(sed -n 's/^MVER=//p' <<<"$out")"
  if [ "$state" = Active ] && [ -n "$aver" ] && [ -n "$mver" ] && \
     [ "$(printf '%s\n%s\n' "${aver#v}" "${mver#v}" | sort -V | tail -1)" = "${mver#v}" ]; then
    pass A7 "$agent Active agent=$aver manager=$mver"
  else
    fail A7 "$agent state=${state:-absent} agent=${aver:-?} manager=${mver:-?}"
  fi
}

a8() {
  local host="${1:-$SERVER}"; shift || true
  local pkgs="$*" out src held missing=""
  if [ -z "$pkgs" ]; then
    case "$host" in
      "$SERVER") pkgs="wazuh-manager wazuh-indexer wazuh-dashboard filebeat" ;;
      *) pkgs="wazuh-agent" ;;
    esac
  fi
  out="$(rssh "$host" '
echo "SRC=$(grep -rhsE "^[[:space:]]*(deb |URIs:).*packages\.wazuh\.com" /etc/apt/sources.list /etc/apt/sources.list.d/ | wc -l)"
echo "HELD=$(apt-mark showhold | tr "\n" " ")"')"
  src="$(sed -n 's/^SRC=//p' <<<"$out")"; held=" $(sed -n 's/^HELD=//p' <<<"$out") "
  for p in $pkgs; do [[ "$held" == *" $p "* ]] || missing="$missing $p"; done
  if [ "$src" = 0 ] && [ -z "$missing" ]; then
    pass A8 "$host wazuh apt source inactive; held: $pkgs"
  else
    fail A8 "$host active_wazuh_sources=${src:-?} not_held:${missing:- none}"
  fi
}

# A9 counts sshd alerts for an agent that are not in the authentication_success
# group, so routine administrator logins (rule 5715) do not satisfy it.
a9() {
  local agent="${1:-$VICTIM}" min="${2:-1}" host="${3:-$SERVER}" out n
  out="$(rssh "$host" '
sudo python3 -I -c "
import json, sys, collections
n = 0; seen = collections.Counter()
with open(\"/var/ossec/logs/alerts/alerts.json\", errors=\"replace\") as f:
    for line in f:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        r = a.get(\"rule\", {})
        g = r.get(\"groups\", [])
        if a.get(\"agent\", {}).get(\"name\") == sys.argv[1] and \"sshd\" in g and \"authentication_success\" not in g:
            n += 1; seen[(r.get(\"id\"), r.get(\"level\"), r.get(\"description\"))] += 1
print(\"COUNT=%d\" % n)
for (i, l, d), c in sorted(seen.items()):
    print(\"RULE=id %s level %s x%d: %s\" % (i, l, c, d))
" "$1"' "$agent")"
  n="$(sed -n 's/^COUNT=//p' <<<"$out")"
  sed -n 's/^RULE=/A9   rule /p' <<<"$out"
  [ "${n:--1}" -ge "$min" ] && pass A9 "$agent sshd non-success alerts=$n (min $min)" || fail A9 "$agent sshd non-success alerts=${n:-unreadable} (min $min)"
}

a10() {
  local proj res
  proj="$(gcloud config get-value project 2>/dev/null)"
  res="$(PROJ="$proj" python3 -I - "$REPO/runs" "$REPO/docs" <<'PY'
import os, re, sys
ip = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
pw = re.compile(r"password\s*[:=]\s*\S", re.I)
proj = os.environ.get("PROJ", "").strip()
# 169.254.169.254 is Google's fixed link-local metadata server: allowed only as a whole address token.
meta = "169.254.169.254"
meta_in_token = re.compile(r"[\d.]169\.254\.169\.254|169\.254\.169\.254(?:\d|\.\d)")
hits = []
for root in sys.argv[1:]:
    for dp, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(dp, f)
            text = open(p, errors="replace").read()
            rel = os.path.relpath(p, os.path.dirname(root))
            for m in ip.finditer(text):
                if all(int(g) <= 255 for g in m.groups()) and m.group(0) not in ("127.0.0.1", meta) \
                        and not (m.group(0) == "35.235.240.0" and text[m.end():m.end() + 3] == "/20"):
                    hits.append(rel + ": IPv4"); break
            if meta_in_token.search(text) and rel + ": IPv4" not in hits: hits.append(rel + ": IPv4")
            if pw.search(text): hits.append(rel + ": password value")
            if proj and proj in text: hits.append(rel + ": project id")
print("; ".join(hits) or "OK")
PY
)"
  [ "$res" = OK ] && pass A10 "runs/ and docs/ hold no IPv4 (except the metadata server address), password value or project id" || fail A10 "$res"
}

if [ "${1:-}" = all ]; then
  a1; a2; a3; a4; a5; a11; a6; a7; a8 "$SERVER"; a8 "$VICTIM"; a9; a10
elif [[ "${1:-}" =~ ^a([1-9]|1[01])$ ]]; then
  fn="$1"; shift; "$fn" "$@"
else
  echo "usage: $0 all | a1..a11 [args]" >&2; exit 2
fi
echo "SUMMARY fail=$FAILS"
[ "$FAILS" -eq 0 ]
