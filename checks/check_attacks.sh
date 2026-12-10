#!/usr/bin/env bash
# Attack observation checks for the Wazuh detection lab: what Wazuh alerted on
# for an agent in a test window, how that compares with the written prediction,
# and whether a test left anything behind on the victim.
#
# Usage:
#   checks/check_attacks.sh obs <label> <agent> <start-epoch> <end-epoch>
#       Lists every distinct alert (rule id, level, description, MITRE ids,
#       groups, Suricata signature) for <agent> between start and end + 60 s,
#       the latency of the first non-noise alert, then "FIRED n=<count>" or
#       "MISSED n=0". Known idle noise (NOISE below) is listed but not counted,
#       unless the prediction for <label> names that rule id.
#   checks/check_attacks.sh expect <label> [obs-file] [predictions-file...]
#       Compares an obs result (default runs/baseline-<label>.txt) with the
#       prediction for <label> (default runs/baseline-predictions.txt and
#       runs/baseline-predictions-2.txt). Prints MATCH or MISMATCH with both sides.
#       MATCH means the verdicts agree and, for FIRED, every predicted rule id
#       was observed outside the noise list.
#   checks/check_attacks.sh clean [host]
#       Asserts no test leftovers on the victim (default lab-victim): user
#       labtest, its crontab, /etc/cron.d/labtest, /etc/labtest-* files, and
#       /etc/hosts and the syscheck /etc entry against the values recorded in
#       runs/baseline-hosts-sha.txt and runs/baseline-syscheck-etc.txt (each skipped,
#       and reported as such, until it is recorded).
#
# Account, project, and IP values are never printed.
set -u

export PATH="$HOME/google-cloud-sdk/bin:$PATH"
ZONE="${ZONE:-asia-south1-a}"
SERVER="${SERVER:-wazuh-server}"
VICTIM="${VICTIM:-lab-victim}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
FAILS=0

# Idle noise seen on the lab agents. Each entry: rule id and a condition on the
# alert. These come from the lab's own traffic: the VM guest agent's HTTP client
# (Suricata user-agent signatures), administrator IAP SSH logins, the PAM
# sessions of those logins (sshd and the systemd user manager they start) and of
# the harness's root sudo, and the harness's own sudo commands.
NOISE='[
  ["86601", "signature", "Go-http-client"],
  ["86601", "signature", "Go HTTP Client"],
  ["5715",  "any", ""],
  ["5501",  "full_log", "(sshd:session)"],
  ["5502",  "full_log", "(sshd:session)"],
  ["5501",  "full_log", "(systemd-user:session)"],
  ["5502",  "full_log", "(systemd-user:session)"],
  ["5501",  "full_log", "(sudo:session): session opened for user root"],
  ["5502",  "full_log", "(sudo:session): session closed for user root"],
  ["5402",  "any", ""]
]'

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

# Print the prediction line for a label from the predictions files.
pred_line() {
  local label="$1"; shift
  [ $# -gt 0 ] || set -- "$REPO/runs/baseline-predictions.txt" "$REPO/runs/baseline-predictions-2.txt"
  cat "$@" 2>/dev/null | grep -E "^$label \|" | tail -1
}

# Rule ids a prediction names, comma-separated ("" when none).
pred_rules() { pred_line "$@" | sed -nE 's/.*\| rules=([0-9,]+) \|.*/\1/p'; }

obs() {
  local label="$1" agent="$2" start="$3" end="$4" keep out
  keep="$(pred_rules "$label")"
  echo "OBS $label agent=$agent window=$start..$((end + 60)) noise_exempt=${keep:-none}"
  out="$(rssh "$SERVER" '
sudo python3 -I -c "
import json, sys, collections
from datetime import datetime
agent, start, end = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]) + 60
noise = json.loads(sys.argv[4]); keep = set(filter(None, sys.argv[5].split(\",\")))
def is_noise(a):
    r = a.get(\"rule\", {}); rid = r.get(\"id\")
    if rid in keep: return False
    sig = a.get(\"data\", {}).get(\"alert\", {}).get(\"signature\", \"\")
    for nid, kind, text in noise:
        if nid != rid: continue
        if kind == \"any\": return True
        if kind == \"signature\" and text in sig: return True
        if kind == \"full_log\" and text in a.get(\"full_log\", \"\"): return True
    return False
seen = collections.Counter(); n = 0; first = None
with open(\"/var/ossec/logs/alerts/alerts.json\", errors=\"replace\") as f:
    for line in f:
        try:
            a = json.loads(line)
            ts = datetime.strptime(a[\"timestamp\"], \"%Y-%m-%dT%H:%M:%S.%f%z\").timestamp()
        except (ValueError, KeyError):
            continue
        if a.get(\"agent\", {}).get(\"name\") != agent or not start <= ts <= end:
            continue
        r = a.get(\"rule\", {}); nz = is_noise(a)
        sig = a.get(\"data\", {}).get(\"alert\", {}).get(\"signature\", \"-\")
        seen[(r.get(\"id\"), r.get(\"level\"), r.get(\"description\"), \",\".join(r.get(\"mitre\", {}).get(\"id\", [])) or \"-\", \",\".join(r.get(\"groups\", [])), sig, nz)] += 1
        if not nz:
            n += 1
            first = ts if first is None else min(first, ts)
for (i, l, d, m, g, s, nz), c in sorted(seen.items(), key=lambda kv: (kv[0][6], int(kv[0][0] or 0))):
    print(\"RULE=id %s level %s x%d noise=%s mitre=%s groups=%s signature=%s desc=%s\" % (i, l, c, \"yes\" if nz else \"no\", m, g, s, d))
print(\"LATENCY=%s\" % (\"%.1f\" % (first - start) if first is not None else \"-\"))
print(\"COUNT=%d\" % n)
" "$@"' "$agent" "$start" "$end" "$(printf '%q' "$(tr -d '\n' <<<"$NOISE")")" "$(printf '%q' "$keep")")"
  sed -n 's/^RULE=/OBS rule /p' <<<"$out"
  echo "OBS first_alert_latency_s=$(sed -n 's/^LATENCY=//p' <<<"$out")"
  local n; n="$(sed -n 's/^COUNT=//p' <<<"$out")"
  if [ -z "$n" ]; then
    fail OBS "$label alerts unreadable"
  elif [ "$n" -gt 0 ]; then
    echo "FIRED n=$n"
  else
    echo "MISSED n=0"
  fi
}

expect() {
  local label="$1" file="${2:-$REPO/runs/baseline-$1.txt}"; shift; [ $# -gt 0 ] && shift
  local p pv prules ov orules missing="" r
  p="$(pred_line "$label" "$@")"
  [ -n "$p" ] || { fail EXPECT "$label no prediction found"; return; }
  pv="$(sed -nE 's/.*\| predicted=(FIRED|MISSED) \|.*/\1/p' <<<"$p")"
  prules="$(sed -nE 's/.*\| rules=([0-9,]+|none) \|.*/\1/p' <<<"$p")"
  ov="$(grep -oE '^(FIRED|MISSED) n=[0-9]+' "$file" 2>/dev/null | tail -1)"
  orules="$(sed -nE 's/^OBS rule id ([0-9]+) .* noise=no .*/\1/p' "$file" 2>/dev/null | sort -un | paste -sd, -)"
  if [ "$pv" = FIRED ]; then
    for r in ${prules//,/ }; do [[ ",$orules," == *",$r,"* ]] || missing="$missing $r"; done
  fi
  local detail="$label predicted=$pv rules=${prules:-?} | observed=${ov:-none} rules=${orules:-none}${missing:+ | predicted rules not observed:$missing}"
  if [ -n "$ov" ] && [ "${ov%% *}" = "$pv" ] && [ -z "$missing" ]; then
    echo "MATCH $detail"
  else
    echo "MISMATCH $detail"
  fi
}

clean() {
  local host="${1:-$VICTIM}" out hosts etc want_hosts want_etc bad=""
  out="$(rssh "$host" '
echo "USER=$(getent passwd labtest >/dev/null && echo present || echo absent)"
echo "CRONTAB=$(sudo test -e /var/spool/cron/crontabs/labtest && echo present || echo absent)"
echo "CROND=$(test -e /etc/cron.d/labtest && echo present || echo absent)"
echo "ETCFILES=$(find /etc -maxdepth 1 -name "labtest-*" | wc -l)"
echo "HOSTS=$(sha256sum /etc/hosts | cut -d" " -f1)"
echo "ETC=$(sudo grep -E "<directories[^>]*>[^<]*/etc(,|<)" /var/ossec/etc/ossec.conf | sed "s/^[[:space:]]*//")"')"
  [ -n "$out" ] || { fail CLEAN "$host unreachable"; return; }
  [ "$(sed -n 's/^USER=//p' <<<"$out")" = absent ] || bad="$bad user_labtest"
  [ "$(sed -n 's/^CRONTAB=//p' <<<"$out")" = absent ] || bad="$bad labtest_crontab"
  [ "$(sed -n 's/^CROND=//p' <<<"$out")" = absent ] || bad="$bad cron.d/labtest"
  [ "$(sed -n 's/^ETCFILES=//p' <<<"$out")" = 0 ] || bad="$bad etc_labtest_files=$(sed -n 's/^ETCFILES=//p' <<<"$out")"
  hosts="$(sed -n 's/^HOSTS=//p' <<<"$out")"; etc="$(sed -n 's/^ETC=//p' <<<"$out")"
  want_hosts="$(cut -d' ' -f1 "$REPO/runs/baseline-hosts-sha.txt" 2>/dev/null)"
  want_etc="$(cat "$REPO/runs/baseline-syscheck-etc.txt" 2>/dev/null)"
  local hs="hosts=not_recorded_yet" es="syscheck_etc=not_recorded_yet"
  if [ -n "$want_hosts" ]; then hs="hosts=match"; [ "$hosts" = "$want_hosts" ] || { hs="hosts=differs"; bad="$bad hosts_sha"; }; fi
  if [ -n "$want_etc" ]; then es="syscheck_etc=match"; [ "$etc" = "$want_etc" ] || { es="syscheck_etc=differs"; bad="$bad syscheck_etc"; }; fi
  if [ -z "$bad" ]; then
    pass CLEAN "$host no labtest user, crontab, cron.d file or /etc/labtest-* files; $hs; $es"
  else
    fail CLEAN "$host leftovers:$bad; $hs; $es"
  fi
}

case "${1:-}" in
  obs|expect|clean) fn="$1"; shift; "$fn" "$@" ;;
  *) echo "usage: $0 obs <label> <agent> <start> <end> | expect <label> [obs-file] [predictions...] | clean [host]" >&2; exit 2 ;;
esac
echo "SUMMARY fail=$FAILS"
[ "$FAILS" -eq 0 ]
