#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-reentrant/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); T=$H/hl/file_mod_time_tracker; mkdir -p "$T"
t() { local s=$(date +%s%N); "$@" 2>"$H/err" >"$H/out"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
go() {
  echo "\$ HOME=\$H hl-node --chain Local send-slack-alert 'disk full'   # $1"
  HOME=$H t "$BIN" --chain Local send-slack-alert 'disk full'
  echo "stdout bytes: $(wc -c < "$H/out")"; echo "stderr:"; sed "s#$H#\$H#g" "$H/err"; echo
}
printf '[]' > "$T/crit_msg_ignore.json"; printf '[]' > "$T/bug_alert_ack.json"
go "control: both trackers decode"
printf 'not json' > "$T/bug_alert_ack.json"
go "acknowledgements do not decode: one report"
printf '[]' > "$T/bug_alert_ack.json"
printf '[{"until":"2030-02-30T00:00:00","required_matches":["disk"]}]' > "$T/crit_msg_ignore.json"
go "ignores do not decode: loader report (1) and handler report (2)"
printf '[\377]' > "$T/crit_msg_ignore.json"; printf '{}' > "$T/bug_alert_ack.json"
go "both fail: counts 1, 2, then 3 prints only the lazy mutex line"
echo "\$ od -c \$H/hl/file_mod_time_tracker/*.json   # never rewritten"
od -c "$T/crit_msg_ignore.json"; od -c "$T/bug_alert_ack.json"
rm -rf "$H"
