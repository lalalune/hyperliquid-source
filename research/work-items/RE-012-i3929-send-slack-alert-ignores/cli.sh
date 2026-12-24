#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-ignores/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); T=$H/hl/file_mod_time_tracker; mkdir -p "$T"
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
go() { echo "\$ HOME=\$H hl-node --chain Local send-slack-alert 'disk full'   # $1"; HOME=$H t "$BIN" --chain Local send-slack-alert 'disk full' 2>&1 | sed "s#$H#\$H#g"; echo; }
printf '[]' > "$T/bug_alert_ack.json"
printf '[{"until":"9999-12-31T23:59:59","required_matches":["label=N/A","testing alert: disk"]}]' > "$T/crit_msg_ignore.json"
go "a rule that matches the second handler string"
printf '[["2024-02-28T00:00:00",["never"]],{"required_matches":[],"extra":0,"until":"2000-01-01T00:00:00"}]' > "$T/crit_msg_ignore.json"
go "rules that do not match (fragment absent, cutoff passed)"
printf '[{"until":"2030-02-30T00:00:00","required_matches":[]}]' > "$T/crit_msg_ignore.json"
rm "$T/bug_alert_ack.json"
go "an out-of-range until, and bug_alert_ack missing"
echo "\$ od -c \$H/hl/file_mod_time_tracker/bug_alert_ack.json   # the default was still written before the refusal"
od -c "$T/bug_alert_ack.json"
printf '[["2024-01-01T00:00:00",[],0]]' > "$T/crit_msg_ignore.json"
go "a third element in the sequence form"
rm -rf "$H"
