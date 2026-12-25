#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-acks/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); T=$H/hl/file_mod_time_tracker; mkdir -p "$T"
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
go() { echo "\$ HOME=\$H hl-node --chain Local send-slack-alert 'disk full'   # $1"; HOME=$H t "$BIN" --chain Local send-slack-alert 'disk full' 2>&1 | sed "s#$H#\$H#g"; echo; }
printf '[]' > "$T/crit_msg_ignore.json"
printf '[{"code_location":"crit_msg.rs:1:1","last_seen_before":"9999-12-31T23:59:59"},["b.rs:2:3","2001-01-01T00:00:00"]]' > "$T/bug_alert_ack.json"
go "two acknowledgements, map and sequence forms"
printf '[{"extra":[{}],"last_seen_before":"2024-02-29T00:00:00.5","code_l\\u006fcation":""}]' > "$T/bug_alert_ack.json"
go "an unknown key, an escaped key and a fraction"
printf '[{"code_location":"a","last_seen_before":"2024-02-30T00:00:00"}]' > "$T/bug_alert_ack.json"
go "an out-of-range last_seen_before"
printf '[{"code_location":"a"}]' > "$T/bug_alert_ack.json"
go "a missing field"
printf '[["a","2024-01-01T00:00:00",0]]' > "$T/bug_alert_ack.json"
go "a third element in the sequence form"
echo "\$ od -c \$H/hl/file_mod_time_tracker/bug_alert_ack.json   # never rewritten"
od -c "$T/bug_alert_ack.json"
rm -rf "$H"
