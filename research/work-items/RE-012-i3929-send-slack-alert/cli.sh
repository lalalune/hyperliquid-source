#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); H2=$(mktemp -d); H3=$(mktemp -d)
mkdir -p "$H/hl/file_mod_time_tracker"; printf '[]' > "$H/hl/file_mod_time_tracker/crit_msg_ignore.json"; printf '[]' > "$H/hl/file_mod_time_tracker/bug_alert_ack.json"
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
echo "\$ HOME=\$H hl-node --chain Local send-slack-alert 'disk full'   # both trackers contain []"
HOME=$H t "$BIN" --chain Local send-slack-alert 'disk full' 2>&1 | sed "s#$H#\$H#g"
echo
echo "\$ HOME=\$H hl-node --chain Mainnet send-slack-alert 'disk full'   # both trackers contain []"
HOME=$H t "$BIN" --chain Mainnet send-slack-alert 'disk full' 2>&1 | sed "s#$H#\$H#g"
echo
echo "\$ HOME=\$H2 hl-node --chain Local send-slack-alert x   # fresh HOME, no tracker files"
HOME=$H2 t "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H2#\$H2#g"
echo "\$ find \$H2 | sort; tracker contents (od -c)"
find "$H2" | sort | sed "s#$H2#\$H2#g"
for f in crit_msg_ignore bug_alert_ack; do echo "$f.json:"; od -c "$H2/hl/file_mod_time_tracker/$f.json"; done
echo "\$ HOME=\$H2 hl-node --chain Local send-slack-alert x   # second run reads the written defaults"
HOME=$H2 t "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H2#\$H2#g"
echo
echo "\$ chmod 0555 \$H3/hl; HOME=\$H3 hl-node --chain Local send-slack-alert x   # default cannot be written"
mkdir -p "$H3/hl"; chmod 0555 "$H3/hl"
HOME=$H3 t "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H3#\$H3#g"
echo "\$ find /tmp/\$H3 -type f   # the staged file kept at the /tmp fallback of 0x1502f90"
find "/tmp/$H3" -type f | sed "s#$H3#\$H3#g;s#_tmp/.*#_tmp/<generated name>#"
rm -rf "/tmp/$H3"; rmdir /tmp/tmp 2>/dev/null
chmod 0755 "$H3/hl"; rm -rf "$H" "$H2" "$H3"
