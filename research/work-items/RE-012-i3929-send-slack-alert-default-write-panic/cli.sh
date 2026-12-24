#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-default-write-panic/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); H2=$(mktemp -d)
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
mkdir -p "$H/hl"; chmod 0555 "$H/hl"
echo "\$ chmod 0555 \$H/hl; env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE HOME=\$H hl-node --chain Local send-slack-alert x"
HOME=$H t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H#\$H#g;s#'main' ([0-9]*)#'main' (<pid>)#"
echo "\$ find /tmp/\$H \$H   # nothing staged, not even at the /tmp fallback of 0x1502f90"
find "/tmp/$H" "$H" 2>&1 | sed "s#$H#\$H#g"
echo
echo "\$ RUST_BACKTRACE=1 HOME=\$H hl-node --chain Local send-slack-alert x   # backtrace output is not reconstructed"
HOME=$H RUST_BACKTRACE=1 t env -u RUST_LIB_BACKTRACE "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H#\$H#g"
chmod 0755 "$H/hl"
echo
mkdir -p "$H2/hl/file_mod_time_tracker"; printf '{}' > "$H2/hl/file_mod_time_tracker/crit_msg_ignore.json"; chmod 0555 "$H2/hl/file_mod_time_tracker"
echo "\$ HOME=\$H2 hl-node --chain Local send-slack-alert x   # undecodable ignore list, read-only tracker dir, no ack file"
HOME=$H2 t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE "$BIN" --chain Local send-slack-alert x 2>&1 | sed "s#$H2#\$H2#g;s#'main' ([0-9]*)#'main' (<pid>)#"
echo "\$ find \$H2 -type f"
find "$H2" -type f | sed "s#$H2#\$H2#g;s#_tmp/.*#_tmp/<generated name>#"
chmod 0755 "$H2/hl/file_mod_time_tracker"; rm -rf "$H" "$H2"
