#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-shlex-quoting/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
R=$(mktemp -d); H="$R/home dir"; H2="$R/ok=home"
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
names() { sed "s#$R#\$R#g;s#'main' ([0-9]*)#'main' (<pid>)#;s#_tmp/[^ ']*#_tmp/<name>#g"; }
mkdir -p "$H/hl" "$H2/hl"
echo "\$ env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE HOME='\$R/home dir' PATH=/nonexistent hl-node --chain Local send-slack-alert x   # no mv on PATH"
HOME=$H t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE PATH=/nonexistent "$BIN" --chain Local send-slack-alert x 2>&1 | names
echo "\$ find '\$R/home dir' | sort   # the staged [] stays, no tracker was published"
find "$H" | sort | names
echo
echo "\$ HOME='\$R/ok=home' hl-node --chain Local send-slack-alert x   # control: mv available, '=' is quoted"
HOME=$H2 t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE "$BIN" --chain Local send-slack-alert x 2>&1 | names
echo "\$ find '\$R/ok=home' -type f | sort; cat the trackers"
find "$H2" -type f | sort | names
cat "$H2/hl/file_mod_time_tracker/crit_msg_ignore.json" "$H2/hl/file_mod_time_tracker/bug_alert_ack.json"; echo
rm -rf "$R"
