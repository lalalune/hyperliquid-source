#!/bin/bash
# CLI runs for RE-012-i3929-send-slack-alert-move-failure/offline.log. $1 = reconstructed hl-node binary.
set -u
BIN=$1
H=$(mktemp -d); H2=$(mktemp -d)
t() { local s=$(date +%s%N); "$@"; local rc=$?; echo "exit=$rc elapsed_ms=$(( ($(date +%s%N)-s)/1000000 ))"; }
names() { sed "s#$1#\$${2:-H}#g;s#'main' ([0-9]*)#'main' (<pid>)#;s#_tmp/[^ ]*#_tmp/<name>#g"; }
mkdir -p "$H/hl"
echo "\$ env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE HOME=\$H PATH=/nonexistent hl-node --chain Local send-slack-alert x   # no mv on PATH"
HOME=$H t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE PATH=/nonexistent "$BIN" --chain Local send-slack-alert x 2>&1 | names "$H"
echo "\$ find \$H | sort   # the staged [] stays, shell_rs_out exists, no tracker was published"
find "$H" | sort | names "$H"
echo "\$ cat \$H/hl/tmp/fu_write_string_to_file_tmp/*"
cat "$H"/hl/tmp/fu_write_string_to_file_tmp/*; echo
echo
mkdir -p "$H2/hl"
echo "\$ HOME=\$H2 hl-node --chain Local send-slack-alert x   # control: mv available"
HOME=$H2 t env -u RUST_BACKTRACE -u RUST_LIB_BACKTRACE "$BIN" --chain Local send-slack-alert x 2>&1 | names "$H2" H2
echo "\$ find \$H2 -type f | sort"
find "$H2" -type f | sort | names "$H2" H2
rm -rf "$H" "$H2"
