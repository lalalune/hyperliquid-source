#!/bin/bash
# Negative control: the same harness linked as a PIE executable uses local-exec TLS; as a cdylib it uses local-dynamic.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: exe-control.sh SCRATCH_DIR}
rustc +1.95.0 -V
for kind in executable cdylib; do
  case $kind in
    executable) pkg=hl_node115_revm_w18_bin; file=hl_node115_revm_w18_bin ;;
    cdylib) pkg=revm_revert_cdylib; file=librevm_revert_cdylib.so ;;
  esac
  d="$out/$kind"
  CARGO_TARGET_DIR="$d" CARGO_INCREMENTAL=0 RUSTFLAGS= cargo +1.95.0 build --release --locked --quiet \
    --manifest-path "$p/harness/Cargo.toml" -p $pkg
  f="$d/release/$file"
  line=$(nm -S --defined-only "$f" | grep "JournalEntryTr\$GT\$6revert")
  a=$(echo "$line" | cut -d" " -f1); s=$(echo "$line" | cut -d" " -f2)
  echo "$kind: JournalEntry::revert is $((16#$s)) bytes; its thread-local accesses:"
  objdump -d -M intel --no-show-raw-insn --start-address=0x$a --stop-address=$((16#$a + 16#$s)) "$f" \
    | grep -E "fs:|tls_get_addr|\[rcx[-+]0x" | sed -E "s/^ +[0-9a-f]+:\t/    /"
  rm -rf "$d"
done
