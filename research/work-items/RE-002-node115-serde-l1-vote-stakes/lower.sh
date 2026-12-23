#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=$(cd "${1:?profile build directory}" && pwd)
deps=$out/x86_64-unknown-linux-gnu/release/deps
lib=$(rustc +1.95.0 --print sysroot)/lib
llvm=$lib/libLLVM.so.22.1-rust-1.95.0-stable
test -f "$llvm"
gcc -std=c11 -Wall -Wextra -O2 "$packet/lifetime.c" "$llvm" "-Wl,-rpath,$lib" -o "$out/lower"
files=()
for f in "$deps"/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do
    if nm --defined-only "$f" | grep '7StrRead.*18deserialize_struct.*12L1VoteStakes' >/dev/null; then
        files+=("$f")
    fi
done
test "${#files[@]}" = 1
name=$(basename "${files[0]}" .o)
modules=("$deps"/*."${name#*.}".thin-lto-after-pm.bc)
test "${#modules[@]}" = 1 && test -f "${modules[0]}"
"$out/lower" "${modules[0]}" "$out/control.o" "$out/candidate.o" |tee "$out/lifetime.log"
