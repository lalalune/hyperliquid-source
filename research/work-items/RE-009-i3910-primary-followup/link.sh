#!/bin/bash
# Retain the owned block store. The inspection ELF leaves native imports unresolved.
set -euo pipefail
b=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
cd "$1"
mapfile -t roots < <(nm -g --defined-only objects/app.evm_ser.*.o |
    awk '$2=="T" && $3 ~ /3row9put_block$/ {print $3}')
[[ ${#roots[@]} == 1 ]]
"$b/rust-lld" -flavor gnu --threads=1 -shared -Bsymbolic --gc-sections --no-relax --emit-relocs \
    -u "${roots[0]}" -o block.so objects/*.o
sha256sum block.so
nm -nSC --radix=d block.so | grep -E 'row::put_block$|tracker.*entry<\(\)|DBCommon.*>::write$|chrono::offset::utc::Utc::now$|drop_in_place::<.*BlockAndReceipts>$|BlockAndReceipts .*serialize.*FallibleWriter'
