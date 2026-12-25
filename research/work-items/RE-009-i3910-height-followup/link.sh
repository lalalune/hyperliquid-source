#!/bin/bash
# Produce a static inspection artifact with retained RELA entries. Its external symbols remain unresolved.
set -euo pipefail
b=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
cd "$1"
mapfile -t roots < <(nm -g --defined-only objects/app.evm_ser.*.o |
    awk '$2=="T" && $3 ~ /7hashrow(10put_height|9put_place)$/ {print $3}' | LC_ALL=C sort)
[[ ${#roots[@]} == 2 ]]
"$b/rust-lld" -flavor gnu --threads=1 -shared -Bsymbolic --gc-sections --no-relax --emit-relocs \
    -u "${roots[0]}" -u "${roots[1]}" -o rows.so objects/*.o
sha256sum rows.so
nm -nSC --radix=d rows.so | grep -E 'hashrow::put_(height|place)|hashrow::tracker.*::or_insert_with|::write_uint.*FallibleWriter|DBCommon.*>::write$'
