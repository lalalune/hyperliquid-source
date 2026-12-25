#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-token-deduction-115
base=research/work-items/RE-004-node115-schedule-request
mkdir -p work
o=$(mktemp -d work/scale.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/gate.rs" "$base/Cargo.lock" src/action-dispatch/src/checks/{keys,special}.rs
cargo +1.95.0 build --offline --locked --release -j 4 --manifest-path "$base/Cargo.toml" --target-dir work/ann12
d=work/ann12/release/deps
idx=("$d"/libindexmap-*.rlib)
hb=("$d"/libhashbrown-*.rlib)
test "${#idx[@]}" = 1
test "${#hb[@]}" = 1
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | sed -n "s/^commit-hash: //p")
flags=(--remap-path-prefix "$p/l1=l1" --remap-path-prefix "$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition 2024 -Copt-level=3 -Clto=off -Coverflow-checks=yes -A dead_code
       -L "dependency=$d" --extern "indexmap=${idx[0]}" --extern "hashbrown=${hb[0]}")
rustc +1.95.0 "${flags[@]}" --test "$p/gate.rs" -o "$o/tests"
"$o/tests" --test-threads=1
for b in first second; do
    mkdir "$o/$b"
    mkdir "$o/$b/single"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 --crate-type lib --emit=obj "$p/gate.rs" --out-dir "$o/$b/single"
    nm -S --radix=d "$o/$b/single/"*.o | grep -E 'compact17h|extended17h'
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=16 --crate-type lib --emit=obj "$p/gate.rs" --out-dir "$o/$b"
    python3 -B "$p/verify_deduction.py" "$o/$b" "$@"
    set --
done
