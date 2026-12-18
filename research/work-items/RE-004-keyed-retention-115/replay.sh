#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-keyed-retention-115
base=src/node115-risk-spot-keyed-refresh
mkdir -p work
o=$(mktemp -d work/retention.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/keyed.rs" "$base/Cargo.lock" research/work-items/RE-007-risk-spot-split/split.rs
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml" --target-dir work/rayon28t
d=work/rayon28t/release/deps
flags=(--edition 2021 --crate-name keyed -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Cstrip=none -L "dependency=$d")
for dep in indexmap tikv_jemallocator rayon; do
    lib=("$d"/lib"$dep"-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$dep=${lib[0]}")
done
rustc +1.95.0 "${flags[@]}" -Ccodegen-units=4 --test "$p/keyed.rs" -o "$o/tests"
RAYON_NUM_THREADS=3 "$o/tests" --test-threads=1
for b in first second; do
    for n in 7 4; do
        mkdir -p "$o/$b/$n"
        rustc +1.95.0 "${flags[@]}" -Ccodegen-units="$n" -Csave-temps "$p/keyed.rs" --out-dir "$o/$b/$n"
    done
    python3 -B "$p/compare.py" "$o/$b" "$@"
    set --
done
