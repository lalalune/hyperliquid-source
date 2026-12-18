#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-event-route-115
base=research/work-items/RE-004-node115-schedule-request
mkdir -p work
out=$(mktemp -d work/route.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,elftools,capstone;print(sys.version.split()[0],elftools.__version__,capstone.__version__)'
sha256sum "$p/route.rs" "$p/forward.rs" "$base/Cargo.lock" src/node115-base/src/{time,cadence}.rs
cargo +1.95.0 build --locked --offline -j 4 --release --manifest-path "$base/Cargo.toml" --target-dir work/ann12
d=work/ann12/release/deps
chrono=("$d"/libchrono-*.rlib)
lib=("$d"/libnode115_base-*.rlib)
test "${#chrono[@]}:${#lib[@]}" = 1:1
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
       -L "dependency=$d" --extern "node115_base=${lib[0]}" --extern "chrono=${chrono[0]}")
for probe in route forward; do
    rustc +1.95.0 "${flags[@]}" --test "$p/$probe.rs" -o "$out/$probe-tests"
    "$out/$probe-tests" --test-threads=1
done
for b in first second; do
    for probe in route forward; do
        mkdir -p "$out/$b/$probe"
        rustc +1.95.0 --crate-name route "${flags[@]}" -Clto=thin -Cllvm-args=-threads=1 -Csave-temps -Cembed-bitcode=yes --out-dir "$out/$b/$probe" "$p/$probe.rs"
    done
    python3 -B "$p/check.py" "$out/$b" "$@"
    set --
done
