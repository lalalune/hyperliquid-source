#!/usr/bin/env bash
# Compile and link independently of the captured executable. Never run the probes.
set -euo pipefail
p=$(dirname "$0")
out=$1
export CARGO_BUILD_JOBS=4
tokio=research/work-items/RE-001-node115-foundation-blocking
alloc=research/work-items/RE-011-i3922-permit-wait/harness
model=research/work-items/RE-011-i3922-task-stages
jobs=research/work-items/RE-011-i3922-simulation-jobs
mkdir -p "$out"
cp "$p/probe.rs" "$out"
# Use the existing #115 estimate input and error layout with Send payloads.
sed -n '/^type Output = Result/,/^}/p' "$model/stage.rs" | sed 's/dyn Any>/dyn Any + Send>/g' >"$out/output.rs"
src=$(cargo +1.95.0 metadata --offline --locked --format-version 1 --manifest-path "$tokio/Cargo.toml" |
  python3 -c 'import json, pathlib, sys
p, = [x for x in json.load(sys.stdin)["packages"] if x["name"] == "tokio" and x["version"] == "1.53.1"]
print(pathlib.Path(p["manifest_path"]).parent)')
RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/tokio" \
  cargo +1.95.0 build --release --offline --locked --manifest-path "$tokio/Cargo.toml" --target-dir "$out/tokio"
cargo +1.95.0 build --lib --release --offline --locked --manifest-path "$alloc/Cargo.toml" --target-dir "$out/alloc"
t=$out/tokio/release/deps
j=$out/alloc/release/deps
for mode in base wide three; do
    units=1
    if [[ $mode == three ]]; then units=3; fi
    if [[ $mode == wide ]]; then
        sed 's/context: \[u64; 4\]/context: [u64; 6]/' "$model/estimate.rs" >"$out/wide.rs"
        cat "$jobs/harness.rs" "$out/wide.rs" >"$out/jobs.rs"
    else
        cat "$jobs/harness.rs" "$model/estimate.rs" >"$out/jobs.rs"
    fi
    mkdir -p "$out/$mode"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -C overflow-checks=yes --cfg estimate \
        -C codegen-units=$units -C symbol-mangling-version=v0 -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-cold-callsite-threshold=45 -L dependency="$t" \
        --extern tokio="$(echo "$t"/libtokio-*.rlib)" -L dependency="$j" \
        --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$out/$mode" "$out/probe.rs"
done
# Reuse the larger, 16-aligned result layout from the task release packet.
sed -n '/^type Output = Result/,/^}/p' research/work-items/RE-011-i3922-task-release/output.rs >"$out/output.rs"
for mode in cost inline; do
    args=(-Cllvm-args=-inline-cold-callsite-threshold=63 -Cllvm-args=-inline-memaccess-cost=6)
    if [[ $mode == inline ]]; then args+=(-Cllvm-args=-inline-threshold=400); fi
    mkdir -p "$out/$mode"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -C overflow-checks=yes --cfg estimate \
        -C codegen-units=1 -C symbol-mangling-version=v0 -Clto=thin -Csave-temps \
        "${args[@]}" -L dependency="$t" \
        --extern tokio="$(echo "$t"/libtokio-*.rlib)" -L dependency="$j" \
        --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$out/$mode" "$out/probe.rs"
done
