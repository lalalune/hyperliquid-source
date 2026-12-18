#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
out=$PWD/work/fees-total-field
manifest=$p/../RE-004-node115-token-info-writers/harness/Cargo.toml
mkdir -p "$out"
rustc +1.95.0 -Vv
for run in a b; do
    root=$out/$run
    cargo +1.95.0 build --manifest-path "$manifest" --locked --offline --release \
        -p token_info_bin -j3 --target-dir "work/fees-day-pretty/$run" >"$out/$run.log" 2>&1
    libs=work/fees-day-pretty/$run/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    compile() {
        mkdir -p "$1"
        rustc +1.95.0 "${args[@]}" --crate-name probe -Ccodegen-units=1 -Clto=thin \
            -Csave-temps -Cllvm-args=-inlinehint-threshold=80 -Cllvm-args=-inline-cold-callsite-threshold=80 \
            -Cllvm-args=-inline-threshold=100 -Cllvm-args=-import-cold-multiplier=0 \
            --out-dir "$1" "$2"
        nm -SC "$1"/probe.probe.*.o | grep 'probe::total'
    }
    compile "$root" "$p/total.rs"
done
sed 's/"total_fees_collected"/"Total_fees_collected"/' "$p/total.rs" >"$out/wrong.rs"
compile "$out/wrong" "$out/wrong.rs"
rustc +1.95.0 "${args[@]}" --test "$p/total.rs" -o "$out/subsets"
"$out/subsets" --test-threads=1 | sed 's/; finished in .*//'
echo 'Eight signed boundaries passed.'
