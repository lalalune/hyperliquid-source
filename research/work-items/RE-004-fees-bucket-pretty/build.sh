#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
out=$PWD/work/fees-bucket-pretty
manifest=$p/../RE-004-node115-token-info-writers/harness/Cargo.toml
mkdir -p "$out"
rustc +1.95.0 -Vv
for run in a b; do
    root=$out/$run
    cargo +1.95.0 build --manifest-path "$manifest" --locked --offline --release \
        -p token_info_bin -j3 --target-dir "$root" >"$out/$run.log" 2>&1
    libs=$root/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    compile() {
        mkdir -p "$1"
        rustc +1.95.0 "${args[@]}" --crate-name probe -Ccodegen-units=16 -Clto=thin \
            -Csave-temps -Cllvm-args=-inline-cold-callsite-threshold=80 \
            -Cllvm-args=-inline-threshold=100 -Cllvm-args=-import-cold-multiplier=0 \
            --out-dir "$1" "$2"
        nm -SC "$1"/probe.probe.*.o | grep 'Bucket>::serialize'
    }
    compile "$root" "$p/bucket.rs"
done
sed 's/rename = "F"/rename = "f"/' "$p/bucket.rs" >"$out/wrong.rs"
compile "$out/wrong" "$out/wrong.rs"
rustc +1.95.0 "${args[@]}" --test "$p/bucket.rs" -o "$out/subsets"
"$out/subsets" --test-threads=1
echo 'All 64 subsets passed.'
