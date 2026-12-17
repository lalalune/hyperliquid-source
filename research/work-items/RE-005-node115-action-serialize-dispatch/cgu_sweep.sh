#!/usr/bin/env bash
# RE-005 / issue #3912: diagnostic codegen-unit sweep of the entry-context source (README).
# Usage (repository root, after build.sh BUILD_DIR): cgu_sweep.sh [BUILD_DIR]
# Compiles action_serialize.rs + entry_context.rs with the entry-context flags at 1-16 and 32 codegen
# units, runs each comparison binary, profiles the ten functions of verify.py PROFILE in it and
# rewrites cgu_sweep.tsv. Each sweep build directory is deleted after it is profiled.
set -euo pipefail

d="research/work-items/RE-005-node115-action-serialize-dispatch"
build="${1:-work/re005-action-serialize/build}"
deps="${CARGO_TARGET_DIR:-$PWD/work/re005-action-serialize/target}/release/deps"

rustc +1.95.0 --version
args=()
for name in serde rmp_serde tikv_jemallocator rmp; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
mkdir -p "$build"
cat "$d/action_serialize.rs" "$d/entry_context.rs" > "$build/entry_context_crate.rs"
out="$build/cgu_sweep.tsv"
printf 'codegen_units\tstart_va\tfunction\ttarget_bytes\tcompiled\tmatched\n' > "$out"
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 32; do
    b="$build/sweep-$n"
    rm -rf "$b"
    mkdir -p "$b"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units="$n" \
        -Csave-temps --target x86_64-unknown-linux-gnu --crate-type bin \
        --crate-name re005_action_serialize "${args[@]}" -L "dependency=$deps" \
        --out-dir "$b" "$build/entry_context_crate.rs"
    "$b/re005_action_serialize" > /dev/null
    PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --profile "$n" "$b" >> "$out"
    rm -rf "$b"
    echo "codegen units $n profiled"
done
cp "$out" "$d/cgu_sweep.tsv"
echo "cgu_sweep.tsv rewritten from $out"
