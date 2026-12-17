#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-010-node115-action-inner-writer/only-bytes
out=work/action-wire-115/only-bytes
domain=work/action-wire-115/domain-proof/target
target=x86_64-unknown-linux-gnu
deps="$domain/$target/release/deps"
rustc +1.95.0 --version
cargo +1.95.0 build --locked --offline --target "$target" --manifest-path src/action-wire/Cargo.toml \
    --target-dir "$out" --lib
args=()
for name in serde rmp_serde; do
    lib=("$deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1 && test -f "${lib[0]}"
    args+=(--extern "$name=${lib[0]}")
done
rustc +1.95.0 --edition=2021 --target "$target" -L "dependency=$deps" \
    -L "dependency=$domain/release/deps" -L "dependency=$out/$target/debug/deps" \
    --extern "action_wire=$out/$target/debug/libaction_wire.rlib" "${args[@]}" \
    "$d/control.rs" -o "$out/control"
