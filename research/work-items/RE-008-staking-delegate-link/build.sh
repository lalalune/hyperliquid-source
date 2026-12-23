#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
here=$(dirname "$0")
src=research/work-items/RE-001-i3925-vaults-error-drop
out=$PWD/work/${1:?fresh work subdirectory}
mkdir "$out"
CARGO_HOME="$out/home" cargo +1.95.0 build --offline --locked --release -j4 \
    --manifest-path "$src/Cargo.toml" --target-dir "$out/deps" >"$out/build.log" 2>&1
deps=$out/deps/release/deps
args=()
for dep in bytes anyhow tikv_jemallocator rmp_serde serde_json; do
    r=("$deps"/lib"$dep"-*.rlib)
    test "${#r[@]}" = 1 && test -f "${r[0]}" || exit 1
    args+=(--extern "$dep=${r[0]}")
done
# The error slot needs 16-byte alignment for the aligned moves in TokenDelegate.
{ echo '#[repr(align(16))]'; cat "$src/src/tags.rs"; } >"$out/tags.rs"
cat "$src/src/lib.rs" "$here/staking.rs" >"$out/probe.rs"
cd "$out"
for mode in default caller; do
    mkdir "$mode"
    flags=()
    if [[ $mode = caller ]]; then flags+=(-Cllvm-args=-disable-branch-fold); fi
    rustc +1.95.0 --edition=2021 --crate-type=cdylib -Copt-level=3 -Coverflow-checks=yes \
        -Crelocation-model=pie -Csave-temps -Clinker=true -Ldependency="$deps" "${args[@]}" \
        -Clto=thin -Ccodegen-units=16 -Cllvm-args=-threads=3 "${flags[@]}" \
        --crate-name=node115_error_drop --out-dir "$mode" probe.rs
done
# One complete set of seven local CGUs, with branch folding disabled for staking.
# Refuse to link if the post-ThinLTO bitcode differs between the two invocations.
units=()
for i in 0 1 3 4 5 6 2; do
    files=(default/node115_error_drop.node115_error_drop.*-cgu."$i".rcgu.thin-lto-after-pm.bc)
    test "${#files[@]}" = 1
    file=${files[0]#default/}
    cmp "default/$file" "caller/$file"
    mode=default
    if [[ $i = 2 ]]; then mode=caller; fi
    units+=("$mode/${file%.thin-lto-after-pm.bc}.o")
done
ld -r -o group.o "${units[@]}"
