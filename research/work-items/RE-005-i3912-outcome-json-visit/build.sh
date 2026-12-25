#!/bin/bash
# RE-005 #3912. One offline compiler invocation at a time.
set -euo pipefail
p=$(dirname "$0")
v=research/work-items/RE-005-i3912-json-vote-register
out=${1:?fresh output directory under work}
if [[ ${2-} == deps ]]; then
    sed 's/--jobs 5/--jobs 1/' "$v/deps.sh" | bash -s -- "$out"
    exit
fi
base=${2:?locked dependency directory}
mkdir "$out"
# Retain the previous ten readers' exact model and the original negative result.
sed 's/-threads=3/-threads=1/' "$v/build.sh" | bash -s -- "$out/reference" "$base" candidate
d="$base/deps/x86_64-unknown-linux-gnu/release/deps"
crate=node115_alt_trading_action_deserialize
rust_src=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust
cfg=("--remap-path-prefix=$rust_src=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860"
     --edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d"
     -Ldependency="$base/deps/release/deps" -Copt-level=3 -Cembed-bitcode=yes
     -Coverflow-checks=on -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=1
     --extern "$crate=$out/reference/lib$crate.rlib")
for lib in serde serde_json tikv_jemallocator; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    cfg+=(--extern "$lib=${f[0]}")
done
for role in primary peer; do
    mkdir "$out/$role"
    args=(-Ccodegen-units=1)
    if [[ $role == peer ]]; then args=(-Ccodegen-units=2 --cfg peer); fi
    rustc +1.95.0 "${cfg[@]}" --crate-name vote_drop --out-dir "$out/$role" "$p/drop.rs" "${args[@]}"
done
# Use the identical IO error users in the StrRead compilations.
# Keep this separate from the original vote harness and its reference miss.
for role in stock visitor alt; do
    mkdir "$out/$role"
    cat "$p/outcome.rs" >"$out/$role/main.rs"
    sed -n '/^pub trait DropsIoError {/,$p' "$out/reference/main.rs" >>"$out/$role/main.rs"
    units=16
    if [[ $role == alt ]]; then units=3; fi
    args=()
    if [[ $role != stock ]]; then
        args=(-Cllvm-args=-capture-tracking-max-uses-to-explore=512)
    fi
    rustc +1.95.0 "${cfg[@]}" --crate-name vote_json --out-dir "$out/$role" \
        "$out/$role/main.rs" -Ccodegen-units="$units" --cfg 'feature="io-drop-value"' "${args[@]}"
done
