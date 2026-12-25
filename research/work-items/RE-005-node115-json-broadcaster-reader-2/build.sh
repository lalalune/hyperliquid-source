#!/usr/bin/env bash
# build.sh OUT DEPS [DRIVER]: offline ThinLTO build of driver.rs (or DRIVER), run from the repository root.
# DEPS is the target directory of the locked RE-010 harness with the repository's serde_json 1.0.152, made here when absent
# by the build.sh of RE-010-node115-agy-wire-delayed-action (the same deps that reproduce 0x1f5ab90).
set -euo pipefail
out=${1:?new object directory}
deps=${2:?dependency directory}
p=$(realpath "$(dirname "$0")")
src=$(realpath "${3:-$p/driver.rs}")
packets=$PWD/research/work-items
if [[ ! -d "$deps/x86_64-unknown-linux-gnu/release/deps" ]]; then
    bash "$packets/RE-010-node115-agy-wire-delayed-action/build.sh" "$deps.agy" "$deps" > /dev/null
    rm -rf "$deps.agy"
fi
d=$deps/x86_64-unknown-linux-gnu/release/deps
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$deps/release/deps" -Copt-level=3
     -Cembed-bitcode=yes -Coverflow-checks=on -Awarnings)
for lib in serde const_hex alt_u256 bytes chrono serde_json rmp_serde tikv_jemallocator node115_alt_trading_action_deserialize; do
    f=("$d"/lib"$lib"-*.rlib)
    test "${#f[@]}" = 1
    cfg+=(--extern "$lib=${f[0]}")
done
rm -rf "$out" && mkdir -p "$out"
# The repository model of the Ethereum fixed byte arrays (RE-011-alt-evm-decoders).
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=16 --crate-name alt_evm_primitives --crate-type rlib --out-dir "$out" \
    "$packets/RE-011-alt-evm-decoders/harness/p/src/lib.rs"
# The objects are complete before the link, which is not needed.
rustc +1.95.0 "${cfg[@]}" -Ccodegen-units=10 --extern alt_evm_primitives="$out/libalt_evm_primitives.rlib" \
    --crate-name delayed_action_json -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 --out-dir "$out" "$src"
find "$out" -name '*.bc' -delete
