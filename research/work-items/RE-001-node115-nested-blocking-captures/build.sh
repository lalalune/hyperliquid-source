#!/usr/bin/env bash
# Build the two observed state layouts independently. No probe executable runs.
set -euo pipefail
out=${1:?supply a fresh directory under work/}
[[ $out == work/* && ! -e $out ]]
p=research/work-items/RE-001-node115-nested-blocking-captures
old=research/work-items/RE-001-node115-foundation-blocking
alloc=research/work-items/RE-001-node115-foundation-map-helpers
export CARGO_NET_OFFLINE=true
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 CARGO_TARGET_DIR="$PWD/$out/tokio" \
    cargo +1.95.0 build --manifest-path "$old/Cargo.toml" --offline --locked --release -j2
CARGO_TARGET_DIR="$PWD/$out/alloc" cargo +1.95.0 build --manifest-path "$alloc/Cargo.toml" \
    --offline --locked --release -j2 -p tikv-jemallocator
d=$out/tokio/release/deps
j=$out/alloc/release/deps
for profile in compact wide; do
    dir=$out/$profile
    mkdir -p "$dir"
    # Retain four original instantiations to keep the scheduler out of line.
    sed -n '1,/^capture!(pack1, 8);/p' "$old/lib.rs" |
        sed "s|../../../src/|$PWD/src/|" > "$dir/probe.rs"
    cat "$p/captures.rs" >> "$dir/probe.rs"
    cfg=()
    if [[ $profile == wide ]]; then cfg=(--cfg wide_state); fi
    flags=(--edition=2024 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes
           -C save-temps --out-dir "$dir" -L "dependency=$d" -L "dependency=$j" -L "dependency=$dir")
    lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
    rustc +1.95.0 --crate-name save "${lib[@]}" "${flags[@]}" "$p/save.rs"
    rustc +1.95.0 --crate-name blocking "${lib[@]}" "${flags[@]}" "${cfg[@]}" \
        --extern "tokio=$(echo "$d"/libtokio-*.rlib)" --extern "save=$dir/libsave.rlib" "$dir/probe.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "probe=$dir/libblocking.rlib" \
        --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" "$p/main.rs"
done
