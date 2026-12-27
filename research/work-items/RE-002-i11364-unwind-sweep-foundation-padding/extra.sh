#!/usr/bin/env bash
# Reuse the two locked allocator builds and keep each source in a separate directory.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out=$(realpath "$1")
items=research/work-items
map=RE-001-node115-map-builders-2da6f50
compact=RE-001-node115-compact-builders-2da4e70
text=RE-001-node115-text-builders-2dacee0
blocking=RE-001-node115-nested-blocking-captures
target="$out/build-RE-001-node115-untriggered-map-27ffea0"
deps="$target/x86_64-unknown-linux-gnu/release/deps"
mkdir "$out/$compact" "$out/$text" "$out/$blocking" "$out/$map"
bash "$items/$map/build.sh" "$out/builders" "$target" >"$out/builders.log" 2>&1 &
builders_pid=$!
# The original blocking probe's standalone allocator lockfile is stale.
# Use the same tikv_jemallocator dependency already compiled for the risk rows.
j="$out/build-RE-007-node115-risk-deficit-rows/release/deps"
old="$items/RE-001-node115-foundation-blocking"
p="$items/$blocking"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 CARGO_TARGET_DIR="$out/tokio" \
    cargo +1.95.0 build --manifest-path "$old/Cargo.toml" --offline --locked --release -j2 >"$out/tokio.log" 2>&1
d="$out/tokio/release/deps"
for profile in compact wide; do
    dir=$out/$blocking/$profile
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
wait "$builders_pid"
cp "$out"/builders/text/map_rows.*.rcgu.o "$out/$text/"
mkdir "$out/$map/link"
cp "$out"/builders/link/map_rows.*.rcgu.o "$out/$map/link/"
allocator=("$deps"/libtikv_jemallocator-*.rlib)
test "${#allocator[@]}" = 1
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes \
    -Csymbol-mangling-version=v0 --crate-type=lib --out-dir "$out/$compact" -L "dependency=$deps" \
    --extern "tikv_jemallocator=${allocator[0]}" --crate-name=map_rows \
    --extern "small_map=$out/builders/text/libsmall_map.rlib" --emit=obj -Ccodegen-units=6 \
    -Csave-temps "$items/$compact/src/rows.rs"
echo 'built compact, text, map and nested blocking objects'
