#!/usr/bin/env bash
# Build the reset_recent_ois probe. Usage: build.sh OUT (a new or empty directory). Repo-relative paths only.
set -eu
p=research/work-items/RE-001-node115-reset-recent-ois-run
g=research/work-items/RE-001-node115-foundation-bucket-run
out=$1
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/locks" cargo +1.95.0 build --release --offline --locked -j2 \
    --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/base" cargo +1.95.0 build --release --offline --locked -j2 \
    --manifest-path "$p/base/Cargo.toml"
d=$out/locks/release/deps
h=$out/base/release/deps
o=$out/probe
mkdir -p "$o"
echo 'fn main(){ probe::retain(); }' > "$o/driver.rs"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
       -C save-temps --out-dir "$o" -L "dependency=$d" -L "dependency=$o" -L "dependency=$h")
lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
rustc +1.95.0 --crate-name guardenv "${lib[@]}" "${flags[@]}" \
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" "$g/guardenv.rs"
rustc +1.95.0 --crate-name probe "${lib[@]}" "${flags[@]}" \
    --extern "guardenv=$o/libguardenv.rlib" \
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/probe.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "probe=$o/libprobe.rlib" "$o/driver.rs"
