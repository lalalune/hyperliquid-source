#!/usr/bin/env bash
set -eu
base=research/work-items/RE-001-node115-foundation-blocking
p=$base-handoff
d=$1
j=$2
dir=$3
units=${4:-4}
mkdir -p "$dir"
# Keep the io::Error drop glue callable through its full pointer ABI.
sed -e 's:include!("../../../src/:include!(concat!(env!("REPLAY_ROOT"), "/src/:' \
    -e '1s:");$:"));:' \
    -e '/^pub fn retain() {/a\    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));' \
    "$base/lib.rs" > "$dir/replay.rs"
export REPLAY_ROOT="$PWD"
flags=(--edition=2024 -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes
       -C save-temps --out-dir "$dir" -L "dependency=$d" -L "dependency=$j")
rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
    -C relocation-model=pic --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$dir/replay.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
    --extern "blocking=$dir/libblocking.rlib" "$p/driver.rs"
