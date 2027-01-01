#!/usr/bin/env bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --alone ]; }; then
    echo "usage: $0 <arg1> [--alone]" >&2
    exit 2
fi
root=$1
base=research/work-items/RE-001-node115-foundation-blocking
p=$base-handoff
shell=research/work-items/RE-001-foundation-shell-wait-2c7fa40
if [ "${2:-}" != --alone ]; then
    CARGO_TARGET_DIR="$root/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
      cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$base/Cargo.toml"
    CARGO_TARGET_DIR="$root/alloc" cargo +1.95.0 build --release --locked --offline -j4 \
      --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
fi
d=$root/tokio/release/deps
j=$root/alloc/release/deps
dir=$root/combined
if [ "${2:-}" = --alone ]; then dir=$root/alone; fi
units=4
mkdir -p "$dir"
if [ "${2:-}" = --alone ]; then
    sed -e '/^#\[global_allocator\]/,+1d' \
        -e 's/^fn main() {/pub fn retain() {\n    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));/' \
        "$shell/main.rs" >"$dir/replay.rs"
else
# Keep the io::Error drop glue callable through its full pointer ABI.
sed -e 's:include!("../../../src/:include!(concat!(env!("REPLAY_ROOT"), "/src/:' \
    -e '1s:");$:"));:' \
    -e '/^pub fn retain() {/a\    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));' \
    "$base/lib.rs" > "$dir/replay.rs"
sed -i '/^pub fn retain() {/a\    shell::main();' "$dir/replay.rs"
echo 'mod shell {' >>"$dir/replay.rs"
sed -e '/^#\[global_allocator\]/,+1d' -e 's/^fn main()/pub fn main()/' "$shell/main.rs" >>"$dir/replay.rs"
echo '}' >>"$dir/replay.rs"
fi
export REPLAY_ROOT="$PWD"
flags=(--edition=2024 -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes
       -C save-temps --out-dir "$dir" -L "dependency=$d" -L "dependency=$j")
rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
    -C relocation-model=pic --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$dir/replay.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
    --extern "blocking=$dir/libblocking.rlib" "$p/driver.rs"
