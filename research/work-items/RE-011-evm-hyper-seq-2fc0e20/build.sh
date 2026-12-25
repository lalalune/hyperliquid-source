#!/usr/bin/env bash
set -eu
out=$(realpath "$1")
mkdir "$out"
here=$(cd "$(dirname "$0")" && pwd)
parent=research/work-items/RE-011-evm-hyper-drop-3030f20
rustc +1.95.0 -Vv
RUSTFLAGS="-Cembed-bitcode=yes" CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
    cargo +1.95.0 build -j5 --manifest-path src/node115-base/Cargo.toml --release \
    --lib --locked --offline --target-dir "$out/clock"
clock=$out/clock/release/deps
lib=("$clock"/libchrono-*.rlib)
test "${#lib[@]}" = 1
base=$out/clock/release/libnode115_base.rlib
sym=$(nm --defined-only "$base" 2>/dev/null | awk '/ T _ZN12node115_base4time11unix_millis17h/{print $3}')
test -n "$sym"
test "$(echo "$sym" | wc -l)" = 1
# Reuse only the existing harness preparation. Do not run its Cargo command.
sed '/^serde=(/,$d' "$parent/build.sh" >"$out/setup.sh"
cp "$parent/body.rs" "$out/"
bash "$out/setup.sh" "$out/probe"
cd "$out/probe/src"
sed -i -E 's/#\[inline\(never\)\] fn (small|big)\(/#[inline(always)] fn \1(/' l/src/node.rs
sed -i 's/365 \* 24 \* 3600 \* 1000 \/ millis/(unsafe { unix_millis(\&FIRST_YEAR) }) \/ millis/' l/src/state.rs
cat >>l/src/state.rs <<RS

const FIRST_YEAR: chrono::NaiveDateTime = chrono::NaiveDate::from_ymd_opt(1971, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
extern "Rust" {
    #[link_name="$sym"]
    fn unix_millis(time: &chrono::NaiveDateTime) -> u64;
}
RS
sed -i '1s/forbid/deny/' l/src/lib.rs
sed -i '/pub fn one_year_in/i\    #[allow(unsafe_code)] // Same Rust ABI, chrono build and compiler as node115_base::time::unix_millis.' l/src/state.rs
serde=( "$HOME"/.cargo/registry/src/*/serde_core-1.0.229 )
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/system-seq --remap-path-prefix=${serde[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core -Ldependency=$clock --extern chrono=${lib[0]} -Clink-arg=$base"
export CARGO_TARGET_DIR="$out/target"
cargo +1.95.0 rustc -p alt_evm_decode_bin -j5 --offline --locked --release --features bytes-seq -- -Cllvm-args=-memdep-block-number-limit=50
cat "$here/checks.rs" >>l/src/state.rs
cargo +1.95.0 test -p alt_evm_decode -j5 --offline --locked --features bytes-seq --lib clock_checks
