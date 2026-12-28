#!/usr/bin/env bash
# RE-001 #3906 and RE-002 #11364. Build Rust objects only. Do not run either probe.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-registration
prior=research/work-items/RE-001-node115-foundation-registration-retry
mkdir -p work
root=$(mktemp -d "$PWD/work/registration.XXXXXXXX")
echo "$root"
export CARGO_TARGET_DIR="$root/deps" CARGO_INCREMENTAL=0
cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$prior/Cargo.toml"
d=$CARGO_TARGET_DIR/release/deps
src=$root/src
mkdir "$src"
lib=src/node115-base/src/registration.rs
cp "$prior"/{clock,generator,suffix}.rs "$src"
# Retain both deterministic APIs alongside the two complete helper bodies.
echo 'use chrono::NaiveDateTime;' >>"$src/generator.rs"
sed -n '/^pub fn generated_name/,/^}/p' "$lib" >>"$src/generator.rs"
sed -n '/^pub fn name_suffix/,/^}/p' "$lib" >>"$src/suffix.rs"
sed -e "s|../../../src|$PWD/src|" -e '/^fn main() {/a\    black_box(generator::generated_name as *const ());\n    black_box(external::name_suffix as *const ());' "$prior/main.rs" >"$src/main.rs"
sed '/--crate-name park /s/ -C lto/ -Clinker=true -C lto/' "$prior/build.sh" >"$root/control.sh"
sed -e 's|^p=.*|p=$(dirname "$0")/src|' \
    -e '/--crate-name park /s| -C lto| --extern "generator=$out/libgenerator.rlib" -C lto|' \
    "$root/control.sh" >"$root/joint.sh"
for model in control joint; do
    bash "$root/$model.sh" "$root/$model" "$d"
done
python3 -B "$packet/replay.py" --objects "$root" "$@"
