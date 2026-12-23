#!/bin/sh
# build.sh OUT [plain]: build the RE-008-alt-user-state-rows harness from a staged copy; objects go to OUT/objects.
# "plain" keeps the harness as committed (the negative control for the two field names).
# The final link stops at the _rjem_* allocator symbols, after the compared objects are written.
set -eu
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
test ! -e "$out/harness"
cp -R "$root/research/work-items/RE-008-alt-user-state-rows/harness" "$out/harness"
sed -i "s|\"\(\.\./\)*research/|\"$root/research/|; s|\"\(\.\./\)*src/|\"$root/src/|" "$out/harness/Cargo.toml"
test "${2:-}" = plain || python3 -B "$p/fields.py" "$out/harness"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0'
cargo +1.95.0 build -j 5 --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" >"$out/build.log" 2>&1 || true
rm -rf "$out/objects"
mkdir "$out/objects"
mv "$out"/target/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o "$out/objects/"
rm -rf "$out/target"
