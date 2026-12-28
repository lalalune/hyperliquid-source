#!/usr/bin/env bash
# RE-002 #11364. Compile the comparison roots. Do not run the generated programs.
set -euo pipefail
mkdir "${1:?supply a fresh output path}"
b=research/work-items/RE-001-node115-foundation
w=$(realpath --relative-to="$PWD" "$1")
export TMPDIR=$(realpath "$w")
export CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "src/node115-base/Cargo.toml" --features global-allocator --target-dir "$w/deps"
d="$w/deps/release/deps"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-base/Cargo.toml --target-dir "$w/plain"
plain=$w/plain/release/deps
# The old map-helpers lock does not resolve the current base. Both launch
# drivers declare a global allocator, so they need the plain base library.
mkdir "$w/libs"
for dep in "$plain"/*.rlib "$d"/libtikv_*.rlib "$d"/liblibc-*.rlib; do
    ln -s "$(realpath "$dep")" "$w/libs/"
done
sed -e "s|../../../src/|$PWD/src/|g" -e 's/integrated::daily_liner/integrated::file_read/' "$b-restart/lib.rs" >"$w/paths.rs"
sed 's|research/work-items/RE-001-node115-foundation-restart/lib.rs|"$out/../paths.rs"|' "$b-restart/build.sh" >"$w/restart.sh"
bash "$w/restart.sh" "$w/restart" "$w/libs"
bash "$b-settings/build.sh" "$w/settings" "$w/libs"
sed 's/codegen-units=16/codegen-units=4/' "$b-settings/build.sh" >"$w/four.sh"
bash "$w/four.sh" "$w/four" "$w/libs"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$b-blocking/Cargo.toml" --target-dir "$w/tokio"
t="$w/tokio/release/deps"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$b-worker/Cargo.toml" --target-dir "$w/wake"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$b-handoff/Cargo.toml" --target-dir "$w/log"
bash "$b-handoff/build.sh" "$w/handoff" "$d" "$t" "$w/wake/release/deps" "$w/log/release/deps"

# Stop before the separate test driver.
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$b-supervision/Cargo.toml" --target-dir "$w/suptokio"
sed -e '/^rustc .*crate-name checks/,$d' -e 's/-C lto=thin/-C lto=thin -Clinker=true/' "$b-supervision/build.sh" >"$w/sup.sh"
bash "$w/sup.sh" "$w/supervision" "$w/deps/release/deps" "$w/suptokio/release/deps"
