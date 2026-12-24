#!/bin/bash
# Two builds of harness/ and one source control, each with an empty CARGO_HOME. Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/spot-quote-exact}
mkdir -p "$out"
rm -rf "$out/source"
mkdir "$out/source"
cp -r "$p/harness/." "$out/source"
sed -i "s@\.\./\.\./\.\./\.\./src/@$root/src/@" "$out/source/Cargo.toml"
# Control: a zero reward goes to the builder instead of the referrer.
sed -i 's/if reward > 0 {/if reward >= 0 {/' "$out/source/fees/src/quote.rs"
! cmp -s "$out/source/fees/src/quote.rs" "$p/harness/fees/src/quote.rs"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 RUSTFLAGS="-C save-temps"
build() {
    local home
    home=$(mktemp -d)
    CARGO_HOME=$home cargo +1.95.0 build --release --locked --offline \
        --manifest-path "$2/Cargo.toml" --target-dir "$out/$1" >"$out/$1.log" 2>&1
    test ! -d "$home/registry"
    rm -rf "$home"
    find "$out/$1" -name "*.bc" -delete
}
build a "$p/harness" &
one=$!
build b "$p/harness" &
two=$!
build control "$out/source"
wait $one
wait $two
