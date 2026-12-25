#!/bin/bash
# Two builds of harness/ and one source control, each with an empty CARGO_HOME. Usage: build.sh [out-dir]
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$p/../../.." && pwd)
out=${1:-$root/work/register-referrer-exact}
mkdir -p "$out"
rm -rf "$out/source"
mkdir "$out/source"
cp -r "$p/harness/." "$out/source"
sed -i "s@\.\./\.\./\.\./\.\./src/@$root/src/@" "$out/source/Cargo.toml"
# Control: a changed code resets the places left instead of the period.
sed -i 's/row.period = 0;/row.left = 0;/' "$out/source/src/register.rs"
! cmp -s "$out/source/src/register.rs" "$p/harness/src/register.rs"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 RUSTFLAGS="-C save-temps"
build() {
    local home
    home=$(mktemp -d)
    CARGO_HOME=$home cargo +1.95.0 build --release --locked --offline --bin roots \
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
