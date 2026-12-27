#!/usr/bin/env bash
# Usage: bash build.sh <empty work directory>. Only synthetic Rust is run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$1"
work="$(cd "$1" && pwd)"
mkdir "$work"/model
cp -R "$here"/{src,sg.sh,Cargo.toml,Cargo.lock} "$work"/model
cd "$work"/model
chmod +x sg.sh
export CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$work/target"
export RUSTC_WRAPPER="$work/model/sg.sh" RUSTC_BOOTSTRAP=system_transfer_115
rustc +1.95.0 -Vv
cargo +1.95.0 -V
nm --version | head -n 1
sha256sum Cargo.toml Cargo.lock sg.sh src/*.rs src/bin/*.rs

build() {
    local name="$1" binary="$2" symbol="$3" found=0
    echo "building $name"
    cargo +1.95.0 clean --quiet --offline --release -p system_transfer_115
    cargo +1.95.0 rustc --bin "$binary" --quiet --release --locked --offline \
        -- -Csave-temps -Ccodegen-units=3
    for obj in "$CARGO_TARGET_DIR"/release/deps/"$binary"-*.rcgu.o; do
        if nm -S "$obj" 2>/dev/null | grep -E " [tT] .*$symbol" ; then
            cp "$obj" "$work/$name.o"
            found=$((found + 1))
        fi
    done
    test "$found" -eq 1
    (cd "$work" && sha256sum "$name.o")
}
for round in first second; do
    build "$round" system_transfer_115 encode_request
    build "row-$round" system_row SystemRow
done
cmp "$work/first.o" "$work/second.o"
cmp "$work/row-first.o" "$work/row-second.o"
cargo +1.95.0 test --bins --release --locked --offline --quiet -- --test-threads=1 --show-output
sed -i 's/30_000/30_001/; s/0x6d, 0xdd, 0xe3, 0x5e/0x6d, 0xdd, 0xe3, 0x5f/' src/main.rs
sed -i 's/pub authorizations: Vec<AuthorizationRow>/pub authorizations: Vec<[u64; 8]>/' src/bin/system_row.rs
build control system_transfer_115 encode_request
build row-control system_row SystemRow
