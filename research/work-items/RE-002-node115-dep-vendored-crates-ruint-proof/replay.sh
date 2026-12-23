#!/bin/bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ruint-plus.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
src="$p/../RE-002-node115-ruint-div-link/ruint-1.20.0.crate"
macro=${MACRO_CRATE:-${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f/ruint-macro-1.2.1.crate}
check() {
    test "$(sha256sum "$1" | cut -d' ' -f1)" = "$2"
    echo "$(basename "$1") $2"
    tar xf "$1" -C "$tmp"
}
check "$src" f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970
check "$macro" 48fd7bd8a6377e15ad9d42a8ec25371b94ddc67abe7c8b9127bec79bebaaae18
cp "$p/probe.rs" "$tmp/main.rs"
cd "$tmp"
rustc +1.95.0 -V
rustc +1.95.0 --edition=2021 --crate-name ruint_macro --crate-type proc-macro --extern proc_macro ruint-macro-1.2.1/src/lib.rs
rustc +1.95.0 --edition=2024 --crate-name ruint --crate-type rlib -O -C embed-bitcode=yes -C overflow-checks=yes --extern ruint_macro=libruint_macro.so ruint-1.20.0/src/lib.rs
rustc +1.95.0 --edition=2024 -O -C overflow-checks=yes --extern ruint=libruint.rlib -L . -C lto=thin -C codegen-units=16 -C save-temps main.rs
nm -SC main | awk '/main::sum$/ {print "probe sum size hex", $2}'
python3 -B "$p/verify.py" "$@"
