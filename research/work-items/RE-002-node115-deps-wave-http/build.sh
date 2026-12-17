#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
export CARGO_TARGET_DIR=$(mktemp -d "$PWD/work/http-build.XXXXXX")
d=$CARGO_TARGET_DIR
shim=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
echo "bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789  $shim" | sha256sum -c -
rustc +1.95.0 -Vv
cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml"
cargo +1.95.0 build --offline --locked --release --manifest-path "$p/Cargo.toml"
nm -SC --radix=d "$d/release/reserve_probe" | grep 'try_reserve_one'
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 --target x86_64-unknown-linux-gnu)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=jem_abi -C embed-bitcode=yes -o "$d/libjem_abi.rlib" "$shim"
libs=("$d"/release/deps/libhttp-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 "${flags[@]}" -C lto=thin -C save-temps --extern jem_abi="$d/libjem_abi.rlib" --extern http="${libs[0]}" -L dependency="$d/release/deps" --out-dir "$d" "$p/probe.rs"
python3 -B "$p/replay.py" --built "$d" "$@"
