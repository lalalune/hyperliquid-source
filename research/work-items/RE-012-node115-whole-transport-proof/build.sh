#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=$p/../RE-012-i3911-rwlock-maybe-block-in-place
b=$(mktemp -d work/whole-build.XXXXXXXX)
export CARGO_TARGET_DIR="$PWD/work/whole-deps" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64
cargo +1.95.0 build --manifest-path "$d/Cargo.toml" --offline --locked --release -j2
deps=$CARGO_TARGET_DIR/release/deps
sed '/pack5/d; /pub fn retain() {/a\    black_box(owned as fn(_, _, _, _) -> _);' "$d/lib.rs" > "$b/lib.rs"
cat "$p/owned.rs" >> "$b/lib.rs"
flags=(--edition=2024 -Copt-level=3 -Ccodegen-units=4 -Coverflow-checks=yes -Csave-temps --out-dir "$b" -L "dependency=$deps")
rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" -Cembed-bitcode=yes -Crelocation-model=pie --extern tokio="$(echo "$deps"/libtokio-*.rlib)" "$b/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -Clto=thin --extern blocking="$b/libblocking.rlib" "$d/driver.rs"
python3 -B "$p/check.py" "$b"
