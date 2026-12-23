#!/usr/bin/env bash
# Build both buffered error types with the existing #115 rmp 0.8.14 lock.
set -euo pipefail
p=$(dirname "$0")
target=x86_64-unknown-linux-gnu
out=${1:?fresh directory under work/}
mkdir "$out"
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
rustc +1.95.0 -vV
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$p/driver.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --jobs 3 --release --target "$target" --target-dir "$out/deps" \
    >"$out/cargo.log" 2>&1 || { tail -20 "$out/cargo.log"; exit 1; }
dep="$out/deps/$target/release/deps"
host="$out/deps/release/deps"
# RE-005-cancel-content-25089b0 exposes this internal serializer in a scratch
# copy, with shared growth instances for the two buffered collection types.
mkdir "$out/serde"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$out/serde/"
sed -i '6s/^use /pub use /' "$out/serde/src/private/ser.rs"
cat >> "$out/serde/src/private/ser.rs" <<'RS'
#[inline(never)]
pub fn append_pair(v: &mut Vec<(&'static str, Content)>, item: (&'static str, Content)) { v.push(item) }
#[inline(never)]
pub fn append_item(v: &mut Vec<Content>, item: Content) { v.push(item) }
RS
sha256sum "$out/serde/src/private/ser.rs"
export OUT_DIR
OUT_DIR=$(realpath "$out"/deps/"$target"/release/build/serde-*/out)
flags=(--edition=2021 --target "$target" -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes
       -Ldependency="$dep" -Ldependency="$host" -Cllvm-args=-threads=3)
rustc +1.95.0 "${flags[@]}" --crate-name serde --crate-type lib -Cmetadata=action92 \
    --remap-path-prefix="$out=probe" --out-dir "$out/serde" "$out/serde/src/lib.rs" \
    --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' \
    --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$host"/libserde_derive-*.so)
flags+=(--crate-name proxy --extern "serde=$out/serde/libserde.rlib" --remap-path-prefix="$PWD=.")
for lib in serde_json tikv_jemallocator rmp_serde node115_alt_trading_action_serialize; do
    libs=("$dep"/lib"$lib"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}"
    flags+=(--extern "$lib=${libs[0]}")
done
rustc +1.95.0 "${flags[@]}" --test "$p/driver.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for n in 4 2; do
    mkdir "$out/cgu$n"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Ccodegen-units="$n" \
        --out-dir "$out/cgu$n" "$p/driver.rs"
done
