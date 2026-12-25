#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-pretty-trailing-stop
p=$(dirname "$0")
out=${1:?supply a fresh build directory under work/}
[[ $out == work/* && $out != *..* && $out != *" "* ]]
mkdir "$out"
export SYSROOT=$(rustc +1.95.0 --print sysroot)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
export RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0
echo "RE-005-i3912-trailing-json"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node" | sha256sum -c -
tools="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin"
for tool in opt llc; do
    LD_LIBRARY_PATH="$SYSROOT/lib:${LD_LIBRARY_PATH:-}" "$tools/$tool" --version | sed -n '2p'
done
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$p/driver.rs" "$p/link.sh" "$d/profile.py" \
    "$d/../RE-005-i3912-pretty-force-epoch/profile.py"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
dep="$CARGO_TARGET_DIR/$target/release/deps"
host="$CARGO_TARGET_DIR/release/deps"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep")
mkdir "$out/serde" "$out/json"
cp -r src/node-runtime/vendor/serde-1.0.229/src "$out/serde/"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/json/"
python3 "$d/../RE-005-i3912-pretty-force-epoch/profile.py" "$out/json/src" ordinary
python3 "$d/profile.py" "$out"
# Let the variant use normal indentation even for empty indent strings.
# This changes only an isolated copy of the earlier JSON profile.
ser="$out/json/src/ser.rs"
guard='        if self.indent.is_empty() { return Ok(()) }'
[[ $(grep -Fxc "$guard" "$ser") = 1 ]]
sed -i '/^        if self.indent.is_empty() { return Ok(()) }$/d' "$ser"
echo "f9a8908d0f449fe70ac2c3b773b8531b0744ca054e558cc3f9c1dac5e5fa5d14  $ser" | sha256sum -c -
sha256sum "$out/serde/src/private/ser.rs" "$out/json/src/"{ser,error}.rs
export OUT_DIR=$(echo "$CARGO_TARGET_DIR"/"$target"/release/build/serde-*/out)
rustc +1.95.0 "${flags[@]}" --crate-name serde --crate-type lib -Cembed-bitcode=yes \
    --cfg 'feature="derive"' --cfg 'feature="serde_derive"' --cfg 'feature="std"' \
    --extern serde_core=$(echo "$dep"/libserde_core-*.rlib) --extern serde_derive=$(echo "$host"/libserde_derive-*.so) \
    -L "dependency=$host" --out-dir "$out/serde" "$out/serde/src/lib.rs"
args=()
for name in serde_core itoa memchr zmij; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    --remap-path-prefix="$out/json=pretty-trailing" "${args[@]}" \
    --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out/json" "$out/json/src/lib.rs"
mkdir "$out/pre" "$out/post"
export POST_DIR=$PWD/$out/post
externs=(--extern "serde_json=$out/json/libserde_json.rlib" --extern "serde=$out/serde/libserde.rlib"
    --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host")
rustc +1.95.0 "${flags[@]}" "${externs[@]}" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    --out-dir "$out/pre" "$p/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225 \
    -Clinker-flavor=gcc -Clinker="$PWD/$p/link.sh"
[[ $(wc -l < "$out/post/units") = 2 ]]
cat "$out/post/units"
# For helper comparisons, expose the same unmodified dependency objects
# to the post-pass reader that rustc gave the linker.
for obj in "$out"/pre/*.o; do
    name=$(basename "$obj")
    if [[ ! -e "$out/post/$name" ]]; then ln -s "../pre/$name" "$out/post/$name"; fi
done
for mode in pre post; do
    nm -S --radix=d -C "$out/$mode/tagged_arm_rmp" | grep 'TrailingStopOrderAction.*serialize'
done
# Execute only an independent, synthetic test harness. No captured ELF runs.
rustc +1.95.0 "${flags[@]}" "${externs[@]}" --test "$p/driver.rs" -o "$out/tests"
"$out/tests" --nocapture
