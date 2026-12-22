#!/usr/bin/env bash
set -eu
p=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-chain-json-44caa00
out=$1
mkdir "$out"
d="$out/deps/release/deps"
itoa=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/itoa-1.0.11)
test "${#itoa[@]}" = 1
test -f "${itoa[0]}/src/lib.rs"
RUSTFLAGS="--remap-path-prefix=${itoa[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/itoa" \
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --offline --locked --release -j4 --target-dir "$out/deps"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out/"
python3 -B "$p/profile.py" "$out"
args=()
for name in serde_core itoa memchr zmij; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=y -Ldependency="$d")
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type lib -Cembed-bitcode=yes \
    --remap-path-prefix="$out=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" "${args[@]}" \
    --cfg 'feature="raw_value"' --cfg 'feature="std"' --cfg 'feature="unbounded_depth"' \
    --cfg 'fast_arithmetic="64"' --out-dir "$out" "$out/src/lib.rs"
libs=("$d"/libserde-*.rlib)
test "${#libs[@]}" = 1
flags+=(--remap-path-prefix="$p=evm_send" --crate-name evm_send -Ccodegen-units=4 -Clto=thin -Cllvm-args=-inlinehint-threshold=225
        -Csymbol-mangling-version=v0 --extern "serde=${libs[0]}" --extern "serde_json=$out/libserde_json.rlib")
rustc +1.95.0 "${flags[@]}" -Csave-temps "$p/send.rs" --out-dir "$out"
mkdir "$out/negative"
sed 's/"gas_limit"/"gas_limiX"/' "$p/send.rs" >"$out/negative/send.rs"
rustc +1.95.0 "${flags[@]}" -Csave-temps "$out/negative/send.rs" --out-dir "$out/negative"
rustc +1.95.0 "${flags[@]}" --test "$p/send.rs" -o "$out/tests"
"$out/tests" --test-threads=1
