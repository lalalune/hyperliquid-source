#!/usr/bin/env bash
# RE-010 #3912. Build the nested selectors from the buffered census and JSON w2_e1.
set -euo pipefail
root=$(realpath "$(dirname "$0")/../../..")
out=$(realpath -m "${1:?new directory under work/}")
cd "$root"
mkdir "$out"
rustc +1.95.0 -Vv
base=research/work-items/RE-002-node115-serde-monomorph
cp -R "$base-wave2-census/w2_e1" "$out/template"
sed -i 's/=1.0.154/=1.0.152/' "$out/template/Cargo.toml"
cargo +1.95.0 update --offline --manifest-path "$out/template/Cargo.toml" -p serde_json --precise 1.0.152
export CARGO_TARGET_DIR="$out/build"
registry=${CARGO_HOME:-$HOME/.cargo}/registry/src/index.crates.io-1949cf8c6b5b557f
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src --remap-path-prefix=$registry/serde-1.0.229=$vendor/serde --remap-path-prefix=$registry/serde_json-1.0.152=$vendor/serde_json"
for family in buffered template; do
    if [[ $family == buffered ]]; then
        src=$base-census/harness
        bin=hl_node115_serde_w4_census
    else
        src=$out/template
        bin=hl_mono_w2_e1
    fi
    cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$src/Cargo.toml"
    mkdir "$out/$family.objects"
    ln "$out"/build/release/deps/"$bin"-*.o "$out/$family.objects/"
done
cargo +1.95.0 clean --offline --locked --manifest-path "$out/template/Cargo.toml"
