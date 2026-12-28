#!/usr/bin/env bash
# RE-010 #3912. The buffered probe and three JSON census families.
set -euo pipefail
root=$(realpath "$(dirname "$0")/../../..")
out=$(realpath -m "${1:?new directory under work/}")
cd "$root"
mkdir "$out"
rustc +1.95.0 -Vv
base=research/work-items/RE-002-node115-serde-monomorph
export CARGO_TARGET_DIR="$out/build"
registry=${CARGO_HOME:-$HOME/.cargo}/registry/src/index.crates.io-1949cf8c6b5b557f
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src --remap-path-prefix=$registry/serde-1.0.229=$vendor/serde --remap-path-prefix=$registry/serde_json-1.0.152=$vendor/serde_json"
for family in buffered w2_e0 w2_e1 w2_e2; do
    if [[ $family == buffered ]]; then
        manifest=$base-census/harness/Cargo.toml
        bin=hl_node115_serde_w4_census
    else
        cp -R "$base-wave2-census/$family" "$out/$family"
        manifest="$out/$family/Cargo.toml"
        bin=hl_mono_$family
        sed -i 's/=1.0.154/=1.0.152/' "$manifest"
        cargo +1.95.0 update --offline --manifest-path "$manifest" -p serde_json --precise 1.0.152
    fi
    cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$manifest"
    mkdir "$out/$family.objects"
    ln "$out"/build/release/deps/"$bin"-*.o "$out/$family.objects/"
done
cargo +1.95.0 clean --offline --locked --manifest-path "$manifest"
