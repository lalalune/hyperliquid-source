#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$(realpath "$0")")
cd "$p/../../.."
d=$(realpath "$1")
python3 -B "$p/stage.py" "$d"
mkdir "$d/native.objects"
export KEEP="$d/native.objects" CARGO_TARGET_DIR="$d/native-target" CARGO_INCREMENTAL=0
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~"
for lib in serde_core-1.0.229 rmp-serde-1.3.0;do
 RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node-runtime/vendor/$lib=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}"
done
RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node115-risk-outcome-rmp/vendor/primitive-types-0.12.2=/home/ubuntu/hl/code_Mainnet/z_vendor/primitive-types"
cargo +1.95.0 build --config profile.release.codegen-units=32 --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$d/native/Cargo.toml" --features full -j3
python3 -B "$p/verify.py" "$d"
