#!/usr/bin/env bash
# RE-001 #3914. Rebuild four specializations without editing the input work items.
set -euo pipefail
d=$(realpath "$1")
cd "$(dirname "$0")/../../.."
items=research/work-items
wave=$items/RE-001-node115-first-party-serialize-wave5-census/harness
json=$(realpath "$HOME"/.cargo/registry/src/index.crates.io-*/serde_json-1.0.152)
test -d "$json"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-Clinker=$PWD/$items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~"
function build_writer_objects() {
    local tag=$1 manifest=$2
    shift 2
    export KEEP="$d/$tag.objects" CARGO_TARGET_DIR="$d/$tag-target"
    mkdir "$KEEP"
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build \
        --release --manifest-path "$manifest" --target x86_64-unknown-linux-gnu --locked --offline -j3 "$@"
}

(
    export RUSTC_WRAPPER="$PWD/$items/RE-001-node115-unit-sweep/units.sh" SWEEP_UNITS=6
    build_writer_objects six "$items/RE-004-i3908-p02g-order-core-pretty/harness/Cargo.toml"
)

export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
mkdir "$d/slot" "$d/wave"
h=$d/slot/harness
cp -r "$items/RE-010-node115-agent-json-serialize-partial/harness" "$h"
cp "$items/RE-001-main-agent-json-3be9170/lib.rs" "$h/l1/src/lib.rs"
sed -i "s|../../../../src/node-runtime/vendor/serde_json-1.0.154|$json|" "$h/Cargo.toml"
sed -i 's/=1.0.154/=1.0.152/' "$h/l1/Cargo.toml"
sed -i '/^name = "serde_json"$/ {n;s/1.0.154/1.0.152/;}' "$h/Cargo.lock"
build_writer_objects json "$h/Cargo.toml" --bin hl_l1s_maser_bin

build_writer_objects wv5r "$wave/Cargo.toml" --bin hl_node115_serialize_wave5_rmp
cp -r "$wave"/{src,Cargo.lock,Cargo.toml} "$d/wave/"
sed -i 's/=1.0.140/=1.0.152/' "$d/wave/Cargo.toml"
cargo +1.95.0 update -p serde_json --precise 1.0.152 --manifest-path "$d/wave/Cargo.toml" --offline
build_writer_objects wave "$d/wave/Cargo.toml" --bin hl_node115_serialize_wave5_census
