#!/usr/bin/env bash
# From the RE-001-node115-foundation-registration replay, static objects only.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
here=$(cd "$(dirname "$0")" && pwd)
s=$(realpath -m "${1:-work/owned-registration}")
if [[ -e $s ]]; then
    echo "Provide an unused output path" >&2
    exit 2
fi
mkdir -p "$s/objects"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
p=research/work-items/RE-001-node115-foundation-registration
export CARGO_TARGET_DIR="$s/target"
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --offline --locked
d="$s/target/release/deps"
rustc +1.95.0 --crate-name park --edition=2024 -C opt-level=3 -C overflow-checks=yes \
    -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps \
    --out-dir "$s/objects" -L "dependency=$d" \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/main.rs"
python3 -B "$here/compiler.py" --registry "$s" "$s/registry.json"
sha256sum <"$s/registry.json"
