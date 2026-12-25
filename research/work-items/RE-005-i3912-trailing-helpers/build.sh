#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?supply a fresh work/ directory}
[[ $out == work/* && $out != *..* && $out != *" "* ]]
mkdir "$out"
mkdir "$out/shared" "$out/entry"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$out/deps}"
target=x86_64-unknown-linux-gnu
manifest=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml
shared=research/work-items/RE-010-alt-action-serializers/harness/src/main.rs
echo "RE-005 #3912 trailing helpers $out"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node" | sha256sum -c -
rustc +1.95.0 --version
cargo +1.95.0 --version
sha256sum "${manifest%/*}/Cargo.lock" "$shared" "$p/probe.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$manifest" \
    -p serde -p rmp-serde -p rmp -p tikv-jemallocator -p node115-alt-trading-action-serialize \
    --offline --locked --release --target "$target" >"$out/deps.log" 2>&1 || { tail -30 "$out/deps.log"; exit 1; }
dep="$CARGO_TARGET_DIR/$target/release/deps"
host="$CARGO_TARGET_DIR/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" -L "dependency=$dep" -L "dependency=$host")
for name in rmp_serde serde serde_json tikv_jemallocator node115_alt_trading_action_serialize; do
    args+=(--extern "$name=$(echo "$dep"/lib"$name"-*.rlib)")
done
for profile in entry shared; do
    case "$profile" in
        entry) units=1; source="$p/probe.rs";;
        shared) units=16; source="$shared";;
    esac
    echo "rustc $profile, ThinLTO, $units codegen units"
    rustc +1.95.0 "${args[@]}" --crate-name pretty_helpers -Csave-temps -Clto=thin \
        -Ccodegen-units="$units" --out-dir "$out/$profile" "$source"
done
python3 -B "$p/extract.py" "$out"
# Run only synthetic Rust tests, never the node or either compiler probe.
rustc +1.95.0 "${args[@]}" --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --nocapture
