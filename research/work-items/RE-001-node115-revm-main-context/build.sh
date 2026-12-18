#!/usr/bin/env bash
set -euo pipefail
export RAYON_NUM_THREADS=4
out=$1
wave=research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41
root="$out/wave"
mkdir -p "$root/src" "$out/obj"
cp "$wave"/Cargo.{toml,lock} "$root/"
cp "$wave"/src/*.rs "$root/src/"
if [[ ${CONTROL:-0} == 0 ]]; then
    sed -i 's/^revm-context = "=41.0.0"/revm-context = { version = "=41.0.0", features = ["optional_no_base_fee","optional_eip3607","optional_balance_check"] }/' "$root/Cargo.toml"
fi
(
    sed -i 's/^bytes = "=1.12.1"/bytes = "=1.11.1"/' "$root/Cargo.toml"
    cargo +1.95.0 update --offline --manifest-path "$root/Cargo.toml" -p bytes --precise 1.11.1
    python3 - "$wave/Cargo.lock" "$root/Cargo.lock" <<'PY'
from pathlib import Path
import sys
old, new = (Path(p).read_text() for p in sys.argv[1:])
before = 'name = "bytes"\nversion = "1.12.1"'
after = 'name = "bytes"\nversion = "1.11.1"'
assert old.count(before) == 1
assert old.replace(before, after).replace(
    'fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04',
    '1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33') == new
PY
)
cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$root/Cargo.toml" \
    --target-dir "$out" -p revm-handler -p tikv-jemallocator
d="$out/release/deps"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csave-temps -Clinker=true \
    -Clto=thin -Ccodegen-units=8 -L "dependency=$d" --out-dir "$out/obj" \
    --extern "revm_handler=$(echo "$d"/librevm_handler-*.rlib)" \
    --extern "revm_context=$(echo "$d"/librevm_context-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$(dirname "$0")/main_context.rs"
