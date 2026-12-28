#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Rebuild four full visitors and compare five target starts.
cd "$(git rev-parse --show-toplevel)" || exit 1
set -euo pipefail
p=research/work-items
out=$(mktemp -d "$PWD/work/map-readers.XXXXXXXX")
echo "$out"
json="$PWD/src/global-constants/vendor/serde_json-1.0.152"
python3 -B "$p/RE-001-foundation-map-json/stage.py" "$out/model"
sed -i -e "s|$PWD/src/node-runtime/vendor/serde_json-1.0.154|$json|g" -e 's/1\.0\.154/1.0.152/g' "$out/model/"{Cargo.toml,Cargo.lock,b/Cargo.toml,l/Cargo.toml}
CARGO_INCREMENTAL=0 CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0"$'\x1f'"--remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" \
    cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$out/model/Cargo.toml" --target-dir "$out/deps"
bash "$p/RE-001-foundation-annotation-json/build.sh" "$out/annotation-json" "$out/deps" 5
bash "$p/RE-001-foundation-option-string/build.sh" "$out/option-string" "$out/deps" 4
python3 -B "$p/RE-002-i11364-unwind-sweep-foundation-smallmap-readers/replay.py" --objects "$out" "$@"
