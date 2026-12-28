#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Compile the JSON readers offline.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet=$p/RE-002-i11364-unwind-sweep-foundation-json-maps
mkdir -p work
out=$(mktemp -d "$PWD/work/json-frames.XXXXXXXX")
echo "$out"
stream=$p/RE-001-node115-foundation-stream-rows
dir="$out/stream"
mkdir "$dir"
cp -r "$stream"/{Cargo.toml,Cargo.lock,src} "$dir/"
json="$PWD/src/global-constants/vendor/serde_json-1.0.152"
# Keep the older reader probe intact. Rebuild its graph against the copy
# whose StrRead panic location matches the node at line 570 column 9.
sed -i -e "s|[.][.]/[.][.]/[.][.]/src/|$PWD/src/|g" \
    -e "s|[.][.]/RE-008-alt-oracle-hip3-template|$PWD/$p/RE-008-alt-oracle-hip3-template|" \
    -e "s|$PWD/src/node-runtime/vendor/serde_json-1.0.154|$json|g" \
    -e "s|1\.0\.154|1.0.152|g" "$dir/Cargo.toml"
sed -i "s/^version = \"1\.0\.154\"$/version = \"1.0.152\"/" "$dir/Cargo.lock"
export CARGO_INCREMENTAL=0 CARGO_ENCODED_RUSTFLAGS="-Csymbol-mangling-version=v0"$'\x1f'"--remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 build --manifest-path "$dir/Cargo.toml" --release --locked --offline -j3 --target x86_64-unknown-linux-gnu --target-dir "$out/deps152"
bash "$p/RE-001-foundation-epoch-vault-3725250/build.sh" "$out/deps152" --reuse
bash "$p/RE-001-foundation-margin-json/build.sh" "$out/margin-json" "$out/deps152"
for name in delegations-json spot-token-json; do
    bash "$p/RE-001-foundation-$name/build.sh" "$out/$name" "$out/deps152" 6
done
python3 -B "$packet/replay.py" --objects "$out" "$@"
