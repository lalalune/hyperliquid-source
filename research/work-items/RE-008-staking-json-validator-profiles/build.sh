#!/bin/bash
# Build the CStaking profile visitors in the same crate as their callers.
set -euo pipefail
name=$1
dst=work/json5/$name/probes/state
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R "$2/probes/state" "$dst"
file=$dst/l/src/lib.rs

sed -i '/for Rows<K, V>/,/^        }$/ { /fn visit_map/i\            #[inline(never)]
}' "$file"
sed -i '/for Rows<K, V>/,/^        }$/s/"a map"/"a map or a sequence of tuples"/' "$file"
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cd "$dst"
cargo +1.95.0 generate-lockfile --offline
echo "5890ecb0ce29e6af397f7aa8cb9aded434f8703b576645292029bfe77588c529  Cargo.lock" | sha256sum -c -
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features json,vote-tracker,io-drop-ref --config "profile.release.package.alt_state_decode.codegen-units=11" -- -Cllvm-args=-import-instr-limit=95
