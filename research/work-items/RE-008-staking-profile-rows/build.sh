#!/bin/bash
# Rebuild both profile visitors and retain the row constructor as a function pointer.
set -euo pipefail
name=$1
dst=work/json5/$name/probes/state
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R "$2/probes/state" "$dst"
file=$dst/l/src/lib.rs
sed -i 's/rows\.windows(2)\.any(|w| w\[0\]\.0 == w\[1\]\.0)/rows.array_windows().any(|[a, b]| a.0 == b.0)/' "$file"

sed -i '/for Rows<K, V>/,/^        }$/ { /fn visit_map/i\            #[inline(never)]
}' "$file"
sed -i '/for Rows<K, V>/,/^        }$/s/"a map"/"a map or a sequence of tuples"/' "$file"
sed -i '/^pub fn exercise_all(b: .* {$/a    std::hint::black_box(L1Map::<CValidator, CValidatorProfile>::from_unique_rows as fn(_) -> _);' "$file"
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cd "$dst"
cargo +1.95.0 generate-lockfile --offline
echo "5890ecb0ce29e6af397f7aa8cb9aded434f8703b576645292029bfe77588c529  Cargo.lock" | sha256sum -c -
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features json,vote-tracker,io-drop-ref --config "profile.release.package.alt_state_decode.codegen-units=11" -- -Cllvm-args=-import-instr-limit=95
