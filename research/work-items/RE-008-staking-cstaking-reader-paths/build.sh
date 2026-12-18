#!/bin/bash
# Compile the same probes as the Wei reader with a direct VoteTracker type.
set -euo pipefail
name=$1
dst=work/json5/$name/probes/state
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R "$2/probes/state" "$dst"
file=$dst/l/src/lib.rs

sed -i '
/^pub struct VoteTrackerInner</ {
 n
 /derive(De)/!q 1
 c\type VoteTracker<P,K,V,A,B,S> = VoteTrackerInner<P,K,V,A,B,S>;
}
/^pub struct VoteTracker</d
s/Self(VoteTrackerInner { name: name.to_string(), hsc, i })/Self { name: name.to_string(), hsc, i }/
' "$file"
sed -i -e 's@src/node-runtime/vendor/serde_json-1.0.154@src/global-constants/vendor/serde_json-1.0.152@g' -e 's@src/node-runtime/vendor/memchr-2.8.3@src/global-constants/vendor/memchr-2.8.2@g' -e 's/1\.0\.154/1.0.152/g' "$dst/Cargo.toml" "$dst"/*/Cargo.toml
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cd "$dst"
cargo +1.95.0 generate-lockfile --offline
echo "5890ecb0ce29e6af397f7aa8cb9aded434f8703b576645292029bfe77588c529  Cargo.lock" | sha256sum -c -
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features json,vote-tracker,io-drop-value --config "profile.release.package.alt_state_decode.codegen-units=11" -- -Cllvm-args=-import-instr-limit=95
