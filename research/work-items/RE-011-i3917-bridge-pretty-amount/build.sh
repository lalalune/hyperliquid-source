#!/bin/bash
# Keep the earlier fields probe and library sources unchanged.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
manifest=research/work-items/RE-001-node115-list-writers/fields/Cargo.toml
old=research/work-items/RE-011-i3917-bridge-json-release
link=$PWD/research/work-items/RE-011-i3917-bridge-plain-serde-json/link.sh
mkdir -p "$1"
out=$(cd "$1" && pwd)
mkdir "$out/stage"
python3 -B "$old/stage.py" "$manifest" "$out/stage"
export CARGO_TARGET_DIR=$out/target CARGO_INCREMENTAL=0
lib=$out/stage/src/global-constants/vendor/serde_json-1.0.152
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$lib=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cargo +1.95.0 rustc --release --offline --manifest-path "$out/stage/$manifest" \
    --config profile.release.package.field-writers.codegen-units=3 --bin fields -- -Clinker="$link"
cp "$out/stage/${manifest%/*}/Cargo.lock" "$out/used.lock"
cmp "$out/used.lock" "$here/used.lock"
mv "$out"/target/release/deps/fields-*.objs "$out/objects"
printf '0x5afebd0\n' >"$out/window"
python3 -B "$old/match.py" fields "$out/raw.gz" "$out/window" "$out/objects"
