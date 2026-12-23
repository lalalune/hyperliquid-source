#!/usr/bin/env bash
# Build a scratch copy of the vendored-p05 JSON harness (feature second, required Vault lockup, serde_json 1.0.152)
# into OUT. The compared post-ThinLTO objects are OUT/target/release/deps/p05_json_bin*.rcgu.o.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
units=${2:-16}
cp -r "$root/research/work-items/RE-001-node115-vendored-p05-json-access/harness" "$out/h"
sed -i "s@\"../../../../src@\"$root/src@; s@\"../../RE-001@\"$root/research/work-items/RE-001@" "$out/h/Cargo.toml"
sed -i 's@node-runtime/vendor/serde_json-1[.]0[.]154@global-constants/vendor/serde_json-1.0.152@g; s/1[.]0[.]154/1.0.152/g' "$out"/h/{Cargo.toml,Cargo.lock,l/Cargo.toml,b/Cargo.toml}
if [ "${LOCKUP_DEFAULT:-}" != 1 ]; then sed -i '/default = "default_lockup"/d' "$out/h/l/src/trackers.rs"; fi
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j5 --release --offline --locked \
    ${FEATURES---features second} --config "profile.release.package.p05_json.codegen-units=$units" \
    --manifest-path "$out/h/Cargo.toml" --target-dir "$out/target"
