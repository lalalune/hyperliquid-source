#!/usr/bin/env bash
# Compile the buffered MessagePack SetSubDeployerInput writer (0x45a09f0). No link or execution.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:?new directory under work}
mkdir "$out"
out=$(cd "$out" && pwd)
mkdir -p "$out/harness/src"
base=$root/research/work-items/RE-010-alt-action-serializers/harness
cp "$base/Cargo.lock" "$out/harness/"
sed -e "s#../../../../src/#$root/src/#g" \
    -e "s#../../RE-012-#$root/research/work-items/RE-012-#g" "$base/Cargo.toml" >"$out/harness/Cargo.toml"
cp "$here/driver.rs" "$out/harness/src/main.rs"
export CARGO_TARGET_DIR=$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Awarnings"
rustc +1.95.0 -vV
cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" -j2 --bin alt-action-harness \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
    --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
    -- -Clinker=true -Ccodegen-units=4
