#!/bin/bash
# build.sh OUT: two offline ThinLTO builds of the harness with rustc 1.95.0; the linker is disabled and nothing is run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); out=$(realpath -m "$1"); t=x86_64-unknown-linux-gnu
export CARGO_INCREMENTAL=0 RUSTFLAGS="-A warnings -C linker=true -C save-temps -C symbol-mangling-version=v0"
for b in first:8: second:4:second; do
    IFS=: read -r name units features <<<"$b"
    CARGO_TARGET_DIR=$out/$name CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
        cargo +1.95.0 build -q --release --offline --locked --target $t --manifest-path "$p/harness/Cargo.toml" --features "$features"
    echo "$out/$name/$t/release/deps"
done
