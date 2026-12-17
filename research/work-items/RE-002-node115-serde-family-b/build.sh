#!/bin/bash
# build.sh [OUT]: offline ThinLTO cross builds of the harness; objects are compared before linking, so no linker is needed.
# BUILDS lists features:codegen-units pairs, features joined by + (rmp = MessagePack, json = first JSON copy,
# second = JSON copy of the other image, content = payloads read again from serde's buffered Content).
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); root=$(cd "$p/../../.." && pwd); out=${1:-$root/work/serde-family-b}; t=x86_64-unknown-linux-gnu
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$(command -v true) \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for b in ${BUILDS:-$(cat "$p/builds.txt")}; do
    CARGO_TARGET_DIR=$out/${b/:/-} CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${b#*:} \
        cargo +1.95.0 build -q --release --offline --locked --target $t --manifest-path "$p/harness/Cargo.toml" --features "$(echo "${b%:*}" | tr + ,)"
    echo "$out/${b/:/-}/$t/release/deps"
done
