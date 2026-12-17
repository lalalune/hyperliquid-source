#!/usr/bin/env bash
set -euo pipefail
out=${1:?pass a fresh directory under work}
stem=research/work-items/RE-001-node115-foundation
test ! -e "$out"
mkdir -p "$out"
export CARGO_NET_OFFLINE=true
for name in blocking registration worker; do
    extra=()
    if [[ $name == blocking ]]; then
        extra=(CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64)
    fi
    env "${extra[@]}" CARGO_TARGET_DIR="$PWD/$out/$name" cargo +1.95.0 build --offline --locked \
        --manifest-path "$stem-$name/Cargo.toml" --release -j2
done
bash "$stem-worker/build.sh" "$out/objects" "$out/registration/release/deps" \
    "$out/blocking/release/deps" "$out/worker/release/deps"
