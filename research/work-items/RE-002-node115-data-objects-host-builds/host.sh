#!/usr/bin/env bash
# host.sh OUT MANIFEST [cargo arguments]: build one committed harness offline as its own packet does, without --target, and keep the
# ThinLTO objects in OUT/release/deps. A --target option changes the crate ids and with them the order and grouping of codegen units.
set -eu
out=$(realpath "$1") manifest=$2
shift 2
dir=$(dirname "$manifest")
if ! compgen -G "$dir/src/*.rs" >/dev/null && grep -q '^\[lib\]' "$manifest" && ! grep -q '^path' "$manifest"; then   # an empty library that only names its dependencies
    cp -r "$dir" "$out/src-copy" && mkdir -p "$out/src-copy/src" && touch "$out/src-copy/src/lib.rs"
    manifest=$out/src-copy/Cargo.toml
fi
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps ${EXTRA_RUSTFLAGS:-}"
exec cargo +1.95.0 build --release --offline --locked --target-dir "$out" --manifest-path "$manifest" "$@"
