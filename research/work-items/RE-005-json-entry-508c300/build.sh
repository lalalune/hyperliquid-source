#!/usr/bin/env bash
set -eu
# Use the same scratch tree as the three-unit Project build.
out=$1
T="$out/tree"
D=research/work-items/RE-010-alt-action-serializers/harness
export CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
for n in 12 16; do
    export CARGO_TARGET_DIR="$PWD/$2/u$n"
    test ! -e "$CARGO_TARGET_DIR"
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units="$n"
done
T="$2/m-same"
test ! -e "$T"
cp -a "$out/tree" "$T"
file="$T/src/node115-alt-trading-action-serialize/src/payloads.rs"
test "$(grep -Fc 'UnvalidatedCollection<L1Map<String, String>>' "$file")" = 3
sed -i 's/UnvalidatedCollection<L1Map<String, String>>/L1Map<Text, Text>/g' "$file"
for repeat in same repeat; do
    export CARGO_TARGET_DIR="$PWD/$2/b-$repeat"
    test ! -e "$CARGO_TARGET_DIR"
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$T/$D/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=3
done
