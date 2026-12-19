#!/usr/bin/env bash
# RE-005 #3912. The repository root is the working directory.
set -eu
out=$1
test ! -e "$out"
here=$(dirname "$0")
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g;s|../../RE-012-|../../../research/work-items/RE-012-|;s|../../../src/node115-alt-trading-action-serialize|../action|' "$out/harness/Cargo.toml"
v="$out/action/src/vote_global.rs"
# Separate other vote structs' optional flags. Preserve TokenChange itself.
sed -i '1,201s/Option<bool>/Option<Flag>/g;214,$s/Option<bool>/Option<Flag>/g' "$v"
cat "$here/context.rs" >>"$v"
cp "$here/vote.rs" "$out/harness/src/bin/named.rs"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=4
for units in 20 16; do
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$out/harness/Cargo.toml" --bin named -- -Ccodegen-units=$units
    rel="$out/x86_64-unknown-linux-gnu/release"
    tag=$(find "$rel/deps" -samefile "$rel/named" -printf '%f')
    mkdir "$out/$units"
    cp "$rel/deps/$tag".*.rcgu.o "$out/$units/"
done
