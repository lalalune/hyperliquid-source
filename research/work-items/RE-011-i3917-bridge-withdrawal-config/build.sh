#!/bin/bash
# Reuse the previous exchange staging steps with the unmodified published archive.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
mkdir -p "$1"
out=$(cd "$1" && pwd)
base=research/work-items/RE-002-node115-state-sequence-writers
lib=research/work-items/RE-011-i3917-bridge-plain-serde-json
cargo=${CARGO_HOME:-$HOME/.cargo}
case $2 in
    55|70|95|130)
        version=1.3.0
        sha=52e599a477cf9840e92f2cde9a7189e67b42c57532749bf90aea6ec10facd4db
        export MIR_COST=$2 RUSTC_WRAPPER=$here/threshold ;;
    1.3.1)
        version=1.3.1
        sha=72f81bee8c8ef9b577d1681a70ebbc962c232461e397b22c208c43c04b67a155 ;;
    *) exit 2 ;;
esac
archive=$(ls "$cargo"/registry/cache/*/rmp-serde-"$version".crate | head -1)
echo "$sha  $archive" | sha256sum -c
mkdir "$out/src"
cp -R "$base/harness/." "$out/src/"
mkdir "$out/src/rmp-serde"
tar -xzf "$archive" --strip-components=1 -C "$out/src/rmp-serde"
(
    root=$PWD
    items=$PWD/research/work-items
    cd "$out/src"
    sed -i -E "s#\"(\.\./)+(src/)#\"$root/\\2#; s#\"(\.\./)+(RE-)#\"$items/\\2#; s#^rmp-serde = \{ path = .*#rmp-serde = { path = \"rmp-serde\" }#" Cargo.toml */Cargo.toml
)
if [ "$version" = 1.3.1 ]; then
    sed -i 's/=1\.3\.0/=1.3.1/g' "$out/src/l/Cargo.toml" "$out/src/fu/Cargo.toml"
    cp "$here/1.3.1.lock" "$out/src/Cargo.lock"
fi
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/target RUSTFLAGS="--cap-lints allow"
cargo +1.95.0 rustc --offline --release --locked --manifest-path "$out/src/l/Cargo.toml" \
    --config profile.release.package.trading_state_encoders.codegen-units=3 \
    --features trading_state_encoders/r-spot --bin trading_state_encoders_one -- \
    -Csymbol-mangling-version=v0 -Clinker="$PWD/$lib/link.sh"
mv "$CARGO_TARGET_DIR"/release/deps/trading_state_encoders_one-*.objs "$out/objects"
