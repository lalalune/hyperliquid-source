#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY [CODEGEN_UNITS]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "${out:?}/source" "${out:?}/target" "${out:?}/objects"
# The types are those of an earlier packet, with the corrections in changes.patch.
cp -r "$root/research/work-items/RE-010-alt-trading-state-json-decoders/harness" "$out/source"
patch --quiet --strip 1 --directory "$out/source" < "$here/changes.patch"
sed -i -e "s|\"[./]*/src/|\"$root/src/|g" -e "s|\"../../RE-|\"$root/research/work-items/RE-|" "$out/source/Cargo.toml"
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-12}
# The program is never run.
cargo +1.95.0 build -j5 --release --offline --locked --quiet --manifest-path "$out/source/Cargo.toml" \
    -p alt_trading_json_decode_bin --features second --target-dir "$out/target"
mkdir "$out/objects"
for object in "$out"/target/release/deps/*.rcgu.o; do
    if [[ $object == *.rcgu.o.rcgu.o || $object == *alt_trading_json_decode_bin* ]] && [[ $object != *no-opt* ]]; then
        cp "$object" "$out/objects/"
    fi
done
rm -rf "${out:?}/target"
