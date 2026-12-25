#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the probe crate's objects after ThinLTO; OUT/lib the dependency and standard library objects
# of the same link, used only to resolve data and callee relocations. Needs the locked crates in the cargo cache.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
# The node builds its crates from a vendor directory; its own path strings name it. The remap gives the panic
# locations of the locked crates the same file name (the line and column are the crate's own).
registry=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/hashbrown-0.15.2 | head -1); registry=$(dirname "$registry")
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$registry=/home/ubuntu/hl/code_Mainnet/z_vendor"
rm -rf "$out/objects" "$out/lib" "$out/target" "$out/src"; mkdir -p "$out/objects" "$out/lib"
cp -r "$packet/probe" "$out/src"
(cd "$out/src" && cargo +1.95.0 build --release --offline --locked --quiet -j 5)
for object in "$out"/target/release/deps/statedrop-*.rcgu.o; do
    case "$(basename "$object")" in
        *.statedrop.*) cp "$object" "$out/objects/" ;;
        *) cp "$object" "$out/lib/" ;;
    esac
done
rm -rf "$out/target" "$out/src"
