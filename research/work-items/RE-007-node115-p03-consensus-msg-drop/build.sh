#!/bin/bash
# Compile the probe crate in the context listed below; it is never run. Usage: build.sh OUTPUT_DIRECTORY.
# OUT/objects receives the probe crates' objects after ThinLTO; OUT/lib the dependency and standard library objects
# of the first link, used only to resolve data and callee relocations. Needs the locked crates in the cargo cache.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
export CARGO_INCREMENTAL=0
# The locked crate sources are named by the vendor directory that the node's own panic locations show.
sources=$(dirname "$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" -maxdepth 2 -type d -name hashbrown-0.15.2 | head -1)")
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$sources=/home/ubuntu/hl/code_Mainnet/z_vendor -C link-arg=-Wl,--unresolved-symbols=ignore-all"
rm -rf "$out/objects" "$out/lib" "$out/src"; mkdir -p "$out/objects" "$out/lib"
cp -r "$packet/probe" "$out/src"
for context in msgdrop:16; do
    IFS=: read -r crate units feature <<< "$context"
    export CARGO_TARGET_DIR="$out/target-$crate"
    rm -rf "$CARGO_TARGET_DIR"
    (cd "$out/src/$crate" && cargo +1.95.0 build --release --offline --locked --quiet -j 5 \
        ${feature:+--features "$feature"} --config "profile.release.package.statedrop.codegen-units=$units")
    for object in "$CARGO_TARGET_DIR"/release/deps/statedrop-*.rcgu.o; do
        case "$(basename "$object")" in
            *thin-lto-after*) ;;
            *.statedrop.*) cp "$object" "$out/objects/$crate-u$units$feature-$(basename "$object")" ;;
            *) [ "$context" != msgdrop:16 ] || cp "$object" "$out/lib/" ;;
        esac
    done
    rm -rf "$CARGO_TARGET_DIR"
done
rm -rf "$out/src"
