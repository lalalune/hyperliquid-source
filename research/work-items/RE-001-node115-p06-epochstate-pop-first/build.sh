#!/bin/bash
# Compile the probe; it is never run. Usage: build.sh OUTPUT_DIRECTORY. OUT/objects receives the 16 codegen-unit objects.
# Same command as RE-009-node115-abci-history-pop-first (no dependencies, no LTO).
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
rm -rf "$out"; mkdir -p "$out/objects" "$out/lib"
# OUT/lib: the toolchain core rlib, used only to resolve the panic_in_cleanup GOT field.
cp "$(rustc +1.95.0 --print sysroot)"/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcore-*.rlib "$out/lib/"
cd "$out/objects"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=bin -Ccodegen-units=16 --emit=obj \
    -Csymbol-mangling-version=v0 --remap-path-prefix "$packet"=probe "$packet/probe/src/main.rs" 2>/dev/null
ls "$out/objects" | wc -l
