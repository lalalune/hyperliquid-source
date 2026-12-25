#!/bin/bash
# Negative control, compiled only: the probe without PhantomPinned (feature unpinned) at the given unit counts.
# Prints the size of the message glue; #115 0x26b0c40 is 907 bytes. Usage: unpinned.sh OUTPUT_DIRECTORY UNITS...
set -euo pipefail
packet=$(realpath "$(dirname "$0")/..")
out=$(realpath -m "${1:?usage: unpinned.sh OUTPUT_DIRECTORY UNITS...}"); shift
export CARGO_INCREMENTAL=0
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C link-arg=-Wl,--unresolved-symbols=ignore-all"
rm -rf "$out"; mkdir -p "$out"; cp -r "$packet/probe/msgdrop" "$out/src"
for units in "$@"; do
    export CARGO_TARGET_DIR="$out/target-$units"
    (cd "$out/src" && cargo +1.95.0 build --release --offline --locked --quiet -j 5 --features unpinned         --config "profile.release.package.statedrop.codegen-units=$units" 2>/dev/null)
    for object in "$CARGO_TARGET_DIR"/release/deps/statedrop-*.statedrop.*.rcgu.o; do
        case "$object" in *thin-lto-after*) continue ;; esac
        nm -S --defined-only "$object" | awk -v u="$units" '/drop_in_place.*6Signed/ { printf "units %s: glue %d bytes\n", u, strtonum("0x" $2) }'
    done
    rm -rf "$CARGO_TARGET_DIR"
done
rm -rf "$out"
