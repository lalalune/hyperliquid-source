#!/bin/bash
# Negative controls: the probe with each source shape in tools/negative/ in place of main.rs, compiled like the packet
# probe and matched against 0x46dd780. Usage: negative.sh WORK_DIRECTORY; nothing is run.
set -euo pipefail
packet=$(realpath "$(dirname "$0")/.."); root=$(realpath "$packet/../../.."); w=$(realpath -m "$1")
printf "0x46dd780\n" > "$w.starts"
for alt in "$packet"/tools/negative/*.rs; do
    rm -rf "$w"; cp -r "$packet/probe" "$w"; cp "$alt" "$w/src/main.rs"
    (cd "$w" && CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$w/target" \
        cargo +1.95.0 build --release --offline --locked >/dev/null 2>&1)
    echo "shape $(basename "$alt" .rs):"
    for o in "$w"/target/release/deps/p07_aw-*.p07_aw.*.rcgu.o; do
        nm -S --defined-only "$o" | awk "/5CauseNtB6_7Display3fmt/ {printf \"  compiled size %d bytes (target 47)\\n\", strtonum(\"0x\" \$2)}"
    done
    (cd "$root" && python3 -B "$packet/tools/relmatch.py" --all --part "$w.starts" --show 1 "$w"/target/release/deps/p07_aw-*.p07_aw.*.rcgu.o | cut -c1-120)
done
rm -rf "$w" "$w.starts"
