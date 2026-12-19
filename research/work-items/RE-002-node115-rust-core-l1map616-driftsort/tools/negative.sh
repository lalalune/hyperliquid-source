#!/bin/bash
# Negative control: build a copy of the probe without the DailyLiner build devices (CASE009 and the DL statics),
# 3 codegen units, and match it like the packet build. Usage: negative.sh WORK_DIRECTORY STARTS_FILE; nothing is run.
set -euo pipefail
packet=$(realpath "$(dirname "$0")/.."); root=$(realpath "$packet/../../.."); w=$(realpath -m "${1:?usage: negative.sh WORK_DIRECTORY STARTS_FILE}")
rm -rf "$w"; mkdir -p "$w/objects" "$w/libs"; cp -r "$packet/probe" "$w/probe"
sed -i -e "/CASE009/d" -e "/static DL:/d" -e "/black_box(&\$id::DL)/d" "$w/probe/src/lib.rs"
sed -i "s#\.\./\.\./\.\./\.\./src#$root/src#g" "$w/probe/Cargo.toml"
grep -c "DailyLiner" "$w/probe/src/lib.rs" | sed "s/^/DailyLiner mentions left: /"
(cd "$w/probe" && CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$w/target" \
    cargo +1.95.0 build --release --offline --locked >/dev/null 2>&1)
for object in "$w"/target/release/deps/p07_l1map616-*.rcgu.o; do
    case $(basename "$object") in *.p07_l1map616-*) cp "$object" "$w/objects/" ;; *) cp "$object" "$w/libs/" ;; esac
done
cd "$root"; python3 -B "$packet/tools/relmatch.py" --all --part "$2" --show 12 "$w/objects" --lib "$w/libs" | cut -c1-150
rm -rf "$w"
