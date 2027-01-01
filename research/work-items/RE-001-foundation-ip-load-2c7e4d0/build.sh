#!/usr/bin/env bash
# Run from repository root. The source depth preserves the locked path dependencies.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
p=$(dirname "$0")
mkdir -p work/iter22
src=$(mktemp -d work/iter22/ip-XXXXXXXX)
tracker=research/work-items/RE-012-node115-file-mod-time-tracker
writer=research/work-items/RE-009-node115-abci-state-writer-copies
(cd "$tracker" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$writer" && sha256sum --quiet -c MANIFEST.sha256)
cp -r "$tracker/base" "$tracker/harness" "$src/"
cp "$p/main.rs" "$src/harness/src/"
b=$src/base/src
sed -i '/pub modified: NaiveDateTime,/d; /pub value: T,/a\    pub modified: NaiveDateTime,' "$b/file_mod_time_tracker.rs"
cat "$p/load.rs" >> "$b/file_mod_time_tracker.rs"
cat "$p/cadence.rs" >> "$b/boundary.rs"
cat "$p/serialize.rs" >> "$b/l1_map.rs"
sed -e '/^use anyhow::anyhow;/d' \
    -e 's/std::hint::black_box((bytes, path, std::panic::Location::caller()));/std::fs::write(path, bytes)?;/' \
    -e '/^pub fn write_value/i#[inline(never)]' \
    "$writer/probe/fu/src/lib.rs" >> "$b/u.rs"
cat "$p/default.rs" >> "$b/u.rs"
case "$2" in
    12|16) sed -i "s/codegen-units = 16/codegen-units = $2/" "$src/harness/Cargo.toml" ;;
    *) exit 2 ;;
esac
RUSTFLAGS='-Csymbol-mangling-version=v0' cargo +1.95.0 rustc -j4 \
    --manifest-path "$src/harness/Cargo.toml" --locked --offline --release \
    --target x86_64-unknown-linux-gnu --target-dir "$1" -- -Csave-temps --remap-path-prefix="$PWD/$src=."
