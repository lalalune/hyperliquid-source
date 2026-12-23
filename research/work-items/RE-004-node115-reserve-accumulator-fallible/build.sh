#!/bin/bash
# build.sh OUT: offline ThinLTO build of harness/ (rustc 1.95.0, codegen-units 16) in OUT/h with a temporary copy of
# the pinned rmp 0.8.14 whose write_f64 carries inline(always) (see README). Prints the object directory.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd); root=$(cd "$p/../../.." && pwd); mkdir -p "$1"; out=$(cd "$1" && pwd)
h=$out/h; rm -rf "$h"; mkdir -p "$h/v"; cp -r "$p/harness/." "$h/"
sed -i "s|../../../../src/|$root/src/|g" "$h/Cargo.toml"
cp -r "$root/src/node115-db/vendor/rmp-0.8.14" "$h/v/"
python3 - "$h/v/rmp-0.8.14/src/encode/dec.rs" <<\PY
import sys
path = sys.argv[1]; line = "pub fn write_f64<W: RmpWrite>"; code = open(path).read()
assert code.count(line) == 1
open(path, "w").write(code.replace(line, chr(35) + "[inline(always)]\n" + line))
PY
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/t RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc -q --release --offline --locked --manifest-path "$h/Cargo.toml" -- -C linker=true
echo "$out/t/release/deps"
