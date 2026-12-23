#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$1
rm -rf "$out"
mkdir -p "$out/obj"
cp -R "$root/src/node-runtime/vendor/rmp-serde-1.3.0" "$out/rmps"
python3 - "$out/rmps/src/encode.rs" <<'EOF'
import sys
p = sys.argv[1]
t = open(p).read()
impl = t.index("impl<'a, W, C> serde::Serializer for &'a mut Serializer<W, C>")
k = t.index("    fn serialize_f64(", impl)
open(p, "w").write(t[:k] + "    " + chr(35) + "[inline(never)]" + chr(10) + t[k:])
print("patched rmp-serde serialize_f64 of &mut Serializer at byte", k)
EOF
cp -R "$here/harness" "$out/h"
sed -e "s|@SRC@|$root/src|g" -e "s|@RMPS@|$out/rmps|g" "$here/harness/Cargo.toml.in" > "$out/h/Cargo.toml"
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 \
    cargo +1.95.0 build --release --offline --locked --manifest-path "$out/h/Cargo.toml" --target-dir "$out/t" 2>&1 | grep -E "^(error|warning: unused)|Finished"
cp "$out"/t/release/deps/p06f64-*.p06f64.*-cgu.*.rcgu.o "$out/obj/"
nm -S -C "$out"/obj/*.rcgu.o | grep -E " T .*(EmaTracker|VmbFloat|Latest) as"
