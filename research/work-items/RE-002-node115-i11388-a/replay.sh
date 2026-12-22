#!/bin/bash
set -euo pipefail
p=research/work-items/RE-002-node115-i11388-a
src=research/work-items/RE-005-node115-serialization-vec-u8-decode-232bd60/harness
mkdir -p work
d=$(mktemp -d work/i11388-a.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
cp -r "$src" "$d/h"
cp "$p/Cargo.lock" "$d/h/"
lib="$d/h/bincode_fork/src/lib.rs"
python3 - "$lib" "$p/length.rs" <<'PY'
from pathlib import Path
import sys
lib, reader = map(Path, sys.argv[1:])
s = lib.read_text()
lib.write_text(s[:s.index('impl Decode for u64')] + reader.read_text()
               + s[s.index('#[inline]\npub fn decode_slice_len'):])
PY
unset RUSTC_BOOTSTRAP RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/$d/target" TMPDIR="$PWD/$d"
rustc +1.95.0 -V
cargo +1.95.0 rustc --manifest-path "$d/h/Cargo.toml" --offline --locked --release -q -j2 -p app -- -Csave-temps
python3 -B "$p/compare.py" "$d/target/release/deps"
cat "$lib" "$p/cases.rs" > "$d/test.rs"
test_build() {
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test "$d/test.rs" -o "$d/check"
}
test_build
"$d/check" --quiet
# Stay on small inputs. The truncated two-byte case must fail first.
sed -i 's/if len > decoder.reader().remaining_len()/if false/' "$d/test.rs"
test_build
if "$d/check" --quiet >"$d/negative" 2>&1; then exit 1; fi
grep -m1 'assertion failed:.*InvalidBytesLength' "$d/negative"
echo 'missing pre-allocation guard rejected'
