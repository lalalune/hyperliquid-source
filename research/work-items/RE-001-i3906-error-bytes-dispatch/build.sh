#!/usr/bin/env bash
# Offline rustc 1.95.0 object builds for Linux x86-64. No captured executables are run.
set -euo pipefail
if [ "$#" != 1 ]; then echo "usage: bash build.sh new-output-directory" >&2; exit 2; fi
mkdir "$1"
VPR=$(realpath "$1")
here="$(dirname "$0")"
unpack_source() {
 local crate
 crate=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name "$1.crate" -print -quit)
 echo "$2  $crate" |sha256sum -c --status
 tar -xzf "$crate" -C "$VPR"
}

unpack_source bytes-1.11.1 1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33
rustc +1.95.0 --version --verbose
rustc +1.95.0 --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes --crate-type=rlib --crate-name bytes --cfg 'feature="std"' "$VPR/bytes-1.11.1/src/lib.rs" -o "$VPR/libbytes.rlib"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes --crate-type=lib --crate-name dispatch --extern bytes="$VPR/libbytes.rlib" --emit=obj "$here/dispatch.rs" -o "$VPR/dispatch.o"

unpack_source chrono-0.4.41 c469d952047f47f91b68d1cba3f10d63c11d73e4636f24f08daf0278abf01c4d
unpack_source num-traits-0.2.19 071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841
unpack_source rustc-hex-2.1.0 3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6
echo '
/// Emits the error trait table for an offline comparison.
#[inline(never)]
pub fn witness(x: &FromHexError) -> &dyn std::error::Error { x }
' >> "$VPR/rustc-hex-2.1.0/src/lib.rs"
echo '
/// Emits the error trait table for an offline comparison.
#[inline(never)]
pub fn witness(x: &format::ParseError) -> &dyn std::error::Error { x }
' >> "$VPR/chrono-0.4.41/src/lib.rs"
rustopts=(rustc +1.95.0 --crate-type=lib -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes --cfg 'feature="std"')
"${rustopts[@]}" --edition=2018 --crate-name rustc_hex "$VPR/rustc-hex-2.1.0/src/lib.rs" --emit=obj -o "$VPR/hex.o"
"${rustopts[@]}" --edition=2021 --crate-name num_traits "$VPR/num-traits-0.2.19/src/lib.rs" -o "$VPR/libnum_traits.rlib"
"${rustopts[@]}" --edition=2021 --crate-name chrono "$VPR/chrono-0.4.41/src/lib.rs" --extern num_traits="$VPR/libnum_traits.rlib" --cfg 'feature="alloc"' --emit=obj -o "$VPR/chrono.o"
python3 - "$VPR" <<'PY'
from pathlib import Path
import runpy,sys
probe=runpy.run_path('research/work-items/RE-002-node115-rocksdb-error-description/rebuild.py')
(Path(sys.argv[1])/'rocks.rs').write_bytes(probe['source'](Path.cwd()))
PY
"${rustopts[@]}" --edition=2021 -Adead-code --crate-name rocksdb "$VPR/rocks.rs" --emit=obj -o "$VPR/rocks.o"

for n in hex chrono rocks; do
    nm -CS "$VPR/$n.o" | grep description
done
nm -CS "$VPR/dispatch.o" | grep -E 'static_|Error|as_error|as_static'
