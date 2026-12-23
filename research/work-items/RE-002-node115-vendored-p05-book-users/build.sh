#!/usr/bin/env bash
# Usage: build.sh OUTPUT_DIRECTORY [DRIVERS]
# DRIVERS (optional) replaces the two BookUserState drivers in run() of l/src/book.rs (negative controls);
# the file is patched in place and restored on exit.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
src="$here/harness"
if [[ $# -ge 2 ]]; then
    cp "$here/harness/l/src/book.rs" "$out/book.rs.saved"
    python3 - "$here/harness/l/src/book.rs" "$2" <<'EOF'
import sys
p, new = sys.argv[1], sys.argv[2]
old = " both::<BookUserState<PerpMarket>>(b); both::<BookUserState<SpotMarket>>(b);"
t = open(p).read()
assert t.count(old) == 1
open(p, "w").write(t.replace(old, "" if new == "none" else " " + new))
EOF
    trap 'cp "$out/book.rs.saved" "$here/harness/l/src/book.rs"' EXIT
fi
rm -rf "${out:?}/target" "${out:?}/objects"
(cd "$src" && env CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 build --profile units12 --offline --locked --quiet -p alt_trading_json_decode_bin --target-dir "$out/target")
mkdir "$out/objects"
cp "$out"/target/units12/deps/*.rcgu.o.rcgu.o "$out/objects/"
