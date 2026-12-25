#!/bin/sh
# b.sh OUT UNITS [cfg...]   UNITS=default leaves codegen-units unset, which is not the same as 16.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/objs"; out=$(cd "$1" && pwd); units=$2; shift 2
[ "$units" = default ] || set -- "-Ccodegen-units=$units" "$@"
rm -f "$out"/objs/*; rm -rf "$out"/target/release/deps/state_parts* "$out"/target/release/.fingerprint/state-parts*
CARGO_INCREMENTAL=0 cargo +1.95.0 rustc -q -j4 --release --offline --manifest-path "$here/Cargo.toml" --target-dir "$out/target" -- -Csave-temps "$@" 2>"$out/err" || { grep -A8 '^error' "$out/err" | head -60; exit 1; }
for f in "$out"/target/release/deps/*; do case $f in *.rcgu.o | *.thin-lto-after-pm.bc) mv "$f" "$out/objs/" ;; esac; done
