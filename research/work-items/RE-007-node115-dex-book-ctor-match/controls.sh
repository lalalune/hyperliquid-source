#!/bin/sh
# Negative controls: rebuild with one profile or layout setting changed and check against #115.
# Usage (repository root): sh research/work-items/RE-007-node115-dex-book-ctor-match/controls.sh OUTDIR
set -e
P=$(dirname "$0")
OUT="$1"
PY="${PYTHON:-python3}"
run() {
  name="$1"; shift
  env "$@" "$PY" "$P/extract.py" "$OUT/$name" >/dev/null
  "$PY" - "$OUT/$name" "$name" <<'PYEOF'
import json, sys
b = open(sys.argv[1] + '/body.bin', 'rb').read()
r = json.load(open(sys.argv[1] + '/relocations.json'))
slow = any('get_or_init_slow' in x['symbol'] for x in r)
cleanup = any('panic_in_cleanup' in x['symbol'] for x in r)
print(sys.argv[2], 'bytes', len(b), 'out-of-line KEYS initializer', slow, 'panic_in_cleanup pad', cleanup)
PYEOF
}
run baseline
run no-overflow-checks CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false
run codegen-units-1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

mkdir -p "$OUT/u64-px-harness/src"
cp "$P/harness/Cargo.toml" "$P/harness/Cargo.lock" "$OUT/u64-px-harness/"
sed -e "s/NonZeroU64/u64/g" -e "s/u64::new(2).unwrap()/2u64/g" -e "s/use std::num::u64;//" "$P/harness/src/main.rs" > "$OUT/u64-px-harness/src/main.rs"
if cargo +1.95.0 build --release --locked --offline --quiet --manifest-path "$OUT/u64-px-harness/Cargo.toml" --target-dir "$OUT/u64-px-target" 2>/dev/null; then
  echo "u64-px-layout UNEXPECTED_PASS"
  exit 1
else
  echo "u64-px-layout rejected_by_offset_assert True"
fi
