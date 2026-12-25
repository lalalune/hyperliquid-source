#!/bin/sh
# Negative controls: rebuild with one profile setting changed and report the book body.
# Usage (repository root): sh research/work-items/RE-007-node115-dex-book-ctor-same-extent/controls.sh OUTDIR
set -e
P=$(dirname "$0")
OUT="$1"
run() {
  name="$1"; shift
  env "$@" python3 "$P/extract.py" "$OUT/$name" >/dev/null
  python3 - "$OUT/$name" "$name" <<'EOF'
import json, sys
b = open(sys.argv[1] + '/body.bin', 'rb').read()
r = json.load(open(sys.argv[1] + '/relocations.json'))
slow = any('get_or_init_slow' in x['symbol'] for x in r)
cleanup = any('panic_in_cleanup' in x['symbol'] for x in r)
print(sys.argv[2], 'bytes', len(b), 'out-of-line KEYS initializer', slow, 'panic_in_cleanup pad', cleanup)
EOF
}
run baseline
run no-overflow-checks CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false
run codegen-units-1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
