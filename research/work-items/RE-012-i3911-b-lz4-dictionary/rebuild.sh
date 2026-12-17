#!/usr/bin/env bash
# Run from the repository root. Link the poll, execute only the corpus test.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-lz4-dictionary
mkdir -p work
out=$(mktemp -d "$PWD/work/dictionary.XXXXXX")
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build" BLOCK_CASES="$out/blocks"
python3 -B "$p/fixture.py" "$BLOCK_CASES"
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" -- \
    -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/release/heap-poll" > "$out/records.json"
diff -u "$p/records.json" "$out/records.json"
cargo +1.95.0 test --offline --locked --release --manifest-path "$p/Cargo.toml" -- --ignored

# Re-link the preceding packet against this net-utils revision. Retain the
# full new comparison under work/ without changing the registered artifact.
prev=research/work-items/RE-012-i3911-b-write-sampling
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$prev/Cargo.toml" -- \
    -Clink-arg=-Wl,--emit-relocs
python3 -B - "$prev" "$out" <<'PY'
import json
from pathlib import Path
import runpy
import sys

prev, out = map(Path, sys.argv[1:])
report, blob = runpy.run_path(str(prev / 'verify.py'))['compare'](out / 'build/release/write-sampling')
(out / 'sampling.json').write_text(json.dumps(report, indent=2) + '\n')
(out / 'sampling.hex').write_text(blob.hex() + '\n')
for row in report['records']:
    result = row['comparison']
    print(hex(row['start']), result['bytes'], result['raw_equal_bytes'], len(row['bindings']))
PY
