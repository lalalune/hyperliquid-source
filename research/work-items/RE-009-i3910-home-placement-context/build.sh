#!/usr/bin/env bash
# Run from the repository root. Keep the generated files in a fresh work/ folder.
set -euo pipefail
case "${1-}" in a|b) ;; *) echo "usage: bash build.sh a|b" >&2; exit 2;; esac
p=$(dirname "$0")
input=research/work-items/RE-009-node115-checkpoint-scan-errors
mkdir -p work
out=$PWD/work/checkpoint-context-$1
mkdir "$out" "$out/objects"
cp "$p"/{Cargo.lock,paths.rs,scan.rs} "$out/"
sed -e 's|../RE-009-node115-checkpoint-home-selection|../../research/work-items/RE-009-node115-checkpoint-home-selection|' \
    -e 's|../../../src|../../src|' "$input/Cargo.toml" > "$out/Cargo.toml"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTFLAGS='-C save-temps'
export CARGO_TARGET_DIR="$out/target"
unset CARGO_ENCODED_RUSTFLAGS
cargo +1.95.0 rustc --release --locked --offline --manifest-path "$out/Cargo.toml" \
    --bin checkpoint-scan -- -C codegen-units=24 \
    -C llvm-args="-inline-threshold=250 -import-instr-limit=200 -import-instr-evolution-factor=0.3"
python3 -B - "$out" <<'PY'
from pathlib import Path
import sys
out = Path(sys.argv[1])
for path in (out / 'target/release/deps').glob('checkpoint_scan-*.rcgu.o'):
    with path.open('rb') as f:
        if f.read(4) == b'\x7fELF':
            (out / 'objects' / path.name).symlink_to(path)
PY
mkdir "$out/fixture"
"$out/target/release/checkpoint-scan" "$out/fixture"
python3 -B "$p/objects.py" "$out" >"$out/sections.json"
sha256sum "$out/sections.json"
