#!/usr/bin/env bash
set -eu
out=$(realpath -m "$1")
mkdir "$out"
python3 -B - "$out/wires" "${2:-default}" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,'research/work-items/RE-006-node115-order-wire-try-from')
from verify import harness,ERR
dest=Path(sys.argv[1])
harness(dest,'accepted-first')
p=dest/'src/types.rs'
s=p.read_text()
assert s.count(ERR)==1
s=s.replace('detail: [u64; 13]', 'detail: std::mem::MaybeUninit<[u64; 13]>')
s=s.replace('detail: std::hint::black_box([0; 13])', 'detail: std::mem::MaybeUninit::new(std::hint::black_box([0; 13]))')
# Partial construction in the grouping error path leaves only the opaque
# detail field unwritten. Declare that field as MaybeUninit in both builds.
assert 'e.assume_init()' in s and 'detail: std::mem::MaybeUninit<[u64; 13]>' in s
assert s.count('pub s: Option<Vec<BuilderShare>>,') == 1
assert sys.argv[2] in ('default', 'optional')
if sys.argv[2] == 'default':
    s=s.replace('pub s: Option<Vec<BuilderShare>>,','#[serde(default)] pub s: Vec<BuilderShare>,')
p.write_text(s)
PY
export CARGO_TARGET_DIR="$out/t" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_BUILD_JOBS=5
cargo +1.95.0 build --manifest-path "$out/wires/Cargo.toml" --release --offline --locked --target x86_64-unknown-linux-gnu
