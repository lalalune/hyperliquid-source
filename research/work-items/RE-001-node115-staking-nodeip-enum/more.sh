#!/bin/bash
# Specializations of the direct StrRead probe. Requires its source tree.
set -eu
dst="work/json5/$1/probes/state"
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R work/json5/direct10a/probes/state "$dst"
sed -i 's/^codegen-units = 8$/codegen-units = 16/' "$dst/Cargo.toml"
python3 - "$dst/l/src/lib.rs" "$2" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
i = s.index('    for _ in 0..2 {')
if sys.argv[2] == 'enum':
    # Leave the derived method reachable through collections and records.
    roots = '    std::hint::black_box(std::ptr::drop_in_place::<serde_json::Error> as unsafe fn(_));\n'
    tail = s[s.index('\n}', i):]
else:
    assert sys.argv[2] in ('u64','usize')
    roots = f'    use_it::<L1Map<NodeIp, {sys.argv[2]}>>(b);\n    use_it::<L1Map<NodeIp, i64>>(b);\n'
    tail = s[i:]
roots += '''    use_it::<CValidatorProfile>(b);
    use_it::<CValidatorAction>(b);
    use_it::<Vec<NodeIp>>(b);
    use_it::<std::collections::BTreeSet<NodeIp>>(b);
'''
p.write_text(s[:i]+roots+tail)
PY
export CARGO_TARGET_DIR="$PWD/work/json5/$1"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=70"
cd "$dst"
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j1 --features json
