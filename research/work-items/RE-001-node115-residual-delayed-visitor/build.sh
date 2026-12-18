#!/bin/bash
# Static object production only. The standalone probe is never run.
set -eu
p=research/work-items/RE-001-node115-residual-perp-visitor
src=research/work-items/RE-008-alt-state-type-decoders/harness/state
root=$1
base=$root/serde/harness/state
mkdir -p "$root/serde/harness" "$root/abi"
cp -R "$src" "$base"
python3 - "$base" <<'PY'
from pathlib import Path
import sys
base = Path(sys.argv[1])
p = base/'l/src/lib.rs'
s = p.read_text()
a = s.index('    io_error_users();', s.index('pub fn exercise_all(b: &[u8]) {\n'))
b = s.index('\n}', a)
assert 'trackers::AgentTracker' in s[a:b]
p.write_text(s[:a]+'    use_it::<Vec<DelayedAction>>(b); use_it::<Vec<ActionLayout>>(b);'+s[b:])
PY
cat research/work-items/RE-001-node115-residual-delayed-visitor/layout.rs >>"$base/l/src/lib.rs"
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-type=rlib --out-dir "$root/abi" "$abi"
export CARGO_TARGET_DIR=$PWD/$root/target
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$PWD=/rebuild"
(cd "$base" && cargo +1.95.0 build --lib -p alt_state_decode --offline --release --locked -j 4)
deps=$CARGO_TARGET_DIR/release/deps
libs=("$deps"/libalt_state_decode-*.rlib)
test "${#libs[@]}" = 1
for pass in first repeat; do
    mkdir -p "$root/$pass"
    "${rust[@]}" -Csave-temps -Ccodegen-units=16 -Clto=thin -Csymbol-mangling-version=v0 \
        --emit=link --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$root/$pass" \
        -L dependency="$deps" --extern alt_state_decode="${libs[0]}" \
        --crate-name alt_state_decode_bin "$p/probe.rs"
done
