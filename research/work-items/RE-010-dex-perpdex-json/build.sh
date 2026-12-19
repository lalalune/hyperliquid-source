#!/bin/bash
# Static object production only. The standalone probe is never run.
set -eu
p=research/work-items/RE-001-node115-residual-perp-visitor
src=research/work-items/RE-008-alt-state-type-decoders/harness/state
root=$1
mode=${2:-direct}
features=(--features io-drop-value)
case "$mode" in
    direct|wrapper) ;;
    baseline) features=() ;;
    *) exit 2 ;;
esac
test ! -e "$root"
base=$root/serde/harness/state
mkdir -p "$root/serde/harness" "$root/abi"
cp -R "$src" "$base"
python3 - "$base" "$mode" <<'PY'
from pathlib import Path
import sys
base = Path(sys.argv[1])
for path in ('Cargo.lock', 'Cargo.toml', 'l/Cargo.toml'):
    f = base/path
    f.write_text(f.read_text().replace('node-runtime/vendor/serde_json', 'global-constants/vendor/serde_json')
                 .replace('1.0.154', '1.0.152'))
# The older preserve_order feature only uses indexmap.
p = base/'Cargo.toml'
p.write_text(''.join(line for line in p.read_text().splitlines(True) if not line.startswith('foldhash =')))
p = base/'Cargo.lock'
p.write_text(p.read_text().replace('[[package]]\nname = "foldhash"\nversion = "0.2.0"\n\n', '')
             .replace(' "foldhash",\n', ''))
p = base/'l/src/lib.rs'
s = p.read_text()
a = s.index('    io_error_users();', s.index('pub fn exercise_all(b: &[u8]) {\n'))
b = s.index('\n}', a)
assert 'trackers::AgentTracker' in s[a:b]
p.write_text(s[:a]+'    io_error_users();\n    let _ = std::hint::black_box(serde_json::from_str::<Vec<trackers::PerpDex>>(std::str::from_utf8(b).unwrap_or("")));'+s[b:])
# Make the unrelated public probes private in this temporary library.
p.write_text(p.read_text().replace("pub mod ", "mod "))
p=base/'l/src/trackers.rs'
s=p.read_text()
old="pub books: book::Books<book::PerpMarket>"
assert s.count(old)==1
if sys.argv[2] == "direct":
    p.write_text(s.replace(old, "pub books: Vec<book::Book<book::PerpMarket>>"))
PY
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-type=rlib --out-dir "$root/abi" "$abi"
export CARGO_TARGET_DIR=$PWD/$root/target
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$PWD=/rebuild --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
(cd "$base" && cargo +1.95.0 build --lib -p alt_state_decode "${features[@]}" --offline --release --locked -j 4)
deps=$CARGO_TARGET_DIR/release/deps
libs=("$deps"/libalt_state_decode-*.rlib)
test "${#libs[@]}" = 1
pass=first
mkdir -p "$root/$pass"
"${rust[@]}" -Csave-temps -Ccodegen-units=16 -Cllvm-args=-threads=4 -Clto=thin -Csymbol-mangling-version=v0 \
    --emit=link --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$root/$pass" \
    -L dependency="$deps" --extern alt_state_decode="${libs[0]}" \
    --crate-name alt_state_decode_bin "$p/probe.rs"
