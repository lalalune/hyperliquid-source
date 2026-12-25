#!/bin/bash
# SPDX-License-Identifier: MIT
# RE-010-dex-perpdex-book/build.py applied to RE-010-dex-perpdex-json/build.sh, written out, with two changes:
# the state library also exports Book and PerpMarket, and driver.rs is linked instead of that packet's probe.
# Static object production only. The standalone probe is never run.
set -eu
here=$(dirname "$0")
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
p = base/'l/src/book.rs'
other = Path('research/work-items/RE-001-node115-p08-book-drop/harness/l/src/book.rs')
def part(text):
    return text[text.rindex('#[derive(De)]', 0, text.index('pub struct OrderCore<')):text.index('pub struct Books<')]
s = p.read_text()
p.write_text(s.replace(part(s), part(other.read_text())))
p = base/'l/src/exch.rs'
p.write_text(p.read_text().replace('#[derive(De)] pub struct CloidTracker',
                                   '#[derive(De, Default)] pub struct CloidTracker'))

p = base/'l/src/lib.rs'
p.write_text(p.read_text() + 'pub use book::{Book, PerpMarket};\n')

PY
mkdir "$root/books"
abi=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes)
"${rust[@]}" --crate-type=rlib --out-dir "$root/abi" "$abi"
export CARGO_TARGET_DIR=$PWD/$root/target
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$PWD=/rebuild --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json --remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2"
(cd "$base" && cargo +1.95.0 build --lib -p alt_state_decode "${features[@]}" --offline --release --locked -j 8)
deps=$CARGO_TARGET_DIR/release/deps
libs=("$deps"/libalt_state_decode-*.rlib)
test "${#libs[@]}" = 1
"${rust[@]}" -Csave-temps -Ccodegen-units=16 -Clto=thin -Csymbol-mangling-version=v0 --emit=link \
    --extern jem_abi="$root/abi/libjem_abi.rlib" --out-dir "$root/books" -L dependency="$deps" \
    --extern alt_state_decode="${libs[0]}" --extern serde="$(ls "$deps"/libserde-*.rlib)" \
    --extern serde_json="$(ls "$deps"/libserde_json-*.rlib)" --crate-name perp_books_seed "$here/driver.rs"
