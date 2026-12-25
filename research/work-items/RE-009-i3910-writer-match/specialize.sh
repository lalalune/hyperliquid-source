#!/usr/bin/env bash
set -euo pipefail
h=$(realpath research/work-items/RE-009-i3910-storage-dec24-row-writes/harness)
root=$(realpath "${1:?work/rebuild}")
version=${2:?name}
[[ "$version" == split || "$version" == reverse ]]
mkdir "$root/$version"
cd "$root/$version"
sed -e "s/fn track<'a>/fn track<'a, V>/" \
    -e "s/fn entry<'a, K: Part/fn entry<'a, V, K: Part/" \
    -e "s/entry(m.entry/entry::<V, _, _>(m.entry/" \
    -e "s/ = entry(/ = entry::<V, _, _>(/" "$h/row/src/lib.rs" >lib.rs
sed 's/self.cache.track(/self.cache.track::<V>(/' "$h/row/src/put.rs" >put.rs
sed -i -e "s/|| count(t/|| count::<V, _, _>(t/" -e "s/pub fn count<K/pub fn count<V, K/" \
    -e "s/match peek(t/match peek::<V, _, _>(t/" -e "s/pub fn peek<K/pub fn peek<V, K/" \
    -e "s/> startup_word()/> startup_word().saturating_add(std::mem::size_of::<V>() as u64)/" lib.rs
if [[ "$version" == reverse ]]; then
    python3 -B - <<'PY'
from pathlib import Path

p = Path("lib.rs")
lines = p.read_text().splitlines(keepends=True)
for left, right in (("put_height", "put_place"), ("more", "more_place")):
    a, = [i for i, s in enumerate(lines) if s.startswith("pub fn " + left + "(")]
    b, = [i for i, s in enumerate(lines) if s.startswith("pub fn " + right + "(")]
    lines[a], lines[b] = lines[b], lines[a]
p.write_text("".join(lines))
PY
fi
echo "$version typed tracker"
sha256sum lib.rs put.rs
d="$root/a/t/release/deps"
opts=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings)
deps=(-L "$d" -L "$root/a")
for lib in rmp_serde serde; do
 found=("$d"/lib"$lib"-*.rlib)
 deps+=(--extern "$lib=${found[0]}")
done
deps+=(--extern "table=$root/a/libtable.rlib")
rustc +1.95.0 "${opts[@]}" --crate-type=rlib --crate-name=row -Clinker-plugin-lto -Ccodegen-units=16 "${deps[@]}" lib.rs
rustc +1.95.0 "${opts[@]}" --crate-type=bin --crate-name=app -Clto=thin -Csave-temps \
 -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "$PWD" "${deps[@]}" --extern "row=$PWD/librow.rlib" "$h/app/main.rs"
nm -n app | grep -E 'or_insert_with|put_(block|height|place)|3row6record'
