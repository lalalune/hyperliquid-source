#!/usr/bin/env bash
# From repository root. Use a new child of work/ for each build.
set -euo pipefail
src=$(dirname "$0")
base=research/work-items/RE-009-node115-db-table-delete
out=${1:?work subdirectory}
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r "$base"/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
cp "$src/main.rs" "$out/probe/src/main.rs"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
build() {
    mkdir "$out/old-$1"
    for f in "$CARGO_TARGET_DIR"/release/deps/db_table_delete-*.rcgu.o; do
        if [[ -f "$f" ]]; then mv "$f" "$out/old-$1/"; fi
    done
    shift_args=()
    if [[ $1 == write ]]; then shift_args=(-- -Ccodegen-units=3); fi
    cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$out/probe/Cargo.toml" "${shift_args[@]}"
    python3 -B "$src/collect_objects.py" "$out/$1" "$CARGO_TARGET_DIR/release/deps"
}
build objects
python3 - "$out/probe/src/main.rs" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assign = 'let key = Address::new(std::array::from_fn(|i| k[i]));'
assert s.count(assign) == 1
p.write_text(s.replace(assign, 'let key = *k;'))
PY
build direct
sed -i '/let key = \*k;/d;s/full_key(key)/full_key(Address::new(std::array::from_fn(|i| k[i])))/' "$out/probe/src/main.rs"
build nested
cp "$src/main.rs" "$out/probe/src/main.rs"
sed -i '/fn main() {/a\    black_box(write as fn(\&rocksdb::DB, rocksdb::WriteBatch) -> bool);' "$out/probe/src/main.rs"
cat >>"$out/probe/src/main.rs" <<'RS'

fn write(db: &rocksdb::DB, batch: rocksdb::WriteBatch) -> bool {
    db.write(batch).is_ok()
}
RS
build write
