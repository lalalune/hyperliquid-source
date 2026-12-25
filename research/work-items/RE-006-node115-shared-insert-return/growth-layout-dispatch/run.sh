set -eu
p=$(dirname "$0")
s=src/node115-priority-three/insert-return
w=work/mob-layout-dispatch
mkdir -p "$w"
rustc -Vv
sha256sum "$s"/{Cargo.lock,src/*.rs} tools/book_insert_ring_115.py
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    mkdir -p "$w/$n"
    rustc --edition 2024 -O --crate-name insert --crate-type rlib "$s/src/lib.rs" -o "$w/$n/libinsert.rlib"
done
cmp "$w/1/libinsert.rlib" "$w/2/libinsert.rlib"
rustc --edition 2024 -O "$p/check.rs" --extern insert="$w/1/libinsert.rlib" -o "$w/check"
PYTHONPATH="tools:$p/../journal-prefix" python3 "$p/trace.py" "$w/check"
