set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
d=$(mktemp -d work/dex-tables.XXXXXX)
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,decimal,tables}.rs,tests/table_keys.rs} "$p/probe.rs"
readelf -wf "$b" | grep -E 'pc=0*(4556c50|3c42130|446bf60)'
readelf -SW "$b" | grep ' \.text '
for r in 446bf7a:446bf97 3c42130:3c421d6 3c4224a:3c4228d 3c423b1:3c42451 4556c50:4556d6b; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
base=490427d3aa2579a1e0b9e2356687f1e608ad7198
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --offline --locked --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 --test "$s/tests/table_keys.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep -m1 'unresolved import.*tables' "$d/before.log"
for flags in '' '--release'; do
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" $flags
done
cargo build -q --release --offline --locked --manifest-path "$s/Cargo.toml" --target-dir "$d"
for i in 1 2; do
    rustc --edition=2021 --crate-type=lib -O -C overflow-checks=on --emit=obj "$p/probe.rs" -L dependency="$d/release/deps" --extern dex_registry="$d/release/libdex_registry.rlib" -o "$d/$i.o"
    sec=$(objdump -h "$d/$i.o" | awk '/binary_search_by/{print $2}')
    objcopy --dump-section "$sec=$d/$i.bin" "$d/$i.o"
done
cmp "$d/1.bin" "$d/2.bin"
readelf -sW "$d/1.o" | grep -E 'member|binary_search_by'
objdump -drw -Mintel "$d/1.o"
python3 "$p/compare.py" "$d" "$b"
