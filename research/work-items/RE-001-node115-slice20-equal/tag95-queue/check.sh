set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/queue95.XXXXXX)
rustc -Vv
objdump --version | head -1
sha256sum "$s"/{Cargo.*,*.rs} "$p"/*.rs
cp "$p/lookup.rs" "$s"/{queue,tag95_native,tag95_payload,tag95_order}.rs "$tmp/"
(
cd "$tmp"
for pass in a b; do
    rustc --edition=2024 -O --emit=obj lookup.rs -o "$pass.o"
done
cmp a.o b.o
sha256sum a.o b.o
)
rustc --edition=2024 --crate-type lib --crate-name node115_slice20_equal -O "$s/lib.rs" -o "$tmp/libmodel.rlib"
rustc --edition=2024 -O "$p/fixtures.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/probe"
python3 -B "$p/replay.py" "$tmp"
if [ "$#" = 1 ]; then cp "$tmp"/{candidate.json,compiler.hex,placed.hex} "$p/"; fi
for f in candidate.json compiler.hex placed.hex; do cmp "$tmp/$f" "$p/$f"; done
(cd "$s"; cargo test --offline --locked -q; cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
