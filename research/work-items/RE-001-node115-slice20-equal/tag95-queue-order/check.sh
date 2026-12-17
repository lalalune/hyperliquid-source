set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/ord95.XXXXXX)
rustc -Vv
objdump --version | head -1
sha256sum "$s"/{Cargo.*,lib.rs,tag95_native.rs,tag95_payload.rs,tag95_order.rs}
cp "$p/../tag95-order/probe.rs" "$s"/tag95_{native,payload,order}.rs "$tmp/"
(
cd "$tmp"
rustc --edition=2024 --crate-type lib -O --emit=obj probe.rs -o lib.o
for pass in a b; do
    rustc --edition=2024 -O --emit=obj probe.rs -o "$pass.o"
done
cmp a.o b.o
sha256sum lib.o a.o b.o
)
python3 -B "$p/compare.py" "$tmp/a.o" "$tmp"
if [ "$#" = 1 ]; then cp "$tmp"/{candidate.json,compiler.hex,placed.hex} "$p/"; fi
for f in candidate.json compiler.hex placed.hex; do cmp "$tmp/$f" "$p/$f"; done
(cd "$s"; cargo test --offline --locked -q; cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
