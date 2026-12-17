set -eu
p=$(dirname "$0")
tmp=$(mktemp -d work/records.XXXXXX)
trap 'rm -f "$tmp"/{a.o,b.o,probe,source}; rmdir "$tmp"' EXIT
python3 -V
readelf --version | head -1
rustc -Vv
sha256sum src/node115-slice20-equal/tag95_records.rs
for i in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$p/probe.rs" -o "$tmp/$i.o"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o; objdump -dr -Mintel --insn-width=16 a.o | sed 's/[[:space:]]*$//')
rustc --edition=2024 -O "$p/probe.rs" -o "$tmp/probe"
python3 -Bu "$p/replay.py" "$tmp"
(cd src/node115-slice20-equal
cargo test --offline --locked -q
cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
