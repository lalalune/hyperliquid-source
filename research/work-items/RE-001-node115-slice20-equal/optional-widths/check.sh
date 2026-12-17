set -eu
p=$(dirname "$0")
python3 -u "$p/../byte-slices/replay.py"
python3 -V
readelf --version | head -1
rustc -Vv
sha256sum src/node115-slice20-equal/optional_widths.rs
python3 -u "$p/replay.py"
tmp=$(mktemp -d work/slices.XXXXXX)
trap 'rm -f "$tmp/a.o" "$tmp/b.o"; rmdir "$tmp"' EXIT
for i in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$p/probe.rs" -o "$tmp/$i.o"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o; objdump -dr -Mintel --insn-width=16 a.o)
test "$(readelf -Wr "$tmp/a.o" | grep -c 'R_X86_64_GOTPCREL .* bcmp - 4')" = 1
python3 "$p/compare.py" "$tmp/a.o" "$tmp/raw"
rm "$tmp/raw"
cd src/node115-slice20-equal
cargo test --offline --locked -q
cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check
cd ../..
echo 'Clippy PASS'
