set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/cleanup.XXXXXX)
trap 'rm -f "$tmp"/{headers.o,liba.rlib,libb.rlib,fixtures,join}; rmdir "$tmp"' EXIT
python3 -V
readelf --version | head -1
rustc -Vv
sha256sum "$s"/tag95*.rs
rustc --edition=2024 --crate-type lib -O --emit=obj "$p/../tag95-headers/probe.rs" -o "$tmp/headers.o"
for i in a b; do
    rustc --edition=2024 --crate-type lib --crate-name node115_slice20_equal -O "$s/lib.rs" -o "$tmp/liba.rlib"
    if [ "$i" = a ]; then mv "$tmp/liba.rlib" "$tmp/libb.rlib"; fi
done
cmp "$tmp/liba.rlib" "$tmp/libb.rlib"
(cd "$tmp"; sha256sum liba.rlib libb.rlib; nm -CS liba.rlib 2>/dev/null | grep tag95)
rustc --edition=2024 -O "$p/../tag95-tracker/fixtures.rs" --extern node115_slice20_equal="$tmp/liba.rlib" -o "$tmp/fixtures"
rustc --edition=2024 -O "$p/join.rs" --extern node115_slice20_equal="$tmp/liba.rlib" -o "$tmp/join"
python3 -Bu "$p/replay.py" "$tmp/headers.o"
(cd "$s"
cargo test --offline --locked -q
cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
