set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/release95.XXXXXX)
rustc -Vv
python3 -c 'import sys,capstone; print(sys.version,capstone.__version__)'
sha256sum artifacts/node/115/hl-node "$s"/tag95*.rs "$s"/Cargo.* "$p/observe.rs"
rustc --edition=2024 --crate-type lib -O --emit=obj "$p/../tag95-headers/probe.rs" -o "$tmp/headers.o"
for pass in a b; do
    rustc --edition=2024 -O --crate-name node115_slice20_equal --crate-type lib "$s/lib.rs" -o "$tmp/libmodel.rlib"
    rustc --edition=2024 -O "$p/observe.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/observe"
    cp "$tmp/observe" "$tmp/$pass"
    "$tmp/observe" > "$tmp/$pass.txt"
done
cmp "$tmp/a" "$tmp/b"
cmp "$tmp/a.txt" "$tmp/b.txt"
(cd "$tmp"; sha256sum a b a.txt b.txt)
rustc --edition=2024 -O "$p/../tag95-tracker/fixtures.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/fixtures"
rustc --edition=2024 -O "$p/../tag95-cleanup/join.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/join"
python3 -Bu "$p/replay.py" "$tmp/headers.o"
(cd "$s"; cargo test --locked --offline -q; cargo test --locked --offline --release -q
cargo clippy --locked --offline --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
