set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/search95.XXXXXX)
rustc -Vv
sha256sum "$s"/{Cargo.*,lib.rs,tracker.rs,tag95_native.rs,tag95_payload.rs,tag95_order.rs} "$p/probe.rs"
for pass in a b; do
    rustc --edition=2024 --crate-type lib --crate-name node115_slice20_equal -O "$s/lib.rs" -o "$tmp/libmodel.rlib"
    rustc --edition=2024 -O "$p/probe.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/probe"
    cp "$tmp/probe" "$tmp/$pass"
done
cmp "$tmp/a" "$tmp/b"
(cd "$tmp"; sha256sum a b)
python3 -B "$p/replay.py" "$tmp/probe"
(cd "$s"; cargo test --offline --locked -q; cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
