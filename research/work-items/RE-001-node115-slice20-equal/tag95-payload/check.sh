set -eu
d=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/native95.XXXXXX)
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$s"/tag95_native.rs "$d"/pairs.rs "$s"/tag95_payload.rs "$s"/lib.rs
for x in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$s/tag95_native.rs" -o "$tmp/$x.o"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o)
rustc --edition=2024 --crate-type lib -O --crate-name node115_slice20_equal "$s/lib.rs" -o "$tmp/libmodel.rlib"
rustc --edition=2024 -O "$d/../tag95-native/run.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/run"
rustc --edition=2024 --crate-type lib -O --emit=obj "$d/../tag95-headers/probe.rs" -o "$tmp/headers.o"
rustc --edition=2024 -O "$d/pairs.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/pairs"
python3 -Bu "$d/check.py" "$tmp/headers.o"
(cd "$s"
cargo test --offline --locked -q
cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
