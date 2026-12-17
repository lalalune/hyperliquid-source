set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
t=$(mktemp -d work/occupied.XXXXXX)
rustc -Vv
sha256sum "$s"/{Cargo.*,*.rs} "$p/fixtures.rs"
for build in a b; do
rustc --edition=2024 --crate-type lib --crate-name node115_slice20_equal -O "$s/lib.rs" -o "$t/libmodel.rlib"
rustc --edition=2024 -O "$p/fixtures.rs" --extern node115_slice20_equal="$t/libmodel.rlib" -o "$t/$build"
done
cmp "$t/a" "$t/b"
sha256sum "$t"/{a,b}
python3 -B "$p/replay.py" "$t/a"
(cd "$s"; cargo test --offline --locked -q; cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings
cargo fmt --check)
echo 'Clippy and fmt PASS'
