set -eu
d=$(dirname "$0")
c=src/node115-bincode-container-codec
mkdir -p work
tmp=$(mktemp -d work/storage.XXXXXX)
uname -sm
rustc -Vv
cargo -V
python3 --version
python3 -c 'import elftools; print("pyelftools", elftools.__version__)'
sha256sum "$c"/{Cargo.toml,Cargo.lock,src/lib.rs,tests/parent_storage.rs}
trap 'rm -rf "$tmp"' EXIT
python3 -B "$d/check.py"
for i in 1 2; do
    rustc --edition 2021 --crate-name bincode_fork --crate-type lib -O -C overflow-checks=yes "$c/src/lib.rs" -o "$tmp/libbc.rlib"
    rustc --edition 2021 -O --extern bincode_fork="$tmp/libbc.rlib" "$d/probe.rs" -o "$tmp/probe"
    "$tmp/probe" > "$tmp/$i.txt"
done
cmp "$tmp/1.txt" "$tmp/2.txt"
cat "$tmp/1.txt"
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo test --locked --offline --release --manifest-path "$c/Cargo.toml"
