set -eu
d=$(dirname "$0")
c=src/node115-bincode-container-codec
mkdir -p work
tmp=$(mktemp -d work/msgdispatch.XXXXXX)
trap 'rm -f "$tmp"/{1,2}.{o,txt}; rmdir "$tmp"' EXIT
uname -sm
rustc -Vv
cargo -V
python3 --version
python3 -c 'import elftools; print("pyelftools", elftools.__version__)'
sha256sum "$c"/{Cargo.toml,Cargo.lock,src/lib.rs,tests/msg_header_arm.rs,tests/msg_four_body.rs}
for n in 1 2; do
    rustc --edition 2021 --crate-name bincode_fork --crate-type lib -O -C overflow-checks=yes --emit=obj "$c/src/lib.rs" -o "$tmp/$n.o"
    python3 -B "$d/check.py" "$tmp/$n.o" >"$tmp/$n.txt"
done
cmp "$tmp/1.txt" "$tmp/2.txt"
cat "$tmp/1.txt"
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo test --locked --offline --release --manifest-path "$c/Cargo.toml"
