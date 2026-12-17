set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/return95.XXXXXX)
mkdir "$tmp/src"
cp "$p"/../tag95-payload-drain/{lib,main}.rs "$s"/tag95_{native,payload}.rs "$tmp/src"
cp "$p"/../tag95-codegen/Cargo.{lock,toml} "$tmp"
rustc -Vv
cargo -V
objdump --version | head -1
(
cd "$tmp"
sha256sum Cargo.* src/*.rs
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2
for pass in a b; do
    touch src/lib.rs
    cargo rustc -q --locked --offline --release --bin cleanup95 -- -Csave-temps -Cllvm-args=-disable-tail-duplicate
    cp target/release/deps/cleanup95-*.cleanup95-*cgu.0.rcgu.o.rcgu.o "$pass.o"
done
cmp a.o b.o
sha256sum a.o b.o
)
python3 -B "$p/compare.py" "$tmp/a.o" "$tmp"
for f in candidate.json compiler.hex placed.hex; do cmp "$tmp/$f" "$p/$f"; done
