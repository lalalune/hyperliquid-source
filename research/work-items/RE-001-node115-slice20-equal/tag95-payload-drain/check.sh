set -eu
d=$(dirname "$0")
s=src/node115-slice20-equal
tmp=$(mktemp -d work/owned95.XXXXXX)
mkdir "$tmp/src"
cp "$d"/{lib,main}.rs "$s"/tag95_{native,payload}.rs "$tmp/src"
cp "$d"/../tag95-codegen/Cargo.{toml,lock} "$tmp/"
rustc -Vv
cargo -V
objdump --version | head -1
(
cd "$tmp"
sha256sum Cargo.* src/*.rs
for cg in 1 2; do
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$cg"
export CARGO_TARGET_DIR="target$cg"
echo "codegen-units=$cg"
for i in a b; do
    touch src/lib.rs
    cargo rustc -q --locked --offline --release --bin cleanup95 -- -Csave-temps
    objects=("$CARGO_TARGET_DIR"/release/deps/cleanup95-*.cleanup95-*.rcgu.o.rcgu.o)
    test -f "${objects[0]}"
    cp "${objects[0]}" "$cg$i.o"
done
cmp "${cg}a.o" "${cg}b.o"
sha256sum "${cg}a.o" "${cg}b.o"
done
)
for cg in 1 2; do python3 -B "$d/link.py" "$tmp/${cg}a.o"; done
bash "$d/../tag95-drain/check.sh"
