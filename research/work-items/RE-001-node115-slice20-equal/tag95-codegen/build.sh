set -eu
d=$(dirname "$0")
tmp=$(mktemp -d work/drop95.XXXXXX)
cp -r "$d"/{src,Cargo.lock,Cargo.toml} "$tmp"
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$d"/{src/*.rs,Cargo.*}
(
cd "$tmp"
for variant in queue tree; do
    args=()
    if [ "$variant" = tree ]; then args=(--features tree-first); fi
    for pass in 1 2; do
        touch src/lib.rs
        cargo rustc -q --locked --offline --release --bin cleanup95 "${args[@]}" -- -Csave-temps
        f=$(ls -t target/release/deps/cleanup95-*.cleanup95-*.rcgu.o.rcgu.o | head -1)
        cp "$f" "$variant$pass.o"
    done
    cmp "$variant"1.o "$variant"2.o
    sha256sum "$variant"?.o
done
)
python3 -B "$d/compare.py" "$tmp"
