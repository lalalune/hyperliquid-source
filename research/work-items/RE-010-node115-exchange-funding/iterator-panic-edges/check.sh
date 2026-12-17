set -euo pipefail
p=$(dirname "$0")
w=work/ex-iterator-edges
mkdir -p "$w"
rustc -Vv
python3 -V
nm --version | head -1
sha256sum "$p"/{check.sh,edges.py,../position-tree-iteration/positions.rs}
cat >"$w/main.rs" <<'RS'
extern crate positions;
fn main() {
    std::hint::black_box(<positions::Positions as Iterator>::next as *const ());
}
RS
for n in a b; do
    rustc --edition 2021 -O --crate-type rlib "$p/../position-tree-iteration/positions.rs" -o "$w/libpositions.rlib"
    rustc --edition 2021 -O "$w/main.rs" --extern positions="$w/libpositions.rlib" -o "$w/$n"
done
cmp "$w/a" "$w/b"
sha256sum "$w"/{a,b}
python3 -B "$p/edges.py" "$w/a"
