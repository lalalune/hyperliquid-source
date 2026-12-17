set -eu
d=$(dirname "$0")
tmp=$(mktemp -d work/edges95.XXXXXX)
source=src/node115-slice20-equal/tag95_native.rs
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$source" "$d/../tag95-records/replay.py"
for x in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$source" -o "$tmp/$x.o"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o)
python3 -Bu "$d/edges.py" "$tmp/a.o"
