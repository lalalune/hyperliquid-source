set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
mkdir -p work
tmp=$(mktemp -d work/seq95.XXXXXX)
rustc -Vv
python3 -V
readelf --version | head -1
sha256sum "$s"/tag95_{native,order}.rs
cat "$s/tag95_native.rs" "$p/../tag95-order-cursors/order.rs" > "$tmp/probe.rs"
rustc --edition=2024 --crate-type lib -O "$tmp/probe.rs" -o "$tmp/libprobe.rlib"
rustc --edition=2024 --crate-name node115_slice20_equal --crate-type lib -O "$s/lib.rs" -o "$tmp/libmodel.rlib"
sed -e '1c use node115_slice20_equal::{tag95_native::Items,tag95_order::Sequence};' \
    -e 's/compare(\&read(\&mut input), \&read(\&mut input))/Sequence(read(\&mut input)).cmp(\&Sequence(read(\&mut input)))/' "$p/run.rs" > "$tmp/model.rs"
grep 'output.push' "$tmp/model.rs"
for pass in a b; do
    rustc --edition=2024 -O "$p/run.rs" --extern probe="$tmp/libprobe.rlib" -o "$tmp/run$pass"
    rustc --edition=2024 -O "$tmp/model.rs" --extern node115_slice20_equal="$tmp/libmodel.rlib" -o "$tmp/model$pass"
done
(cd "$tmp"; cmp runa runb; cmp modela modelb; sha256sum run? model?)
rustc --edition=2024 --crate-type lib -O --emit=obj "$tmp/probe.rs" -o "$tmp/a.o"
python3 -Bu "$p/replay.py" "$tmp/a.o"
