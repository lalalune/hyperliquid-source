#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
mkdir -p work
t=$(mktemp -d work/releases.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b"|sha256sum -c -
sha256sum "$p"/{replay.sh,probe.rs,trace.sed,../repaired-source-4206408/{replay.sh,compare.py}}
rustc -vV
readelf -wf "$b"|grep -E 'pc=0+(352fcb0|352f500|34af540|35255d0|3903700|35b8800|359e880|3ce5cf0|4205f50)\.' |tee "$t/fde"
python3 "$p/../delete-repair-359e880/check.py" "$t/fde"
for pair in 352fcb0:3530108 39037b2:3903848; do
    objdump -dw -Mintel --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" "$b"
done
cp "$s"/src/{tree,merge,book,ring,ring_merge,physical}.rs "$t"
echo 'pub mod tree;pub mod merge;pub mod book;pub mod ring;mod ring_merge;pub mod physical;' >"$t/lib.rs"
build(){
    rustc --edition 2024 "$@" --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$@" "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/probe"
}
for flag in '' '-O';do
    build $flag
    "$t/probe"
done
for edit in 's/release(right,/release(left,/' 's/release(node, INTERNAL)/release(node, CHILDREN)/' 's/release(child,/release(self.node,/'; do
    sed "$edit" "$s/src/tree.rs" >"$t/tree.rs"
    build
    if "$t/probe" 2>"$t/error";then exit 1;fi
    echo "Rejected $edit"
    grep 'assertion.*failed' "$t/error"|cut -c1-100
done
# Reuse prior caller controls with the new removal signature. Compare
# interleaved cursor releases and rows against the decoded next path.
sed -e "s|^p=.*|p=$p|" \
    -e 's/rows.0.remove(key)/.remove_with_release(key, /;s/rows.0.remove(key.wrapping_add(2))/.remove_with_release(key.wrapping_add(2), /' \
    -e '/^sed .*let key = word(image, self.node/a sed -i -f "$p/trace.sed" "$t/tree.rs"' \
    "$p/../repaired-source-4206408/replay.sh" >"$t/callers.sh"
bash "$t/callers.sh"
