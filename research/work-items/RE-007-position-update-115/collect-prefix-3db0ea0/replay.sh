#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$p"/{compare.py,probe.rs,replay.sh,../writeback-releases-3cd2689/replay.sh}
rustc -vV
readelf -wf "$b" |grep -E 'pc=0+(3db0ea0|390eca0|3cd25c0|3ce5cf0)\.'
for pair in 3db0ea0:3db1191 3ce5ee9:3ce5eee 3cd2689:3cd268e; do
    objdump -dw -Mintel --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" "$b"
done
mkdir -p work
t=$(mktemp -d work/risk.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cp "$p/../tree-clone-39256a0/compare.py" "$t/clone_model.py"
sed '/^for j in range(12):/,$d; /sys.path.insert/d' "$p/../tree-cascade-34f7630/cascade.py" > "$t/cascade.py"
sed '/^data,expected=/,$d' "$p/../physical-merge-42064cc/compare.py" >"$t/physical.py"
sed -i "s|^base=.*|base=Path('$p/..')|" "$t/physical.py"
export PYTHONPATH="$t:$p/../tree-root-3708ee4:$p/../tree-consume-390eca0"
sed -i 's/source,h,count):/source,h,count,image):/; /^    image=None$/d' "$t/physical.py"
sed '/^print(/,$d' "$p/../occupied-merge-42061e0/count.py" >"$t/counts.py"
cp "$s"/src/{tree,merge,book,ring,ring_merge,physical}.rs "$t"
echo 'pub mod tree;pub mod merge;pub mod book;pub mod ring;mod ring_merge;pub mod physical;' >"$t/lib.rs"
build() {
    rustc --edition 2024 "$@" --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$@" "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/probe"
}
for flag in '' '-O';do
    build $flag
    python3 -B "$p/compare.py" "$t/probe"
done
for edit in 's/let live = live.unwrap_or(length);/let live = length;/' 's/slots.resize(length, entry);/slots.shrink_to_fit();/' 's/=> release(node, size),/=> if live.is_none() { release(node, size) },/' 's/bytes\[\.\.4\] == 2u32/bytes[..4] == 1u32/'; do
    sed "$edit" "$s/src/physical.rs" >"$t/physical.rs"
    build
    if python3 -B "$p/compare.py" "$t/probe" 2>"$t/error"; then exit 1; fi
    echo "Rejected $edit"
    grep '^AssertionError:' "$t/error"
done
bash "$p/../writeback-releases-3cd2689/replay.sh"
