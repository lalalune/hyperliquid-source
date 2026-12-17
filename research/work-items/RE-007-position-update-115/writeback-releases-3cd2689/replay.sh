#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree,ring,ring_merge,merge,book,physical}.rs,tests/physical.rs} "$p"/{compare.py,replay.sh,../source-remove-3903700/{compare.py,probe.rs},../snapshot-pass-4205f92/{compare.py,instrument.sed},../tree-clone-39256a0/compare.py,../tree-source-4206408/compare.py,../tree-consume-390eca0/check_cursor.py,../occupied-merge-42061e0/count.py,../physical-merge-42064cc/compare.py,../tree-source-4206408/probe.rs,../tree-cascade-34f7630/cascade.py,../tree-bulk-3577680/check.py,../tree-root-3708ee4/check.py,../tree-search-3cd2883/trace.py}
rustc -V; cargo -V; objdump -v|head -1; python3 -V
python3 -c 'import capstone;print(capstone.__version__)'
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(3903700|3ce5cf0|3db0ea0|448b9d0|390eca0|39256a0|4205f50|3cd9410|34f7150|3708e80|35255d0|3577680|388e7c0|3cd25c0)\.'
readelf -rW "$b"|grep -E '064df(480|508|568|4a0) '
show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
mkdir -p work
t=$(mktemp -d work/risk.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet
done
show_range 0x42061d0 0x42061e0
show_range 0x3ce5d0e 0x3ce5d25
show_range 0x3ce5e41 0x3ce5f9d
show_range 0x4206400 0x42064f5
show_range 0x390ecab 0x390ef5d
cp "$p/../tree-clone-39256a0/compare.py" "$t/clone_model.py"
sed '/^for j in range(12):/,$d; /sys.path.insert/d' "$p/../tree-cascade-34f7630/cascade.py" > "$t/cascade.py"
sed '/^data,expected=/,$d' "$p/../physical-merge-42064cc/compare.py" >"$t/physical.py"
sed -i "s|^base=.*|base=Path('$p/..')|" "$t/physical.py"
export PYTHONPATH="$t:$p/../tree-root-3708ee4:$p/../tree-consume-390eca0"
sed -i 's/source,h,count):/source,h,count,image):/; /^    image=None$/d' "$t/physical.py"
sed '/^print(/,$d' "$p/../occupied-merge-42061e0/count.py" >"$t/counts.py"
cp "$s"/src/{tree,merge,book,ring,ring_merge,physical}.rs "$t"
echo 'pub mod tree;pub mod merge;pub mod book;pub mod ring;mod ring_merge;pub mod physical;' >"$t/lib.rs"
sha256sum "$p"/{probe.rs,replay.sh,../source-releases-3530082/probe.rs}
show_range 0x3cd25c0 0x3cd2700
show_range 0x3db0ea0 0x3db10b8
show_range 0x420610d 0x4206230
build() {
    rustc --edition 2024 "$@" --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$@" "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/probe"
}
for flag in '' '-O'; do
    build $flag
    python3 -B "$p/compare.py" "$t/probe"
    rustc --edition 2024 $flag "$p/../source-releases-3530082/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/source"
    "$t/source"
done
for edit in 's/TreeOwner::Destination, node/TreeOwner::Snapshot, node/' 's/TreeOwner::Snapshot, node, size/TreeOwner::Snapshot, node, 808/' 's/length < 32/length <= 32/g' 's/!source.is_empty()/source.is_empty()/'; do
    sed "$edit" "$s/src/physical.rs" >"$t/physical.rs"
    build
    if python3 -B "$p/compare.py" "$t/probe" 2>"$t/error";then exit 1;fi
    echo "Rejected $edit"
    grep '^AssertionError:' "$t/error"
done
