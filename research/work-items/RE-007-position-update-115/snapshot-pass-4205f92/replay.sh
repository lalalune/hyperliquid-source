#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree,ring,ring_merge,merge,book,physical}.rs,tests/physical.rs} "$p"/{compare.py,instrument.sed,../tree-clone-39256a0/compare.py,../tree-source-4206408/compare.py,../tree-consume-390eca0/check_cursor.py,../occupied-merge-42061e0/count.py,../physical-merge-42064cc/compare.py,../tree-source-4206408/probe.rs,../tree-cascade-34f7630/cascade.py,../tree-bulk-3577680/check.py,../tree-root-3708ee4/check.py,../tree-search-3cd2883/trace.py}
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
show_range 0x4205f50 0x4206018
show_range 0x4206040 0x420605b
show_range 0x4206100 0x420626f
show_range 0x3cd25df 0x3cd2601
show_range 0x390eca0 0x390ef5d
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
    rustc --edition 2024 "$@" "$p/../tree-source-4206408/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
}
sed -f "$p/instrument.sed" "$s/src/physical.rs" >"$t/physical.rs"
for flag in '' '-O'; do
    build $flag
    python3 -B "$p/compare.py" "$t/check"
done
for change in 's/tree::merge_snapshot(&image)?/image.clone()/' 's/source.remove(entry.key)/source.remove(entry.key.wrapping_add(2))/' 's/length < 32/length < 31/g'; do
    sed "$change" "$s/src/physical.rs" | sed -f "$p/instrument.sed" >"$t/physical.rs"
    build
    if python3 -B "$p/compare.py" "$t/check" 2>"$t/error"; then exit 1; fi
    echo "Expected rejection $change"
    grep '^AssertionError:' "$t/error"
done
