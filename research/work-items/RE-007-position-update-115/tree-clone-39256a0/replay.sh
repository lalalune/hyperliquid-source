#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree,ring,ring_merge,merge,book,physical}.rs} "$p"/{compare.py,../tree-consume-390eca0/check_cursor.py,../physical-merge-42064cc/compare.py,probe.rs,../tree-cascade-34f7630/cascade.py,../tree-bulk-3577680/check.py,../tree-root-3708ee4/check.py,../tree-search-3cd2883/trace.py}
rustc -V; cargo -V; objdump -v|head -1; python3 -V
python3 -c 'import capstone;print(capstone.__version__)'
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(390eca0|39256a0|4205f50|3cd9410|34f7150|3708e80|35255d0|3577680|388e7c0|3cd25c0)\.'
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
show_range 0x39256a0 0x3925afa
show_range 0x4205f50 0x4206018
sed '/^for j in range(12):/,$d; /sys.path.insert/d' "$p/../tree-cascade-34f7630/cascade.py" > "$t/cascade.py"
sed '/^data,expected=/,$d' "$p/../physical-merge-42064cc/compare.py" >"$t/physical.py"
sed -i "s|^base=.*|base=Path('$p/..')|" "$t/physical.py"
export PYTHONPATH="$t:$p/../tree-root-3708ee4:$p/../tree-consume-390eca0"
cp "$s/src/tree.rs" "$t/"
echo 'pub mod tree;' >"$t/lib.rs"
build() {
    rustc --edition 2024 "$@" --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$@" "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
}
for flag in '' '-O'; do
    build $flag
    python3 -B "$p/compare.py" "$t/check"
done
for change in 's/let mut total = n;/let mut total = n + 1;/' 's/link_child(out, node, edge, right)/link_child(out, node, 0, right)/' 's/(0, 64), (KEYS, 8)/(0, 48), (KEYS, 8)/'; do
    sed "$change" "$s/src/tree.rs" >"$t/tree.rs"
    build
    if python3 -B "$p/compare.py" "$t/check" 2>"$t/error"; then exit 1; fi
    echo "Expected rejection $change"
    grep '^AssertionError:' "$t/error"
done
