#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree,ring,ring_merge,merge,book,physical}.rs,tests/physical.rs} "$p"/{compare.py,probe.rs,../tree-cascade-34f7630/cascade.py,../tree-bulk-3577680/check.py,../tree-root-3708ee4/check.py,../tree-search-3cd2883/trace.py}
rustc -V; cargo -V; objdump -v|head -1; python3 -V
python3 -c 'import capstone;print(capstone.__version__)'
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(4205f50|3cd9410|34f7150|3708e80|35255d0|3577680|388e7c0|3cd25c0)\.'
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
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
show_range 0x42062fa 0x42064f5
show_range 0x3cd2700 0x3cd295d
show_range 0x3cd9410 0x3cd95aa
show_range 0x3708e80 0x3708f83
# Load the prior packet's instruction handlers without its standalone cases.
sed '/^for j in range(12):/,$d; /sys.path.insert/d' "$p/../tree-cascade-34f7630/cascade.py" > "$t/cascade.py"
export PYTHONPATH="$t:$p/../tree-root-3708ee4"
cp "$s"/src/{tree,merge,book,ring,ring_merge,physical}.rs "$t"
echo 'pub mod tree;pub mod merge;pub mod book;pub mod ring;mod ring_merge;pub mod physical;' >"$t/lib.rs"
build() {
    rustc --edition 2024 "$@" --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$@" "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
}
build
python3 -B "$p/compare.py" "$t/check"
build -O
python3 -B "$p/compare.py" "$t/check"
sed -i 's/pub mod physical;//' "$t/lib.rs"
if build 2>"$t/error"; then exit 1; fi
grep 'no method named .*combine_physical' "$t/error"
echo 'pub mod physical;' >> "$t/lib.rs"
for change in 's/entry.row.size != 0/entry.row.size > 0/' '/if tree.is_none()/,/^            }/s/^            }/                continue;\n            }/'; do
    sed "$change" "$s/src/physical.rs" > "$t/physical.rs"
    build
    if python3 -B "$p/compare.py" "$t/check" 2>"$t/error"; then exit 1; fi
    echo "Expected rejection $change"
    grep '^AssertionError:' "$t/error"
done
