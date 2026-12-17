#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{merge,book,ring,ring_merge}.rs,tests/ring_insert.rs}
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|3cd9410|3cd25c0|4546900|455e9d0|43bc2f0|45729b0|455cb20)\.'
readelf -rW "$b" | grep -E '064df568|064df508|064eabe0|064e6568'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x42064b8 0x42064f5
show_range 0x3cd2700 0x3cd27f9
show_range 0x3cd9410 0x3cd95aa
show_range 0x4546900 0x4546a15
show_range 0x455e9d0 0x455ea6b
show_range 0x43bc2f0 0x43bc354
show_range 0x455cb20 0x455cc3c
show_range 0x45729b0 0x4572c85
mkdir -p work
t=$(mktemp -d work/position.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$s"/src/{merge,book,ring_merge}.rs "$t"
echo 'pub mod merge; pub mod ring; pub mod book; mod ring_merge;' > "$t/lib.rs"
function generate_cases() {
    rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
    "$t/check" > "$t/cases"
}
cp "$s/src/ring.rs" "$t"
generate_cases
python3 "$p/check.py" < "$t/cases"
for mutation in 's/index <= self.len/index < self.len/' 's/high <= self.head/high < self.head/'; do
    sed "$mutation" "$s/src/ring.rs" > "$t/ring.rs"
    generate_cases
    if python3 "$p/check.py" <"$t/cases" 2>"$t/err"; then exit 1; fi
    echo "Expected rejection $mutation"
    grep '^AssertionError:' "$t/err"
done
