#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{merge,ring}.rs,tests/ring.rs}
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|45802d0)\.'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x4205f50 0x42060f7
show_range 0x42062c6 0x42063f7
show_range 0x45802d0 0x45807d2
mkdir -p work
t=$(mktemp -d work/position.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$s"/src/merge.rs "$t"
echo 'pub mod merge; pub mod ring;' > "$t/lib.rs"
function compare_ring() {
    rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
    "$t/check" | python3 "$p/check.py"
}
cp "$s/src/ring.rs" "$t"
compare_ring
sed 's/slots\[..self.len - first/slots[usize::from(self.len > first)..self.len - first + usize::from(self.len > first)/' "$s/src/ring.rs" > "$t/ring.rs"
# Run just the corrupt Rust fixture, without feeding truncated data to Python.
rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
rustc --edition 2024 "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
if "$t/check" > /dev/null 2>"$t/error"; then exit 1; fi
grep 'assertion failed' "$t/error"
