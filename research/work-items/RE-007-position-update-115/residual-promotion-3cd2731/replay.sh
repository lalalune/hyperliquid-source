#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,merge,book,ring,ring_merge}.rs,tests/residual.rs}
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|3cd9410|3cd25c0|388e7c0|3577680|3708e80)\.'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x42062c6 0x42064f5
show_range 0x3cd2700 0x3cd29a3
show_range 0x3cd9410 0x3cd95aa
show_range 0x388e7c0 0x388e968
show_range 0x3708e80 0x3708fbb
mkdir -p work
t=$(mktemp -d work/position.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$s"/src/{merge,book,ring_merge}.rs "$t"
echo 'pub mod merge; pub mod ring; pub mod book; mod ring_merge; pub use ring_merge::CombinedRows;' > "$t/lib.rs"
function generate_cases() {
    rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
    "$t/check" > "$t/cases"
}
cp "$s/src/ring.rs" "$t"
generate_cases
python3 "$p/check.py" < "$t/cases"
sed 's/self.len >= 64/self.len >= 63/' "$s/src/ring.rs" >"$t/ring.rs"
generate_cases
if python3 "$p/check.py" <"$t/cases" 2>"$t/err"; then exit 1; fi
echo 'Expected rejection: premature promotion'
grep '^AssertionError:' "$t/err"
cp "$s/src/ring.rs" "$t"
sed 's/entry.row.size != 0/entry.row.size > 0/' "$s/src/ring_merge.rs" >"$t/ring_merge.rs"
generate_cases
if python3 "$p/check.py" <"$t/cases" 2>"$t/err"; then exit 1; fi
echo 'Expected rejection: count positive sizes only'
grep '^AssertionError:' "$t/err"
