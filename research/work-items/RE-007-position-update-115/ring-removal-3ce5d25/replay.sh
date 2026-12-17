#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{merge,book,ring,ring_merge}.rs,tests/ring_merge.rs}
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|3ce5cf0|45729b0|455cb20)\.'
readelf -rW "$b" | grep '064df568.*memmove'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x4206190 0x4206276
show_range 0x3ce5cf0 0x3ce5fb4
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
sed 's/index <= after/index < after/' "$s/src/ring.rs" > "$t/ring.rs"
generate_cases
if python3 "$p/check.py" <"$t/cases" 2>"$t/err"; then exit 1; fi
echo 'Expected rejection: shift suffix on tie'
grep '^AssertionError:' "$t/err"
cp "$s/src/ring.rs" "$t"
generate_cases
sed '/^hits=total/i code[0x455cc04]=(0x455cc08,"cmovae",code[0x455cc04][2])' "$p/check.py" > "$t/bad.py"
if python3 "$t/bad.py" <"$t/cases" 2>"$t/err"; then exit 1; fi
echo 'Expected rejection: unsigned greater-or-equal at search midpoint'
grep '^AssertionError:' "$t/err"
