#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
c=src/node115-position-transition
echo 'RE-007 #3916 Linux x86-64 node #115 two-pass position union'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
sha256sum "$b" "$c"/{Cargo.lock,src/{merge,book,collection}.rs,tests/collection.rs}
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|3ce5cf0|3cd9410|3cd25c0|455cb20|4546900)\.'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x4205f50 0x4206573
show_range 0x3ce5d25 0x3ce5e41
show_range 0x455cb20 0x455cc3c
show_range 0x3cd2700 0x3cd2737
show_range 0x3cd27c3 0x3cd27f9
show_range 0x3cd293c 0x3cd2958
show_range 0x3cd9410 0x3cd945c
show_range 0x3cd9528 0x3cd9591
show_range 0x4546900 0x45469fc
python3 "$p/transfer.py"
mkdir -p work
t=$(mktemp -d work/union.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$c"/src/{merge,book}.rs "$t"
echo 'pub mod merge; pub mod book; pub mod collection;' > "$t/lib.rs"
for change in 's/rows.remove(&key)/rows.get(\&key).copied()/;s/mut incoming: Self/incoming: Self/' 's/row.size != 0/row.size >= 0/'; do
    echo "Expected rejection $change"
    sed "$change" "$c/src/collection.rs" > "$t/collection.rs"
    rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 --test "$c/tests/collection.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
    if "$t/check" --test-threads=1 >"$t/result"; then exit 1; fi
    grep 'FAILED' "$t/result"
done
