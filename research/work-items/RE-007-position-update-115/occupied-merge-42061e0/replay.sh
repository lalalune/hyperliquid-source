#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
c=src/node115-position-transition
echo 'RE-007 #3916 Linux x86-64 node #115 occupied merge'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
sha256sum "$b" "$c"/{Cargo.lock,src/merge.rs,src/book.rs,tests/book.rs}
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|3ce5cf0|448b9d0|3cd9410)\.'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x4206040 0x4206056
show_range 0x4206190 0x420626f
show_range 0x3ce5d25 0x3ce5d41
show_range 0x3cd9410 0x3cd944d
show_range 0x3cd94b4 0x3cd9528
mkdir -p work
t=$(mktemp -d work/occupied.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
python3 "$p/count.py" > "$t/check.rs"
cp "$c"/src/{merge,book}.rs "$t"
echo 'pub mod merge; pub mod book;' > "$t/lib.rs"
function compile_check() {
    rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
    rustc --edition 2024 "$t/check.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/check"
}
compile_check
"$t/check"
echo "Passed $(grep -c '^(' "$t/check.rs") decoded counter cases"
for replacement in 's/saturating_add/wrapping_add/' 's/count.checked_sub(1)/Some(count.saturating_sub(1))/'; do
    echo "Expected rejection $replacement"
    sed "$replacement" "$c/src/book.rs" > "$t/book.rs"
    compile_check
    if "$t/check" 2>"$t/result"; then exit 1; fi
    grep -E 'assertion|left:|right:' "$t/result"
done
