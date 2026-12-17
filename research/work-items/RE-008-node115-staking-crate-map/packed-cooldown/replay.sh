#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E "pc=0+(3c3c260|3c3d480|3d66200|15ed960|162a9a0|16290d0)\.\."
readelf -rW "$elf" | grep -E "^0+(64e7e88|64e0f70|64e0f78|64e0aa0) "
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3d66200 3d6631e
dump 3c3ce45 3c3ce53
dump 3c3eb71 3c3eb77
dump 3c3ebe4 3c3ebea
d=$(dirname "$0")
tmp=$(mktemp -d work/packed.XXXXXX)
src=src/node115-staking/src/validator_lifecycle.rs
sed -n '/^fn profile_duration/,/^}/p' "$src" | sed '1i use std::time::Duration;' | sed 's/^fn /pub fn /' > "$tmp/duration.rs"
cp "$d/deadline.rs" "$tmp/"
cp -r src/node115-base/vendor/chrono-0.4.38/src "$tmp/chrono"
cd "$tmp"
sha256sum deadline.rs duration.rs chrono/naive/{datetime,date}/mod.rs
rustc --edition=2024 -O --crate-type rlib duration.rs
rustc --edition=2021 --crate-name num_traits --crate-type rlib -O --cfg 'feature="std"' ../../src/node-runtime/vendor/num-traits-0.2.19/src/lib.rs
build_chrono() {
    rustc --edition=2021 --crate-name chrono --crate-type rlib -O -C overflow-checks=yes --extern num_traits=libnum_traits.rlib chrono/lib.rs
}
compile() {
    rustc --edition=2024 -O -L . --extern duration=libduration.rlib --extern chrono=libchrono.rlib deadline.rs "$@"
}
build_chrono
compile --crate-type lib --emit=obj -o baseline.o
readelf -sW baseline.o | grep 'FUNC.*deadline$'
readelf -rW baseline.o | grep checked_add_signed
sed -i '/pub const fn checked_add_signed/i\    #[inline(always)]' chrono/naive/{datetime,date}/mod.rs
sha256sum chrono/naive/{datetime,date}/mod.rs
for build in one two; do
    build_chrono
    compile --crate-type lib --emit=obj -o "$build.o"
done
cmp one.o two.o
sha256sum one.o two.o
readelf -sW one.o | grep 'FUNC.*deadline$'
readelf -rW one.o
objdump -drw -Mintel one.o | sed 's/[[:space:]]*$//'
objcopy -O binary -j .text.deadline one.o body
objcopy -O binary -j '.rodata.*' one.o data
compile --test -o tests
./tests | sed '/^$/d'
cd ../..
python3 "$d/compare.py" "$tmp" "$elf"
cmp "$tmp/candidate.json" "$d/candidate.json"
