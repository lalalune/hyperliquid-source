#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
readelf -wf "$elf" | grep -E 'pc=0+(3c3d480|3d66200|15ed960|63efe40)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e7e88|64e0f70|64e1890) '
dump 3c3eb57 3c3ec32
dump 3d66200 3d6624d
dump 15ed960 15edb81
dump 63efe40 63efeb1
mkdir -p work
tmp=$(mktemp -d work/fraction.XXXXXX)
sed -n '/^fn profile_duration/,/^}/p' src/node115-staking/src/validator_lifecycle.rs |
    sed '1i use std::time::Duration;\n#[unsafe(no_mangle)]' > "$tmp/candidate.rs"
for build in one two; do
    rustc --edition=2024 --crate-type lib -O --emit=obj -o "$tmp/$build.o" "$tmp/candidate.rs"
done
cmp "$tmp/one.o" "$tmp/two.o"
(
cd "$tmp"
sha256sum candidate.rs one.o two.o
readelf -sW one.o | grep 'FUNC.*profile_duration$'
readelf -rW one.o
objdump -drw -Mintel one.o
objcopy -O binary -j .text.profile_duration one.o body
objcopy -O binary -j .rodata.cst8 one.o data
)
python3 "$(dirname "$0")/compare.py" "$tmp" "$elf"
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml | sed '$ { /^$/d; }'
