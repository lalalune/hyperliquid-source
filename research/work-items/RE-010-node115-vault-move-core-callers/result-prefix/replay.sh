#!/bin/bash
set -eu
export LC_ALL=C
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep 'FDE .*pc=00000000044ae810'
readelf -Wr "$b" | grep '^00000000064e7bb0 '
objdump -s --start-address=0x4599a0 --stop-address=0x4599a8 "$b" | sed "s/ *$//"
objdump -d -Mintel -w --start-address=0x44ae810 --stop-address=0x44af2e1 "$b" |
sed -nE '/^ 44ae(810|821|863|869|8a7|8ad|8bb|8f5|904|bb1|c[123].|f2.|f3.|f[89a-f].):|^ 44af(0[01].|04b|050|056|12.|13[47]|1[ae].|2ad|2ba):/p'
v=src/vaults
t=deposit_move_core_115
sha256sum "$v"/{Cargo.lock,src/deposit.rs,tests/$t.{rs,tsv}}
awk -F '\t' 'NR>1 {print $16,$17}' "$v/tests/$t.tsv" | sort | uniq -c
cargo test --offline --locked --manifest-path "$v/Cargo.toml" --test "$t"
# Compile a private copy with the rejection gap wrongly cleared.
mkdir -p work
tmp=$(mktemp -d work/move-result.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/vaults"
cp -r "$v"/{src,tests,Cargo.toml,Cargo.lock} "$tmp/vaults/"
for dep in src/node115-{event-context-id,vault-*}; do ln -s "$PWD/$dep" "$tmp/"; done
sed -i '/output\[16\.\.18\].copy_from_slice/i\                output[8..16].fill(0);' "$tmp/vaults/src/deposit.rs"
if cargo test --offline --locked --manifest-path "$tmp/vaults/Cargo.toml" --test "$t" >"$tmp/control" 2>&1; then exit 1; fi
grep -F 'result prefix err_16_mode1_nonleader' "$tmp/control"
grep 'test result: FAILED' "$tmp/control"
