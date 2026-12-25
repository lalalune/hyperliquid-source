#!/bin/bash
set -eu
export LC_ALL=C
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$b" | grep -E 'FDE .*pc=00000000044(ae320|ae810|e1250|e0b60)'
readelf -Wr "$b" | grep -E '^000000000(64e7bb0|64df508) '
objdump -dwMintel --start-address=0x44ae320 --stop-address=0x44ae805 "$b" |
sed -nE '/^ 44ae334:|^ 44ae3a7:|^ 44ae58e:/p; /^ 44ae596:/,/^ 44ae659:/p; /^ 44ae679:/,/^ 44ae7e2:/p' | sed -E 's/ <.*//;s/[[:space:]]+$//'
v=src/vaults
t=create_return_115
sha256sum "$v"/{Cargo.lock,src/{lifecycle,deposit}.rs,tests/$t.rs,tests/vault_new_115.tsv}
cargo test --offline --locked --manifest-path "$v/Cargo.toml" --test "$t" -- --nocapture --test-threads=1
mkdir -p work
tmp=$(mktemp -d work/create-return.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/vaults"
cp -r "$v"/{src,tests,Cargo.toml,Cargo.lock} "$tmp/vaults/"
for dep in src/node115-{event-context-id,vault-*}; do ln -s "$PWD/$dep" "$tmp/"; done
sed -i 's/16\.\.128/16..18/g' "$tmp/vaults/src/lifecycle.rs"
if cargo test --offline --locked --manifest-path "$tmp/vaults/Cargo.toml" --test "$t" >"$tmp/control" 2>&1; then exit 1; fi
grep '^    rejection_forwards' "$tmp/control"
grep 'test result: FAILED' "$tmp/control"
