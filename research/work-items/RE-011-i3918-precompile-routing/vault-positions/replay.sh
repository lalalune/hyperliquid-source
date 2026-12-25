set -euo pipefail
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V; cargo -V; objdump --version | head -1
sha256sum src/evm/Cargo.lock src/evm/src/address_reads/vault_lending.rs src/evm/tests/vault_positions.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44a9430|3694920|455b7b0)\.' | awk '{print} END{exit NR!=3}'
readelf -rW "$f" | grep -E '^0+64e6498 .*369a210'
objdump -s --start-address=0x459348 --stop-address=0x459350 "$f" | grep '459348 00000000 00000000' | sed 's/ *$//'
for range in 44a94eb:44a94f5 44a95bf:44a9698 455b7b0:455b8cc 3694a22:3694b1c; do
 objdump -dw -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for profile in dev release; do
 echo "$profile"
 cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_lending --test vault_positions --test vault_reserve --test vault_spot | sed '/^$/d;s/; finished in .*//'
done
