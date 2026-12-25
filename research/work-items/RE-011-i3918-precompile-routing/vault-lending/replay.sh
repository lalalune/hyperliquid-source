set -euo pipefail
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V; cargo -V; objdump --version | head -1
sha256sum src/evm/Cargo.lock src/evm/src/address_reads/vault_lending.rs src/evm/tests/vault_lending.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44a9430|369a210|4555250|36ccbc0|3714110)\.' | awk '{print} END{exit NR!=5}'
readelf -rW "$f" | grep -E '^0+(64df9f0 .*5c87d50|64e6498 .*369a210|6468d08 .*36ccbc0|64fb8b0 .*3714110|64dfb50 .*memcmp)' | awk '{print} END{exit NR!=5}'
for range in 44a95bf:44a9698 369a210:369a3c2 4555250:455544d 36ccbc0:36ccc20 3714110:3714141; do
 objdump -dw -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for profile in dev release; do
 echo "$profile"
 cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_lending --test vault_spot --test vault_reserve | sed '/^$/d;s/; finished in .*//'
done
