set -euo pipefail
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V; cargo -V; objdump --version | head -1
sha256sum src/evm/Cargo.lock src/evm/src/address_reads/vault_spot.rs src/evm/tests/vault_spot.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44a9430|4716cc0|3ee69c0|3c4c590|3d25c00)\.' | awk '{print} END{exit NR!=5}'
readelf -rW "$f" | grep -E '^0+(64df9f0 .*5c87d50|6476b40 .*3c4c590|64fd958 .*3d25c00)' | awk '{print} END{exit NR!=3}'
for range in 44a94ad:44a95bf 44a971f:44a9765 4716cc0:4716d8d 3ee69c0:3ee6aec 3c4c590:3c4c5f6 3d25c00:3d25c32; do
 objdump -dw -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for profile in dev release; do
 echo "$profile"
 cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_spot --test vault_valuation --test vault_account | sed '/^$/d;s/; finished in .*//'
done
