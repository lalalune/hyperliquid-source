set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
t=$(mktemp -d work/valuation.XXXXXX)
trap 'rm -r "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
for prior in margin-rows vault-reserve; do
 bash "$q/../$prior/replay.sh" >"$t/$prior"
 diff -u "$q/../$prior/offline.log" "$t/$prior"
 echo "$prior replay agreed"
 grep -E '^(rustc |cargo |GNU objdump |4096 | 44a949d:| 3bebd0d:| 3beba23:)' "$t/$prior"
done
sha256sum src/evm/src/address_reads/vault_valuation.rs src/evm/tests/vault_valuation.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44a9430|4716be0|3ee6740|5c87d50|44db370|44e9f40)\.' | awk '{print} END{exit NR!=6}'
readelf -rW "$f" | grep -E '^0+(64df9f0 .*5c87d50|648c4b8 .*44db370|64fda80 .*44e9f40|64e6d20 .*3beb980)' | awk '{print} END{exit NR!=4}'
for range in 44a9430:44a94ad 44a9691:44a971f 4716be0:4716cb6 3ee6740:3ee687c 5c87d50:5c87f6c 44db370:44db3fa 44e9f40:44e9f8d; do
 objdump -dw -Mintel --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for profile in dev release; do
 echo "$profile"
 cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_valuation | sed '/^$/d;s/; finished in .*//'
done
