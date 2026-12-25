set -euo pipefail
q=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/reserve.XXXXXX)
trap 'rm -r "$tmp"' EXIT
for name in vault-account vault-quote; do
    bash "$q/../$name/replay.sh" >"$tmp/$name"
    sed '/  src\/evm\/src\/address_reads\/vault_account.rs$/d' "$q/../$name/offline.log" >"$tmp/old"
    sed '/  src\/evm\/src\/address_reads\/vault_account.rs$/d' "$tmp/$name" | diff -u "$tmp/old" -
    grep -E 'agreed|assertion|vault_account.rs$|^rustc |^cargo |^GNU objdump|^Python |^artifacts/node|^00.*pc=0+(3694920|44a9430)|^ 44a9(5bf|5e0|615|653|65a|65d|671|67d|680|682|684|687|68c|691|693|69b)|^ 3694(95f|988|9c9|9ff|a09|a3b|a88|af9|b17)' "$tmp/$name"
done
sha256sum src/evm/src/address_reads/vault_reserve.rs src/evm/tests/vault_reserve.rs
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_reserve | sed '/^$/d;s/; finished in .*//'
done
