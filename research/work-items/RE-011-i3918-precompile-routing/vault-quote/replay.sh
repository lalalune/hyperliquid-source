set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
s=src/evm/src/address_reads
mkdir -p work
d=$(mktemp -d work/quote.XXXXXX)
trap 'rm -r "$d"' EXIT
rustc -V
cargo -V
python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
objdump --version | sed -n '1p'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
sha256sum src/evm/Cargo.lock "$s/vault_quote.rs" src/evm/tests/vault_quote.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44a9430|3694920|63efec0)\.' | awk '{print} END{exit NR!=3}'
readelf -rW "$f" | grep -E '^0+64dfaf8 .*63efec0'
for pair in '44a9678 44a969b' '3694920 3694ba9' '63efec0 63eff7e'; do
    objdump -dw -Mintel --start-address=0x${pair% *} --stop-address=0x${pair#* } "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
python3 "$q/vectors.py" >"$d/vectors"
sha256sum <"$d/vectors"
echo '#[path="../../src/evm/src/address_reads/vault_quote.rs"] mod vault_quote;' >"$d/check.rs"
cat "$q/probe.rs" >>"$d/check.rs"
for opt in 0 3; do
    rustc --edition=2021 -C opt-level=$opt "$d/check.rs" -o "$d/check"
    "$d/check" <"$d/vectors"
    if sed '1s/ 0$/ 1/' "$d/vectors" | "$d/check" >"$d/out" 2>&1; then exit 1; fi
    grep 'assertion .* failed' "$d/out"
done
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_account --test vault_amount --test vault_quote | sed '/^$/d;s/; finished in .*//'
done
