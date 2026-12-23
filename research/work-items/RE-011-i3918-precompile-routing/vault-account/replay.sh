set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
s=src/evm/src/address_reads
d=$(mktemp -d work/amount.XXXXXX)
trap 'rm -r "$d"' EXIT
rustc -V
cargo -V
python3 -V
objdump --version | sed -n '1p'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
sha256sum src/evm/Cargo.lock "$s"/vault_{account,amount}.rs src/evm/tests/vault_account.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44ab020|44a9430|3694920|45584b0|455b7b0|369a210|3beb980|4716be0|4716cc0)\.' | awk '{print} END{exit NR!=9}'
readelf -rW "$f" | grep -E '^0+(64e6498 .*369a210|64e6d20 .*3beb980|64e4ea8 .*4524e40)' | awk '{print} END{exit NR!=3}'
for pair in '44ab155 44ab169' '44ab347 44ab368' '44a9430 44a97af' '45584b0 45585d1' '455b7b0 455b8cc'; do
    objdump -dw -Mintel --start-address=0x${pair% *} --stop-address=0x${pair#* } "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
objdump -s --start-address=0x459348 --stop-address=0x459350 "$f" | grep '^ 459348' | sed 's/ *$//'
python3 "$q/vectors.py" >"$d/vectors"
sha256sum <"$d/vectors"
for m in vault_{index,rows,user_index,duration,clock,lockup,account}; do
    printf '#[path="../../%s/%s.rs"] mod %s;\n' "$s" "$m" "$m" >>"$d/check.rs"
done
cat "$q/probe.rs" >>"$d/check.rs"
for opt in 0 3; do
    rustc --edition=2021 -A dead_code -C opt-level=$opt "$d/check.rs" -o "$d/check"
    "$d/check" <"$d/vectors"
    if sed '1s/ -9223372036854775808$/ -9223372036854775807/' "$d/vectors" | "$d/check" >"$d/out" 2>&1; then exit 1; fi
    grep 'assertion .* failed' "$d/out"
done
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_account --test vault_amount --test vault_lockup --test vault_clock --test vault_duration --test vault_user_index --test vault_output --test vault_rows --test vault_index | sed '/^$/d;s/; finished in .*//'
done
