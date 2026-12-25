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
sha256sum src/evm/Cargo.lock "$s"/vault_{lockup,amount,user_index}.rs src/evm/tests/vault_amount.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44ab020|44a9430|38e06a0|4524e40|45578e0)\.' | awk '{print} END{exit NR!=5}'
readelf -rW "$f" | grep -E '^0+(64e5070 .*44ab020|64e4ea8 .*4524e40|64df830 .*1680c10|64dfb50 .*memcmp)' | awk '{print} END{exit NR!=4}'
for pair in '38e0bf8 38e0c2f' '44ab020 44ab49b'; do
    objdump -dw -Mintel --start-address=0x${pair% *} --stop-address=0x${pair#* } "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for a in 459808 459360 458e50; do
    objdump -s --start-address=0x$a --stop-address=$((0x$a+8)) "$f" | grep "^ $a" | sed 's/ *$//'
done
python3 "$q/vectors.py" >"$d/vectors"
sha256sum <"$d/vectors"
for m in vault_{index,rows,user_index,duration,clock,lockup,amount}; do
    printf '#[path="../../%s/%s.rs"] mod %s;\n' "$s" "$m" "$m" >>"$d/check.rs"
done
cat "$q/probe.rs" >>"$d/check.rs"
for opt in 0 3; do
    rustc --edition=2021 -A dead_code -C opt-level=$opt "$d/check.rs" -o "$d/check"
    "$d/check" <"$d/vectors"
    if sed '1s/ 0$/ 1/' "$d/vectors" | "$d/check" >"$d/out" 2>&1; then exit 1; fi
    grep 'assertion .* failed' "$d/out"
done
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_amount --test vault_lockup --test vault_clock --test vault_duration --test vault_user_index --test vault_output --test vault_rows --test vault_index | sed '/^$/d;s/; finished in .*//'
done
