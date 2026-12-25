set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V
cargo -V
python3 -V
objdump --version | head -1
readelf -wf "$f" | grep -E ' FDE .*pc=0+(38e06a0|44acdc0|44ab020|4553090|46de430)\.'
readelf -rW "$f" | grep -E '^0+(646e558|64e6e90|64e5070|64dfb50) '
python3 "$q/edges.py"
objdump -d -Mintel -w --start-address=0x38e06a0 --stop-address=0x38e0e80 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
for mode in debug release; do
    args=(--offline --locked --manifest-path src/evm/Cargo.toml)
    if [[ $mode == release ]]; then args+=(--release); fi
    echo "$mode"
    cargo test -q "${args[@]}" --test vault_output --test address_admission -- --test-threads=1 | sed -e '/^$/d' -e 's/; finished in .*//'
done
