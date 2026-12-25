set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$f" | grep -E ' FDE .*pc=0+(3beb980|4716be0|46de430|38e2e10)\.'
readelf -rW "$f" | grep -E '^0+(646e6f8|64e6d20) '
python3 "$q/edges.py" "$f"
for range in 38e30b1:38e32d7 38e3363:38e33db 38e3475:38e34c1 4716be0:4716cb6; do
    objdump -d -Mintel -w --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" |
      cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
args=(--offline --locked --manifest-path src/evm/Cargo.toml)
for mode in debug release; do
    echo "$mode"
    if [[ $mode == release ]]; then args+=(--release); fi
    cargo test -q "${args[@]}" --test margin_summary -- --nocapture --test-threads=1 | sed 's/; finished in .*//'
    cargo test -q "${args[@]}" | sed -n '/test result:/s/; finished in .*//p'
done
