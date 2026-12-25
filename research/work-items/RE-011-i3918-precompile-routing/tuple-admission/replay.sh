set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V
cargo -V
objdump --version | head -1
map=$(mktemp)
trap 'rm -f "$map"' EXIT
python3 "$q/../dispatcher-placement/check.py" >"$map"
diff -u "$q/../dispatcher-placement/offline.log" "$map"
grep -E '^080[2f] ' "$map"
readelf -wf "$f" | grep -E ' FDE .*pc=0+3898(ab0|cd0)\.'
for range in 38e06a0:38e09ab 38e0b09:38e0b60 38e0e9b:38e0f28 38e2e10:38e30dd 38e330c:38e3363 38e33f6:38e3475 3898ab0:3898b6a 3898cd0:3898d8a; do
    objdump -d -Mintel -w --start-address=0x"${range%:*}" --stop-address=0x"${range#*:}" "$f" |
      cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
for addr in 79fb90 79fda0 454f90; do
    objdump -s --start-address=0x"$addr" --stop-address=$((16#$addr + 32)) "$f" | sed 's/ *$//'
done
args=(--offline --locked --manifest-path src/evm/Cargo.toml)
for mode in debug release; do
    echo "$mode"
    if [[ $mode == release ]]; then args+=(--release); fi
    cargo test -q "${args[@]}" --test address_admission inline_tuple -- --nocapture | sed 's/; finished in .*//'
    cargo test -q "${args[@]}" | sed -n '/test result:/s/; finished in .*//p'
done
