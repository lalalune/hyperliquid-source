set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$f" src/evm/Cargo.lock src/evm/{src/address_reads,tests}/vault_clock.rs
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44acdc0|162a9a0)\.'
readelf -rW "$f" | grep -E '^0+(64df520 .*1681da0|64df848 .*1681e40|64e0f78 .*162a9a0)' | awk '{print} END{exit NR!=3}'
for pair in '44acf1e 44acf7b' '162a9a0 162ab02'; do
    objdump -dw -Mintel --start-address=0x${pair% *} --stop-address=0x${pair#* } "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
done
python3 "$q/compare.py"
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_clock | sed '/^$/d;s/; finished in .*//'
done
