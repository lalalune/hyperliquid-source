set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
rustc -V
cargo -V
objdump -dw -Mintel --start-address=0x44aceab --stop-address=0x44acee3 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
python3 -V
objdump --version | sed -n '1p'
sha256sum "$f" src/evm/Cargo.lock
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44acdc0|45578e0)\.'
readelf -rW "$f" | grep -E '^0+64dfb50 .*memcmp@'
objdump -dw -Mintel --start-address=0x44aceab --stop-address=0x44acee3 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
python3 "$q/compare.py"
objdump -dw -Mintel --start-address=0x45578e0 --stop-address=0x4557acc "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_user_index | sed '/^$/d;s/; finished in .*//'
done
