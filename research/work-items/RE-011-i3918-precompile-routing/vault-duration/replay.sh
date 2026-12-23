set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
rustc -V
cargo -V
python3 -V
objdump --version | sed -n '1p'
sha256sum "$f" src/evm/Cargo.lock
readelf -wf "$f" | grep -E ' FDE .*pc=0+(44acdc0|15ed960|63efe40)\.'
readelf -rW "$f" | grep -E '^0+(64e1890 .*63efe40|64e0f70 .*15ed960)'
objdump -dw -Mintel --start-address=0x44acf02 --stop-address=0x44acf34 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
objdump -dw -Mintel --start-address=0x63efe40 --stop-address=0x63efeb1 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
objdump -s --start-address=0x450e60 --stop-address=0x450e70 "$f" | grep "^ 450e60"
objdump -s --start-address=0x4559c0 --stop-address=0x4559d0 "$f" | grep "^ 4559c0"
python3 "$q/compare.py"
objdump -dw -Mintel --start-address=0x15ed960 --stop-address=0x15edb81 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
for profile in dev release; do
    echo "$profile"
    cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --profile "$profile" --test vault_duration | sed '/^$/d;s/; finished in .*//'
done
