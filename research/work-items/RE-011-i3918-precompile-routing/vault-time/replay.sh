set -euo pipefail
q=$(dirname "$0")
f=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $f" | sha256sum -c -
rustc -V
python3 -V
objdump --version | head -1
readelf -wf "$f" | grep -E ' FDE .*pc=0+(38e06a0|44acdc0)\.'
readelf -rW "$f" | grep -E '^0+(646e558|64e6e90) '
objdump -d -Mintel -w --start-address=0x38e0c19 --stop-address=0x38e0ce5 "$f" | cut -d'<' -f1 | sed 's/ *$//' | grep -E '^ [0-9a-f]+:'
mkdir -p work
rustc --edition 2021 "$q/check.rs" -o work/vtime
rustc --edition 2021 -O "$q/check.rs" -o work/vtime-opt
python3 "$q/check.py" work/vtime work/vtime-opt
cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --lib vault_time | sed 's/; finished in .*//' | sed '/^$/d'
