set -euo pipefail
q=$(dirname "$0")
node=artifacts/node/115/hl-node
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
objdump -wd -Mintel --start-address=0x5cead40 --stop-address=0x5ceae75 "$node"
rustc +1.95.0 --edition=2021 -O "$q/model.rs" -o "$tmp/model"
"$tmp/model" > "$tmp/expected"
cut -d' ' -f1-5 "$tmp/expected" | python3 -B "$q/trace.py" | tee "$tmp/raw"
sed -n '/^[0-9][0-9]* /p' "$tmp/raw" | diff -u "$tmp/expected" -
echo "matched $(wc -l < "$tmp/expected") rows"
