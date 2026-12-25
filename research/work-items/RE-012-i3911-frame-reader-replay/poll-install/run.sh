set -euo pipefail
q=$(dirname "$0")
node=artifacts/node/115/hl-node
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for span in 5ce94c0:5ce95b7 5cf2d30:5cf2fef 5cf1d70:5cf1df8 5ce91b0:5ce9212; do
    objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$node"
done
rustc +1.95.0 --edition=2021 -O "$q/model.rs" -o "$tmp/model"
"$tmp/model" > "$tmp/expected"
python3 -B "$q/poll.py" | tee "$tmp/raw"
grep -E '^(rpc|listener) ' "$tmp/raw" | diff -u "$tmp/expected" -
echo "matched $(wc -l < "$tmp/expected") events"
