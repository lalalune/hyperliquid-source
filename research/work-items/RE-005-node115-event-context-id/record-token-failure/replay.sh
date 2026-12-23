set -eu
d=research/work-items/RE-005-node115-event-context-id
w=$1
rustc -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node
bash "$d/record-callers/build.sh" "$w"
python3 "$d/record-callers/check.py" "$w" > "$w/callers"
cmp "$d/record-callers/raw.log" "$w/callers"
python3 "$d/record-token-failure/edges.py" "$w/linked"
