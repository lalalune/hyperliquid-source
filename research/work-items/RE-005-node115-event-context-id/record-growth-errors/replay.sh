set -eu
p=research/work-items/RE-005-node115-event-context-id
mkdir -p "$1"
bash "$p/record-growth/replay.sh" "$1" > "$1.growth"
cmp "$1.growth" "$p/record-growth/offline.log"
sha256sum artifacts/node/115/hl-node "$p/record-growth/offline.log"
rustc -V
PYTHONPATH="$p/record-token-failure" python3 -B "$p/record-growth-errors/check.py" "$1/linked"
