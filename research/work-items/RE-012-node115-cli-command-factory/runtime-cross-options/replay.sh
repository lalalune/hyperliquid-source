set -eo pipefail
p=$(dirname "$(dirname "$0")")
bash "$p/runtime-root-occurrences/replay.sh" | diff - "$p/runtime-root-occurrences/static.log"
python3 -B "$p/frontend-cross-options/trace.py" | diff - "$p/frontend-cross-options/target.log"
sha256sum artifacts/node/115/hl-node "$p/frontend-cross-options/target.log" "$p/runtime-root-occurrences/static.log"
