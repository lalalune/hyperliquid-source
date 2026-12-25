set -euo pipefail
p=$(dirname "$0")/..
python3 -B "$p/frontend-root-occurrences/trace.py" | diff - "$p/frontend-root-occurrences/target.log"
python3 -B "$p/root-chain/pending-unknown/check.py" | diff - "$p/root-chain/runtime-long-miss/target.log"
sha256sum artifacts/node/115/hl-node "$p/frontend-root-occurrences/target.log" "$p/root-chain/runtime-long-miss/target.log"
