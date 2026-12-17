set -euo pipefail
d=$(dirname "$0")
rustc +1.95.0 -V
python3 -V
sha256sum artifacts/node/115/hl-node
python3 -B "$d/replay.py" | diff - "$d/result.log"
