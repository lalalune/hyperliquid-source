set -euo pipefail
q=$(dirname "$0")
bash "$q/../spot-encoded-pair/replay.sh"
bash "$q/check.sh"
