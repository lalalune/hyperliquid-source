set -euo pipefail
p=research/work-items/RE-005-node115-action-named-wire
python3 -B "$p/gov-vote-inner/probe.py" | diff - "$p/gov-vote-inner/target.log"
bash "$p/gov-propose-inner/test.sh"
