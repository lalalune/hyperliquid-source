set -euo pipefail
p=research/work-items/RE-005-node115-action-named-wire
d=$p/governance-dispatch
sha256sum artifacts/node/115/hl-node src/action-wire/src/{variants,eip712}.rs tools/re015_signed_action_rmp_115.py
python3 -B "$d/dispatch.py" | diff - "$d/target.log"
bash "$p/gov-vote-inner/test.sh"
