set -euo pipefail
p=$(dirname "$0")
bash "$p/../producer-retention/check.sh"
bash "$p/../../RE-017-node115-digest-vote-admission/recheck-rows/check.sh"
python3 -B "$p/verify.py"
