set -euo pipefail
p=$(dirname "$0")
for gate in stake count; do
    python3 -B "$p/../../RE-017-node115-digest-producer-$gate-gate/verify.py"
done
python3 -B "$p/verify.py"
bash "$p/../selection-snapshot/check.sh"
python3 -B "$p/../flat-voter-search/verify.py"
