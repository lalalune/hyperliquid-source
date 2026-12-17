set -eo pipefail
d=$(dirname "$0")
p=$(dirname "$d")
bash "$p/collector-growth/replay.sh" | diff - "$p/collector-growth/results.txt"
python3 -V
sha256sum "$p/collector-growth/check.py" tools/re007_oracle_sum_115.py
python3 -B "$d/trace.py"
