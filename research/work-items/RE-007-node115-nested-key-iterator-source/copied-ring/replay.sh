set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")
bash "$p/inline-walk/build.sh" "$1" | diff - "$p/inline-walk/results.txt"
sha256sum "$q/check.py" "$p/collector-growth/check.py" "$p/inline-walk/results.txt"
python3 -B "$q/check.py" "$1"
