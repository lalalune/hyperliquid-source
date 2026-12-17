set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")/inline-walk
bash "$p/build.sh" "$1" | diff - "$p/results.txt"
sha256sum "$p"/{compare.py,results.txt} "$q/check.py"
python3 "$q/check.py" "$1"
