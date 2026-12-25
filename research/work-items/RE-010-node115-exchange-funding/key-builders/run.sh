set -euo pipefail
p=$(dirname "$0")
q=$p/../long-key-sort
bash "$q/run.sh" "$1" | cmp "$q/offline.log" -
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
sha256sum "$q"/{compare.py,offline.log,build.sh} "$p/place.py"
python3 -B "$p/place.py" "$1"
