set -euo pipefail
p=$(dirname "$0")
q=research/work-items/RE-010-node115-exchange-funding/long-key-sort
bash "$q/run.sh" "$1" | cmp "$q/offline.log" -
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
sha256sum "$q"/{compare.py,offline.log,build.sh}
python3 -B "$p/resolve.py" "$1"
