set -eo pipefail
d=$(dirname "$0")
p=$(dirname "$d")/filtered-vector
bash "$p/replay.sh" "$1" | diff - "$p/results.txt"
head -9 "$p/results.txt"
sha256sum tools/fde_extents.py
python3 "$d/check.py" "$1"/release/deps/filter_collect-*.filter_collect.*rcgu.o
