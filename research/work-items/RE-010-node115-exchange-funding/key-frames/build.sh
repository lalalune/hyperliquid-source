set -eu
p=$(dirname "$0")
w=${1:?fresh directory}
mkdir -p "$w"
bash "$p/../key-vector/build.sh" "$w/vec"
python3 -B "$p/../key-vector/place.py" "$w/vec" >"$w/vector"
python3 -B "$p/../key-collector/place.py" "$w" >"$w/inline"
