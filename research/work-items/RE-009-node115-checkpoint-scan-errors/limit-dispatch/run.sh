set -euo pipefail
h=$(dirname "$0")
w=$1
mkdir -p "$w"
bash "$h/../exact-mode/run.sh" "$w" > "$w/selector.log"
cmp "$h/../exact-mode/offline.log" "$w/selector.log"
rustc +1.95.0 -Vv
d=$w/deps/release/deps
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -L dependency="$d" \
    --extern node115_db="$(ls "$d"/libnode115_db-*.rlib)" \
    --extern node115_checkpoint_discovery="$(ls "$d"/libnode115_checkpoint_discovery-*.rlib)" \
    "$h/cases.rs" --out-dir "$w"
python3 -B "$h/check_limit.py" "$@"
