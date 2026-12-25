#!/bin/bash
# Run at a checkout root with the local comparison commit and a fresh scratch path.
set -euo pipefail
root=$PWD
packet=$(cd "$(dirname "$0")" && pwd)
commit=9193e3b4d1794cfd4d8673cea9f4e83745ebe3a4
group=research/work-items/RE-009-i3910-storage-checkpoint-group
export GIT_NO_LAZY_FETCH=1 NATIVE="$(realpath "${NATIVE:?RocksDB native build out directory}")"
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
test "$(git rev-parse "$commit:$group/harness")" = a816dd5e91b185426e29a2dde4537a5c7a461e58
mkdir "${1:?fresh scratch directory}"
scratch="$(realpath "$1")"
git archive --format=tar.gz "$commit" "$group/harness" > "$scratch/probe.tgz"
git show "$commit:$group/records.json" > "$scratch/pr-records.json"
cd "$scratch"
ln -s "$root/src" src
tar -xzf probe.tgz
cp "$packet/"{build.sh,link.py,controls.py,capture.py,layout.py} .
modes=(exact unpadded indented consumer-exact direct dispatch)
for mode in "${modes[@]}";do
    python3 -B controls.py "$mode"
    bash build.sh "$mode" |tee "$mode.log"
done
python3 -B controls.py exact
python3 -Bu capture.py "$root" "${modes[@]}" |tee audit.log
python3 -B layout.py "$root" "${modes[@]}" >layout.json
python3 -B "$packet/replay.py" "$scratch" "$root"
