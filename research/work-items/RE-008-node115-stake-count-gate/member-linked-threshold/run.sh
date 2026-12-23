set -eu
d=$(dirname "$0")
s=src/node115-stake-count-gate
w=work/member_joint
readelf --version | head -1
rustc -Vv
sha256sum "$s"/{lib.rs,member_map.rs,tests/linked_threshold.rs}
python3 "$d/compare.py"
sha256sum "$w/threshold.tsv"
for opt in 0 3; do
    rustc --edition 2021 --crate-type lib --crate-name node115_stake_count_gate \
        -Copt-level=$opt -Coverflow-checks=yes "$s/lib.rs" -o "$w/libgate.rlib"
    rustc --edition 2021 --test -Copt-level=$opt -Coverflow-checks=yes \
        --extern node115_stake_count_gate="$w/libgate.rlib" "$d/replay.rs" -o "$w/sweep"
    "$w/sweep" --test-threads=1
done
