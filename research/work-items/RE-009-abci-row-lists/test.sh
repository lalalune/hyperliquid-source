# From the checkout root. Pass the release/deps directory from the pinned probe.
set -eu
d=research/work-items/RE-009-abci-row-lists
deps=${1:?release/deps directory required}
rustc +1.95.0 --edition=2024 --test -O -Coverflow-checks=yes -L "dependency=$deps" \
    --extern rayon="$(echo "$deps"/librayon-*.rlib)" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
    "$d/rows.rs" -o work/abci-row-lists-test
RAYON_NUM_THREADS=4 work/abci-row-lists-test --test-threads=1
