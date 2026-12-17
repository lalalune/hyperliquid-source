set -eu
packet=$(dirname "$0")
deps=$1
out=$2
for units in 1 2 4; do
    dir="$out/$units"
    mkdir -p "$dir"
    rustc +1.95.0 --edition 2024 --crate-type rlib --crate-name join \
        -C opt-level=3 -C overflow-checks=yes -C relocation-model=pic \
        -C codegen-units="$units" -C save-temps --out-dir "$dir" \
        -L "dependency=$deps" --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" \
        "$packet/layouts.rs"
done
