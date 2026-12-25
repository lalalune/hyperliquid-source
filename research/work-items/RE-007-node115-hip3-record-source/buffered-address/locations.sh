set -eu
vendor=src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0
deps=$1/release/deps
serde=("$deps"/libserde-*.rlib)
test "${#serde[@]}" -eq 1
rustc +1.95.0 --crate-name impl_serde --edition=2021 --crate-type lib --emit=obj \
    -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 \
    --cfg 'feature="std"' -L dependency="$deps" --extern serde="${serde[0]}" \
    --remap-path-prefix="$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/impl-serde" \
    "$vendor/src/lib.rs" -o "$1/locations.o"
