#!/usr/bin/env bash
# Offline compile only. Never run the captured ELF or the generated drivers.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
out=${1:-work/i3912-ledger}
mkdir -p "$out"
out=$(cd "$out" && pwd)
rustc -Vv
cargo -V
cargo build --offline --locked --release -j1 --manifest-path "$here/../RE-010-i3912-direct-action-serializers/harness/Cargo.toml" \
    --target-dir "$out/base" -p node115-alt-trading-action-serialize -p serde -p serde_json -p rmp -p rmp-serde -p tikv-jemallocator
deps="$out/base/release/deps"
args=()
for name in node115_alt_trading_action_serialize serde rmp_serde rmp tikv_jemallocator serde_json; do
    libs=("$deps"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 2
    args+=(--extern "$name=${libs[0]}")
done
emit() {
    local variant=$1 cgu=$2 file=$3
    shift 3
    test ! -d "$out/$variant"
    mkdir "$out/$variant"
    echo "Compiling $variant with $cgu codegen units"
    rustc --edition=2021 --target x86_64-unknown-linux-gnu --crate-name tagged_arm_rmp \
        -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units="$cgu" \
        -L dependency="$deps" "${args[@]}" --out-dir "$out/$variant" "$@" "$file"
}
rustc --crate-type=rlib --crate-name node115_tif_name_codec --edition=2021 \
    -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=yes --out-dir "$out" \
    src/node115-tif-name-codec/src/lib.rs
emit fmt 16 "$here/format.rs" --extern node115_tif_name_codec="$out/libnode115_tif_name_codec.rlib"
emit single 16 "$here/format.rs" --extern node115_tif_name_codec="$out/libnode115_tif_name_codec.rlib" --cfg single
emit l1 16 "$here/driver.rs" --cfg vectors
emit l3 16 "$here/driver.rs" --cfg vectors --cfg direct --cfg noroot
emit action 16 "$here/action.rs" --cfg action
emit tagged 6 "$here/../RE-005-i3912-tagged-order-arms/driver.rs"
emit cases16 16 "$here/cases.rs" --cfg displayed
emit cases3 3 "$here/cases.rs"

# The alternate generic Option field is built in a private scratch copy of
# the existing locked rmp 0.8.15 harness. Never modify the donor or vendor.
scratch="$out/scratch/expiry"
test ! -d "$scratch"
mkdir -p "$scratch"
cp -R "$here/../RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness/"{src,base_l1map,Cargo.lock,Cargo.toml} "$scratch/"
sed -i 's/opt_len_12_a/expiresAfter/g;s/OptU64A/Expiry/g' "$scratch/src/"{lib,main}.rs
sed -i "s|../../../../src/|$PWD/src/|g" "$scratch/Cargo.toml"
cargo rustc --release --offline --locked -j1 --bin abci_rmp_w12 --manifest-path "$scratch/Cargo.toml" \
    --target-dir "$out/expiry" -- -Csave-temps
