#!/usr/bin/env bash
set -eu
p=research/work-items/RE-009-i3923-hyperliquidity-ensure-orders-115
g=research/work-items/RE-001-node115-foundation-bucket-run
out=$1
d=$2
h=${3:-$2}
mkdir -p "$out"
cp "${ENSURE_RS:-$p/ensure.rs}" "$out/ensure.rs"
src=src/node115-base/src/bucket_guard/timed.rs
if [ -n "${KEEP_FIELD_ORDER:-}" ]; then cp "$src" "$out/timed.rs"; else
sed -e '/^    pub(super) due: bool,$/d' -e 's/^    pub(super) name: .*/&\n    pub(super) due: bool,/' "$src" > "$out/timed.rs"
fi
grep -c 'pub(super)' "$out/timed.rs" | grep -qx 4
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
       -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out" -L "dependency=$h")
lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
rustc +1.95.0 --crate-name guardenv "${lib[@]}" "${flags[@]}" \
    --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" "$g/guardenv.rs"
rustc +1.95.0 --crate-name ensure "${lib[@]}" "${flags[@]}" \
    --extern "guardenv=$out/libguardenv.rlib" \
    --extern "chrono=$(echo "$h"/libchrono-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/ensure.rs"
