#!/bin/bash
# Build only local Rust. Run from the repository root.
set -euo pipefail
p=$(dirname "$0")
out=${1:?new directory under work}
if [[ ! -d "$out/deps" ]]; then
    bash "$p/deps.sh" "$out"
fi
d=$out/deps/x86_64-unknown-linux-gnu/release/deps
k=$out/deps/release/deps
driver=research/work-items/RE-011-alt-evm-decoders/harness/p/src/lib.rs
vendor=src/node-runtime/vendor
location=/home/ubuntu/hl/code_Mainnet/z_vendor
action=node115_alt_trading_action_deserialize
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu "-Ldependency=$d" "-Ldependency=$k"
     -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Ccodegen-units=16 -Cllvm-args=-threads=1)
mkdir "$out/content" "$out/delayed" "$out/derive" "$out/serde"

# This resolves just the locked graph. No fallback to the host's crate cache.
externs() {
    local lib
    local -a f
    for lib in "$@"; do
        f=("$d/lib$lib-"*.rlib)
        test "${#f[@]}" = 1 && test -f "${f[0]}" || exit 1
        opts+=(--extern "$lib=${f[0]}")
    done
}

# Only post-ThinLTO objects are used here. The link step is skipped.
objects() {
    local dir=$1 crate=$2 input=$3
    mkdir "$dir/tmp"
    rustc +1.95.0 "${opts[@]}" --crate-name "$crate" -Clto=thin -Csave-temps \
        -Clinker=true --out-dir "$dir/tmp" "$input"
    mv "$dir"/tmp/"$crate".*.rcgu.o "$dir/"
    rm -r "$dir/tmp"
}

# Reproduce the enum call boundary without changing vendored source in the checkout.
cp -r "$vendor/serde_derive-1.0.229/src" "$out/derive/"
cp -r "$vendor/serde-1.0.229/src" "$out/serde/"
sed -i '/fn visit_enum<__A>/i\            #[inline(never)]' "$out/derive/src/de/enum_externally.rs"
sed -i '1420s/fn deserialize_enum/#[inline(always)] fn deserialize_enum/' "$out/serde/src/private/de.rs"
grep -q '#\[inline(always)\] fn deserialize_enum' "$out/serde/src/private/de.rs"
proc=(--edition=2021 --crate-type proc-macro "-Ldependency=$k" -Cllvm-args=-threads=1 --extern proc_macro)
for lib in proc_macro2 quote syn; do
    f=("$k/lib$lib-"*.rlib)
    test "${#f[@]}" = 1
    proc+=(--extern "$lib=${f[0]}")
done
CARGO_PKG_VERSION_PATCH=229 rustc +1.95.0 "${proc[@]}" --out-dir "$out/derive" \
    --crate-name serde_derive "$out/derive/src/lib.rs"
opts=("${cfg[@]}")
externs serde_core
OUT_DIR=$(readlink -f "$d"/../build/serde-*/out) rustc +1.95.0 "${opts[@]}" \
    --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="derive"' \
    --cfg 'feature="serde_derive"' --cfg if_docsrs_then_no_serde_core \
    --crate-name serde --crate-type rlib --out-dir "$out/serde" \
    --remap-path-prefix="$out/serde=$location/serde" \
    --extern "serde_derive=$out/derive/libserde_derive.so" "$out/serde/src/lib.rs"

# Use the recovered double wrapper for the price vector, preserving the older packet.
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
patch -s -d "$out/src" -p1 < research/work-items/RE-008-i3912-oid-global-set-readers/actions.patch
sed -i 's/pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,/pub pxs: crate::unvalidated::UnvalidatedVec<SetGlobalOracleKindMap>,/' "$out/src/payloads.rs"
opts=("${cfg[@]}" -Csymbol-mangling-version=v0 --extern "serde=$out/serde/libserde.rlib"
      "-Ldependency=$out/serde" "-Ldependency=$out/derive")
externs const_hex alt_u256 bytes chrono
rustc +1.95.0 "${opts[@]}" --crate-name "$action" --crate-type rlib --out-dir "$out/content" "$out/src/lib.rs"
externs serde_json rmp_serde tikv_jemallocator
opts+=(--extern "$action=$out/content/lib$action.rlib")
objects "$out/content" alt_action_harness "$p/content.rs"
rustc +1.95.0 "${opts[@]}" --test -Clto=thin -Copt-level=1 -o "$out/test-content" "$p/content.rs"
"$out/test-content" --test-threads=1

# Keep the independent DelayedAction row in a separate crate from the decoder.
opts=("${cfg[@]}")
externs serde "$action"
rustc +1.95.0 "${opts[@]}" --out-dir "$out/delayed" --crate-name alt_evm_primitives --crate-type rlib "$driver"
opts+=("-Ldependency=$out/delayed" --extern "alt_evm_primitives=$out/delayed/libalt_evm_primitives.rlib")
rustc +1.95.0 "${opts[@]}" --out-dir "$out/delayed" --crate-name row --crate-type rlib "$p/row.rs"
externs serde_json rmp_serde tikv_jemallocator
opts+=(--extern "row=$out/delayed/librow.rlib")
objects "$out/delayed" delayed "$p/delayed.rs"
rustc +1.95.0 "${opts[@]}" --test -Clto=thin -Copt-level=1 -o "$out/test-delayed" "$p/delayed.rs"
"$out/test-delayed" --test-threads=1

# Two copies inline different unsigned-byte rejection paths. Expand Serde's
# default visit_u8 -> visit_u64 -> invalid_type in the chosen type only.
mkdir "$out/scalar"
cp -r "$vendor/serde_derive-1.0.229/src" "$out/scalar/"
sed -i '/^                fn deserialize<__D>(__deserializer:/i\                #[inline(always)]' "$out/scalar/src/de.rs"
for file in struct_ enum_externally; do
    sed -i "/^            type Value = #this_type #ty_generics;$/r $p/unsigned.rs.in" "$out/scalar/src/de/$file.rs"
done
CARGO_PKG_VERSION_PATCH=229 rustc +1.95.0 "${proc[@]}" --out-dir "$out/scalar" \
    --crate-name force_inline "$out/scalar/src/lib.rs"

for build in broadcaster id; do
    dir=$out/$build
    mkdir "$dir"
    opts=("${cfg[@]}" --extern "force_inline=$out/scalar/libforce_inline.so" "-Ldependency=$out/scalar")
    if [[ $build == id ]]; then
        # The Action is itself inlined into next_element_seed in this copy.
        externs serde const_hex alt_u256 bytes chrono
        cp -r "$out/src" "$dir/src"
        sed -i '0,/derive(Deserialize)/s/derive(Deserialize)/derive(force_inline::Deserialize)/' "$dir/src/lib.rs"
        rustc +1.95.0 "${opts[@]}" --out-dir "$dir" --crate-name "$action" --crate-type rlib "$dir/src/lib.rs"
        opts+=(--extern "$action=$dir/lib$action.rlib")
        kind="struct DelayedActionId"
    else
        externs serde "$action"
        kind="enum DelayedActionBroadcaster"
    fi
    # Change only the derive macro on the relevant field type.
    python3 - "$p/row.rs" "$dir/row.rs" "$kind" <<'PY'
from pathlib import Path
import sys
source, dest, kind = sys.argv[1:]
row = Path(source).read_text()
marker = "#[derive(Deserialize)]\npub " + kind
assert row.count(marker) == 1
Path(dest).write_text(row.replace(marker, marker.replace("Deserialize", "force_inline::Deserialize")))
PY
    opts+=("-Ldependency=$dir" "-Ldependency=$out/delayed" --extern "alt_evm_primitives=$out/delayed/libalt_evm_primitives.rlib")
    rustc +1.95.0 "${opts[@]}" --out-dir "$dir" --crate-name row --crate-type rlib "$dir/row.rs"
    externs serde_json rmp_serde tikv_jemallocator
    opts+=(--extern "row=$dir/librow.rlib")
    opts+=(--cfg scalar_inline)
    objects "$dir" delayed "$p/delayed.rs"
    rustc +1.95.0 "${opts[@]}" --test -Clto=thin -Copt-level=1 -o "$out/test-$build" "$p/delayed.rs"
    "$out/test-$build" --test-threads=1
done
