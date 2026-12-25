#!/usr/bin/env bash
# Five compiler contexts plus two route controls. Build ET_REL only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-"$here/../../.."}" && pwd)
mkdir "${1:?new scratch folder}"
cd "$1"
out=$PWD
harness="$root/research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave3/harness"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export RUSTC="$(rustup which --toolchain 1.95.0 rustc)"
"$RUSTC" -vV
opts=("$RUSTC" --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
emit=(-Clto=thin -Clinker=/usr/bin/true -Csave-temps)
mkdir snapshot tracker snapshot2 snapshot4
"${opts[@]}" --crate-type=rlib --crate-name jem_shim "$harness/jem_shim.rs" --out-dir snapshot
for units in 3 2 4; do
    name=snapshot$units
    if [[ "$units" == 3 ]]; then name=snapshot; fi
    "${opts[@]}" "${emit[@]}" -Ccodegen-units="$units" --crate-name drops \
        --extern jem_shim=snapshot/libjem_shim.rlib "$harness/drops.rs" --out-dir "$name"
done
cp "$here/marker.rs" "$root/src/node115-db/src/"{root_dispatch,snapshot_root,tracker_name}.rs tracker/
"${opts[@]}" "${emit[@]}" -Ccodegen-units=2 --crate-name marker tracker/marker.rs --out-dir tracker
if [[ "${LOCAL_ONLY:-0}" == 1 ]]; then exit; fi
"$here/routes.sh" "$out" "$root"
