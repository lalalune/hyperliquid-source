#!/usr/bin/env bash
# build.sh OUT: OUT must be a new directory below work/ (the owner probes require that).
# OUT/px: the L4 order harness of this packet, rmp user crate at 2 codegen units (field triggerPx/origSz writer).
# OUT/tif, OUT/cloid, OUT/children: the probes of RE-001-node115-function-owners/direct-{tif,cloid,children}, unchanged.
set -euo pipefail
out=${1:?fresh directory below work/}
[[ $out == work/* && ! -e $out ]]
here=research/work-items/RE-002-node115-p11-l4-rmp-field-writers
mkdir -p "$out"
cp -R "$here/harness" "$out/harness"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/$out/px" cargo +1.95.0 rustc --manifest-path "$out/harness/Cargo.toml" \
    -p l4_app --release --offline --locked -j3 --config 'profile.release.package.l4_rmp_user.codegen-units=2' -- -C save-temps
for probe in tif cloid children; do
    bash research/work-items/RE-001-node115-function-owners/direct-$probe/build.sh "$out/$probe"
done
