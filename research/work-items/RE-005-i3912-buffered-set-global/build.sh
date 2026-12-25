#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT DEPS [plain]: the shared buffered-reader build at LLVM's default import limit, with the
# SetGlobalAction model of RE-008-i3912-oid-global-set-readers. "plain" leaves out this packet's changes.
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?dependency directory under work}
kind=${3:-vec}
p=$(dirname "$0")
# The shared recipe copies the model from this path, so give it a copy of the repository layout with the changes.
tree=$out.tree
test ! -e "$tree"
mkdir -p "$tree/src" "$tree/research/work-items"
cp -r src/node115-alt-trading-action-deserialize "$tree/src/"
ln -s "$PWD/research/work-items/RE-010-alt-action-deserializers" "$tree/research/work-items/"
s=$tree/src/node115-alt-trading-action-deserialize/src
patch -s -d "$s" -p1 < "$p/../RE-008-i3912-oid-global-set-readers/actions.patch"
if [[ $kind != plain ]]; then
    sed -i -e 's/pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,/pub pxs: crate::unvalidated::UnvalidatedVec<SetGlobalOracleKindMap>,/' \
        -e '/pub struct SetGlobalAction/,/^    }/s/_px: Option<DecimalString>/_px: Option<UnvalidatedString>/' "$s/payloads.rs"
    grep -q 'pub pxs: crate::unvalidated::UnvalidatedVec<SetGlobalOracleKindMap>' "$s/payloads.rs"
    grep -q 'pub usdt_usdc_px: Option<UnvalidatedString>' "$s/payloads.rs"
    grep -q 'pub native_px: Option<UnvalidatedString>' "$s/payloads.rs"
fi
recipe=$(realpath "$p/../RE-005-i3912-buffered-dex-vote-match/build.sh")
out=$(realpath -m "$out") deps=$(realpath "$deps")
cd "$tree"
bash "$recipe" "$out" "$deps" 100
