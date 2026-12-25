#!/usr/bin/env bash
# RE-005 #3912. build.sh OUT DEPS [LIMIT] [NAME_TYPE]: the dex-vote build with another type for the name field `n`.
set -euo pipefail
out=${1:?new object directory under work}
deps=${2:?dependency directory under work}
limit=${3:-260}
name=${4:-UnvalidatedString}
p=$(dirname "$0")
# The shared recipe copies the model from this path, so give it a copy of the repository layout with one changed line.
tree=$out.tree
test ! -e "$tree"
mkdir -p "$tree/src" "$tree/research/work-items"
cp -r src/node115-alt-trading-action-deserialize "$tree/src/"
ln -s "$PWD/research/work-items/RE-010-alt-action-deserializers" "$tree/research/work-items/"
v=$tree/src/node115-alt-trading-action-deserialize/src/vote_global.rs
sed -i "/^pub struct VoteGlobalVaultModification/,/^}/s/pub n: Option<DecimalString>/pub n: Option<$name>/" "$v"
grep -q "pub n: Option<$name>" "$v"
recipe=$(realpath "$p/../RE-005-i3912-buffered-dex-vote-match/build.sh")
out=$(realpath -m "$out") deps=$(realpath "$deps")
cd "$tree"
bash "$recipe" "$out" "$deps" "$limit"
