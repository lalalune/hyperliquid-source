#!/bin/bash
# RE-005 3912: diagnostic for the OutcomeDeployOperation serde_json root 0x44bd910.
# Usage: diag.sh BUILD OUT   (BUILD = output of RE-005-i3912-json-vote-register/build.sh in candidate mode)
set -euo pipefail
build=${1:?build dir}; out=${2:?fresh dir}
mkdir "$out"
D=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
root='OutcomeDeployOperation[$]GT[$]11deserialize'
obj=$(for f in "$build"/vote_json.vote_json.*-cgu.*.rcgu.o; do if nm --defined-only "$f" | grep "$root" >/dev/null; then echo "$f"; fi; done)
test "$(echo "$obj" | wc -l)" = 1
unit=${obj%.rcgu.o}
echo "unit $(basename "$unit")"
"$D/llvm-dis" "$unit.rcgu.thin-lto-after-import.bc" -o "$out/a.ll"
"$D/llvm-dis" "$unit.rcgu.thin-lto-after-pm.bc" -o "$out/pm.ll"
drop='^define.*drop_in_place[$]LT[$]node115_alt_trading_action_deserialize[.][.]outcome[.][.]OutcomeDeployOperation[$]GT[$]'
n=$(grep -n "$drop" "$out/a.ll" | cut -d: -f1)
test -n "$n"
sed "${n}s/(ptr noalias noundef nonnull align 8 dereferenceable(176)/(ptr noalias noundef nonnull align 8 captures(none) dereferenceable(176)/" "$out/a.ll" >"$out/b.ll"
! cmp -s "$out/a.ll" "$out/b.ll"
for x in a b; do
  "$D/opt" -passes='thinlto<O3>' "$out/$x.ll" -o "$out/$x.opt.bc"
  "$D/llc" -O3 -relocation-model=pic -filetype=obj "$out/$x.opt.bc" -o "$out/$x.o"
done
python3 -B research/work-items/RE-005-i3912-json-outcome-root-captures/check.py "$obj" "$out/pm.ll" "$out/a.o" "$out/b.o"
