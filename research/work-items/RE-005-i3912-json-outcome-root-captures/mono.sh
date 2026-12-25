#!/bin/bash
# RE-005 3912: diagnostic unit placement (RUSTC_BOOTSTRAP -Zprint-mono-items for the vote_json bin only; never a recipe).
# Usage: mono.sh DEPS OUT   (DEPS = output of RE-005-i3912-json-vote-register/deps.sh)
set -euo pipefail
deps=${1:?deps dir}; out=${2:?fresh dir}
v=research/work-items/RE-005-i3912-json-vote-register
script=$(mktemp)
sed '$s/^rustc +1.95.0/RUSTC_BOOTSTRAP=1 rustc +1.95.0/; $s/-Clto=thin/-Clto=thin -Zprint-mono-items=yes/' "$v/build.sh" >"$script"
bash "$script" "$out" "$deps" candidate >"$out.items" 2>&1
rm "$script"
grep -F 'for node115_alt_trading_action_deserialize::outcome::OutcomeDeployOperation>::deserialize::<&mut serde_json' "$out.items" |
  grep -v '__Visitor\|__Field' | sed 's/^MONO_ITEM fn .* @@/root deserialize @@/'
for t in RegisterTemplateArgs UnvalidatedNamedOutcomeTemplateInstance; do
  for impl in 'std::vec::Vec' 'alloc::raw_vec::RawVec'; do
    grep -F "MONO_ITEM fn <$impl<node115_alt_trading_action_deserialize::outcome::$t> as std::ops::Drop>::drop @@" "$out.items" |
      sed 's/^MONO_ITEM fn //; s/ as std::ops::Drop>::drop / drop /'
  done
done
