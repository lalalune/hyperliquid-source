#!/usr/bin/env bash
set -eu
root=$PWD
out=$(realpath -m "$1")
units=${2:-24}
crate=node115-alt-trading-action-deserialize
probe=research/work-items/RE-010-alt-action-deserializers
mkdir "$out"
mkdir -p "$out/src" "$out/$probe"
cp -R "$probe/harness" "$out/$probe/"
cp -R "src/$crate" "$out/src/"
for dep in node-runtime node115-db net-utils node115-consensus node115-base node115-l1-block-number-precompile node115-risk-spot-keyed-refresh; do
  ln -s "$root/src/$dep" "$out/src/"
done
ln -s "$root/research/work-items/RE-012-node115-tuple-line-writers" "$out/research/work-items/"
cd "$out"
if [[ ${3:-154} == 152 ]]; then
  ln -s "$root/src/global-constants" src/
  sed -i "s/1\.0\.154/1.0.152/g;s@node-runtime/vendor/serde_json@global-constants/vendor/serde_json@" "$probe"/harness/{Cargo.toml,readers/Cargo.toml}
  cargo +1.95.0 update --offline --manifest-path "$probe/harness/Cargo.toml" -p serde_json --precise 1.0.152
  sed 's/1\.0\.154/1.0.152/g' "$root/$probe/harness/Cargo.lock" | cmp - "$probe/harness/Cargo.lock"
fi
python3 - <<'PY'
from pathlib import Path
path = Path('src/node115-alt-trading-action-deserialize/src/types.rs')
text = path.read_text()
start = text.index('pub enum Abstraction {')
end = text.index('}', start)
body = text[start:end]
for short, extras in [('e',['d','default','dexAbstraction']),('i',['disabled']),
                      ('u',['unifiedAccount']),('p',['portfolioMargin'])]:
    old = f'rename = "{short}"'
    assert body.count(old)==1
    body = body.replace(old, old + ''.join(f', alias = "{v}"' for v in extras))
path.write_text(text[:start]+body+text[end:])
path = Path('research/work-items/RE-010-alt-action-deserializers/harness/src/bin/direct.rs')
text = path.read_text()
needle = '    keep::<VoteGlobalAction>();'
assert text.count(needle)==1
path.write_text(text.replace(needle, needle+"""
    use node115_alt_trading_action_deserialize::types::{Abstraction, GovCategory, GovChoice};
    keep::<Abstraction>();
    keep::<GovCategory>();
    keep::<GovChoice>();"""))
PY
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$units" CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
  --manifest-path "$probe/harness/Cargo.toml" --bin direct
