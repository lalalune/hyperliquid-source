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
python3 - <<'PY'
from pathlib import Path
path = Path('src/node115-alt-trading-action-deserialize/src/outcome.rs')
text = path.read_text()
for field, count in [('question', 4), ('outcome', 2)]:
    old = field + ': Unvalidated<Token>'
    assert text.count(old) == count
    text = text.replace(old, field + ': Unvalidated<crate::user::' + field.title() + '>')
vote = path.with_name('vote_global.rs')
v = vote.read_text()
i = v.index('pub struct NewPriorityRateDelayParams')
j = v.index('}',i)
block = v[i:j]
for field in "webmaA":
    block = block.replace("    pub "+field+":", "    #[serde(default)]\n    pub "+field+":")
assert block.count('Option<UnvalidatedString>')==5
v = v[:i]+block.replace('Option<UnvalidatedString>', 'Option<Duration>').replace('Option<DecimalString>', 'Option<Decimal>')+v[j:]
i = v.index('    Reserve {')
j = v.index('}',i)
v = v[:i]+v[i:j].replace('Option<DecimalString>', 'Option<Decimal>')+v[j:]
vote.write_text(v)
path.write_text(text)
PY
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$units" CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
  --manifest-path "$probe/harness/Cargo.toml" --bin direct
