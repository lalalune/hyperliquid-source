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
cp "$(dirname "$0")/pair.rs" "$out/"
cd "$out"
python3 - <<'PY'
from pathlib import Path
path = Path('src/node115-alt-trading-action-deserialize/src/outcome.rs')
text = path.read_text()
for field, count in [('question', 4), ('outcome', 2)]:
    old = field + ': Unvalidated<Token>'
    assert text.count(old) == count
    text = text.replace(old, field + ': Unvalidated<crate::user::' + field.title() + '>')
text = text.replace("settle_fraction: UnvalidatedString", "settle_fraction: Unvalidated<crate::types::DecimalString>")
text = text.replace("deployer_fee_scale: UnvalidatedString", "deployer_fee_scale: Unvalidated<crate::types::DecimalString>")
assert text.count('id: UnvalidatedString') == 3
text = text.replace('id: UnvalidatedString', 'id: Unvalidated<TemplateId>')
text = text.replace('parent: UnvalidatedString', 'parent: Unvalidated<TemplateId>')
text += "\n#[derive(Deserialize)]\npub struct TemplateId(pub String);\n"
vote = path.with_name("vote_global.rs")
v = vote.read_text()
for field in ("min_rate","max_rate","kink_rate","kink_utilization","oracle_px"):
    v = v.replace("pub " + field + ": UnvalidatedString,", "pub " + field + ": Decimal,")
vote.write_text(v)
start = text.rindex('#[derive', 0, text.index('pub struct UnvalidatedOutcomeNameAndDescription'))
end = text.index(';',text.index('pub struct UnvalidatedOutcomeNameAndDescription')) + 1
path.write_text(text[:start] + Path("pair.rs").read_text() + text[end:])
PY
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$units" CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
  --manifest-path "$probe/harness/Cargo.toml" --bin direct
