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
text = text.replace('pub UnvalidatedString, pub UnvalidatedString);',
                    'pub UnvalidatedString<true>, pub UnvalidatedString);')
text = text.replace('[UnvalidatedString; 2]', '[UnvalidatedString<true>; 2]')
wrappers = path.with_name('unvalidated.rs')
wrappers.write_text(wrappers.read_text().replace('struct UnvalidatedString(',
                    'struct UnvalidatedString<const NAME: bool = false>('))
vote = path.with_name('vote_global.rs')
v = vote.read_text()
for field in ('coin: ', 'DisablePerpDex(', 'c: '):
    old = field + 'UnvalidatedString,'
    assert v.count(old) == 1, old
    v = v.replace(old, field + 'UnvalidatedString<true>,')
v = v.replace('oracle_px: UnvalidatedString,', 'oracle_px: Decimal,')
v = v.replace('margin_table_id: MarginTableId,', 'margin_table_id: Unvalidated<MarginTableId>,')
v = v.replace('SetMaxOiPerSecond(Unvalidated<PerpCoin>, Count)', 'SetMaxOiPerSecond(Unvalidated<PerpCoin>, Option<u64>)')
v = v.replace('pub n: Option<DecimalString>,', 'pub n: Option<UnvalidatedString<true>>,')
v = v.replace('pub d: Option<DecimalString>,', 'pub d: Option<UnvalidatedString>,')
v = v.replace('        d: Option<UnvalidatedString>,', '        d: Option<UnvalidatedString<true>>,')
for field in ('p', 'P'):
    v = v.replace('        ' + field + ': Option<DecimalString>,', '        ' + field + ': Option<Decimal>,')
v = v.replace('m: Unvalidated<u64>,', 'm: Unvalidated<usize>,')
v = v.replace('pub n: TokenNumber,', 'pub n: Unvalidated<usize>,')
v = v.replace('pub m: NonZeroU64,', 'pub m: Unvalidated<NonZeroU64>,')
v = v.replace('        n: NonZeroU64,', '        n: Unvalidated<NonZeroU64>,')
for field in ('s', 'r'):
    v = v.replace('        ' + field + ': Unvalidated<u64>,', '        ' + field + ': Unvalidated<NonZeroU64>,')
vote.write_text(v)
direct = Path('research/work-items/RE-010-alt-action-deserializers/harness/src/bin/direct.rs')
direct.write_text(direct.read_text().replace('    votes();', '''    use node115_alt_trading_action_deserialize::{
        unvalidated::Unvalidated, vote_global::{PerpCoin, MarginTableId},
    };
    votes();
    keep::<(Unvalidated<PerpCoin>, Unvalidated<MarginTableId>)>();'''))
path.write_text(text)
PY
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$units" CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
  --manifest-path "$probe/harness/Cargo.toml" --bin direct
