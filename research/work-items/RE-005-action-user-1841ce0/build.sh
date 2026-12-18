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
old = 'pub struct SetSubDeployerInput {\n    pub variant: SubDeployerVariant,\n    pub user: Address,'
assert text.count(old) == 1
path.write_text(text.replace(old, old.replace('Address','crate::vote_global::User'))
                .replace('use crate::types::Address;\n',''))
path = path.with_name('vote_global.rs')
text = path.read_text()
old = 'TestnetAction {\n        u: Address,'
assert text.count(old) == 1
path.write_text(text.replace(old, old.replace('Address','User')))
PY
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$units" CARGO_TARGET_DIR="$out/target" \
  cargo +1.95.0 build --release --offline --locked -j 5 --target x86_64-unknown-linux-gnu \
  --manifest-path "$probe/harness/Cargo.toml" --bin direct
