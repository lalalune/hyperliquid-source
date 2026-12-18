#!/bin/bash
set -euo pipefail
# The relative paths in the locked harness require an output under work/.
out=work/$1
test ! -e "$out"
mkdir -p "$out/tree"
t=$out/tree
cp -r research/work-items/RE-010-alt-action-serializers/harness "$t/harness"
cp -r src/node115-alt-trading-action-serialize "$t/action"
cp -r src/node-runtime/vendor/serde_json-1.0.154 "$t/json"
sed -i -e 's|../../../../src/node115-alt-trading-action-serialize|../action|' \
    -e 's|../../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../RE-012-node115|../../../../research/work-items/RE-012-node115|' "$t/harness/Cargo.toml"
sed -i 's|path = "../|path = "../../../../src/|g' "$t/action/Cargo.toml"
python3 - "$t" <<'PY'
from pathlib import Path
import re
import sys
t = Path(sys.argv[1])
f = t/'action/src/deploy.rs'
s = f.read_text()
a = s.index('    #[derive(Serialize)]\n    pub struct FinalizeEvmContractAction')
b = s.index('\n}', a)
s = s[:a]+'''    pub struct ContractToken(pub u64);
    impl serde::Serialize for ContractToken {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            serde::Serialize::serialize(&self.0, s)
        }
    }
'''+s[a:b].replace('crate::types::Index','ContractToken')+s[b:]
f.write_text(s)
f = t/'harness/src/main.rs'
s = f.read_text().replace('node115_alt_trading_action_serialize::to_json(a)', 'serde_json::to_vec(a)')
s = s.replace('pub fn main() {','''pub fn main() {
    use node115_alt_trading_action_serialize::deploy::finalize_evm_contract::ContractToken;
    black_box(State::serialize_entry::<str,ContractToken> as fn(&mut State,&str,&ContractToken) -> _);
    use serde::ser::SerializeMap;
    use node115_alt_trading_action_serialize::types::Epoch;
    type State=serde_json::ser::Compound<'static,&'static mut Vec<u8>,serde_json::ser::CompactFormatter>;
    black_box(State::serialize_entry::<str,Epoch> as fn(&mut State,&str,&Epoch) -> _);
''')
f.write_text(s)
f = t/'json/src/ser.rs'
s = f.read_text()
line = 'Compound::Map { .. } => ser::SerializeMap::serialize_entry(self, key, value),'
assert s.count(line) == 1
s = s.replace(line, '''Compound::Map { .. } if key == "input" => {
                tri!(ser::SerializeMap::serialize_key(self,key));
                ser::SerializeMap::serialize_value(self,value)
            }
            '''+line)
f.write_text(re.sub(r'#\[inline\](\s+fn serialize_field\b)', r'#[inline(always)]\1', s))
PY
export CARGO_BUILD_JOBS=5 CARGO_TARGET_DIR="$PWD/$out/build" RUSTFLAGS='-C save-temps'
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13
build() {
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$t/harness/Cargo.toml" --bin alt-action-harness -- -Ccodegen-units=3
}
if test "${2:-}" = control; then
    sed -i '/impl serde::Serialize for ContractToken/{n;s/inline(never)/inline(always)/;}' "$t/action/src/deploy.rs"
fi
build
