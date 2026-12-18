#!/bin/bash
# Use the same locked dependencies and wrapper model as the owned RMP writer.
set -euo pipefail
out=$1
test ! -e "$out"
mkdir -p "$out"
base=research/work-items/RE-005-i3912-multisig-owned-rmp/build.sh
h=research/work-items/RE-010-i3912-action-serializers-rmp0814/harness
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=3 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --jobs 5 \
    --target-dir "$out/deps" --target x86_64-unknown-linux-gnu --offline --locked --release \
    --manifest-path "$h/Cargo.toml"
for n in 14 24 control; do
    python3 - "$base" "$n" <<'PY' >"$out/$n.sh"
import sys
from pathlib import Path
s = Path(sys.argv[1]).read_text()
s = s.replace('n=24\n', 'n=' + ('14' if sys.argv[2]=='control' else sys.argv[2]) + '\n')
s = s.replace('for mode in distinct inline;', 'for mode in distinct;')
s = s.replace('crate=node115_alt_trading_action_serialize', '''python3 - "$out/src" <<'LIFT'
from pathlib import Path
import sys
d = Path(sys.argv[1])
p = d/'payloads.rs'
s = p.read_text()
a = s.index('pub mod multi_sig {')
b = s.index('\\n}', a)
t = d/'lib.rs'
t.write_text(t.read_text()+'\\nuse crate::types::*;\\n'+s[s.index('    #[derive',a):b]+'\\n')
p.write_text(s[:a]+'pub mod multi_sig {pub use crate::MultiSigAction;'+s[b:])
LIFT
crate=node115_alt_trading_action_serialize''')
if sys.argv[2] != 'control':
    s = s.replace('extra=()', '''sed -i '/SerializeStruct for Compound/,/^}/s/#\\[inline\\]/#[inline(always)]/' "$out/rmp/encode.rs"
extra=()''')
print(s)
PY
    bash "$out/$n.sh" "$out/$n" "$out/deps"
done
