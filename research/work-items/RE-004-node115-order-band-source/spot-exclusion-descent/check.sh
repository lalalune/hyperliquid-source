#!/bin/bash
set -euo pipefail
s=src/node115-spot-price-band
p=research/work-items/RE-004-node115-order-band-source
t=$p/spot-exclusion-descent
bash "$p/spot-row-probes/check.sh"
cargo +1.95.0 build --offline --locked --release --manifest-path "$s/Cargo.toml"
rustc +1.95.0 --edition 2024 --test "$t/chain.rs" --extern node115_spot_price_band="$s/target/release/libnode115_spot_price_band.rlib" -o "$s/target/tree-chain"
"$s/target/tree-chain" --nocapture
python3 - <<'PY'
import json, hashlib
from pathlib import Path
p = Path('research/work-items/RE-004-node115-order-band-source')
gate = json.loads((p/'records.json').read_text())['windows'][0]
assert gate['fde'] == ['0x3c0f840','0x3c0fb01']
raw = b''.join(bytes.fromhex(row[1]) for row in gate['rows'])
if hashlib.sha256(raw).hexdigest() != '882c6c91d30c74e80dd266804349c9a55f297c5c57c973ce3c46f20fd9c44064':
    raise ValueError('spot gate mismatch')
for a,b,c in gate['rows']:
    if 0x3c0f86c <= int(a,16) < 0x3c0f8e0:
        print(a,b,c.rstrip())
PY
