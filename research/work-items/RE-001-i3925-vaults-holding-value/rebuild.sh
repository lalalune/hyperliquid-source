set -eu
p=research/work-items/RE-001-i3925-vaults-holding-value
t=${1:?target directory}
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --sizes "$t/x86_64-unknown-linux-gnu/release/deps" 'Accounts.*12vault_amount|13holding_value'
python3 -B $p/packet.py --packet $p --verify "$t/x86_64-unknown-linux-gnu/release/deps"
python3 -B - "$t/x86_64-unknown-linux-gnu/release/deps" <<'PY'
import hashlib, json, sys
sys.path.insert(0, 'research/work-items/RE-001-i3925-vaults-holding-value')
import packet
build = packet.Build(sys.argv[1])
want = [w for w in json.load(open('research/byte-windows.json'))['windows'] if w['start'] == 0x44a9430][0]
got = [f[1] for o in build.objs for f in o.funcs if 'Accounts' in f[0] and f[0].count('12vault_amount') == 2]
print('vault_amount 0x44a9430 body', len(got[0]), 'same as the registered batch-3 body:', hashlib.sha256(got[0]).hexdigest() == want['source']['body_sha256'])
PY
