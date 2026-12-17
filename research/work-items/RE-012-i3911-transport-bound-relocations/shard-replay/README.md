# RE-012 #3911 · TCP and lock comparisons across registry shards

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on `1aa5c00fc4a86960df0f751d2dff29942cbefe38`.

The compression and error-drop tests failed at the first lookup of
0x477d970 and 0x4ece0b0. Neither address nor its companion is inline.
The shared registry reader restores the original byte and negative controls.
The compression test applies eight and two fields to reproduce 780 and
406 bytes, compares both literal references and follows the call to
0x4782260. Error cleanup still checks the rejected candidates and both
linked bodies of 72 and 101 bytes, including the second at 0x4ecdcc0.

The two staging tests previously discarded any intersecting window. Now
a pending candidate can replace only the corresponding node #115 FDE twin
with the same start, end and body SHA-256. Seven LZ4/display twins qualify.
All three rwlock rows already exist. Other overlaps reach the normal
coverage validator. Staging uses temporary files. No registry edits, new
byte credit, masks or gate changes. Both probes test their existing
relocation records. Other helpers and full binary identity remain open.

## Offline checks

From the repository root with cached rustc-hash 2.1.0 and 2.1.1 and
rustc 1.95.0, run the following on the base and again after the change.
The [before](before.log) log replaces only the scratch directory prefix
with `<root>`. The [after](after.log) log shows eight passing tests.
Both logs include the invocation and exit status.

```bash
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0
python3 -B -m unittest -v \
  tests/test_tcp_compression_collector_115.py \
  tests/test_tcp_error_payload_drop_115.py \
  tests/test_transport_i3911_lz4_error_and_limited_display_115.py \
  tests/test_transport_i3911_rwlock_delay_entry_115.py
```

The [audit](audit.log) checks the pins, identifies the matching windows
and replays both packets. Only local tools and source-built probes ran.

```bash
sha256sum artifacts/node/115/hl-node
python3 -V
rustc +1.95.0 -V
python3 -B - <<'PY'
import hashlib, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import load_registry
root = Path('.')
raw = json.loads(Path('research/byte-windows.json').read_bytes())
reg = load_registry(root)
inline = {r['start'] for r in raw['windows'] if r['target'] == 'node115'}
windows = [r for r in reg['windows'] if r['target'] == 'node115']
pins = reg['evidence_sha256']
bad = [p for p, h in pins.items() if hashlib.sha256(Path(p).read_bytes()).hexdigest() != h]
print('shards', len(raw['shards']), 'pins', len(pins), 'mismatches', bad)
assert not bad
for va in [0x477d970, 0x4782260, 0x4ece0b0, 0x4ecdcc0, 0x4763690, 0x4763750]:
    row, = [w for w in windows if w['start'] == va]
    print(hex(va), 'inline', va in inline, row['id'], row['end'] - va)
for part in ['lz4-error-and-limited-display', 'rwlock-delay-entry']:
    packet = Path('research/work-items/RE-012-i3911-' + part)
    doc = json.loads((packet / 'records.json').read_bytes())
    for r in doc['records']:
        for w in windows:
            if w['start'] < r['end'] and r['start'] < w['end']:
                exact = all(r[k] == w[k] for k in ('start', 'end', 'target_body_sha256'))
                print(hex(r['start']), w['id'], 'same span and body', exact)
                assert exact and w['id'] in (r['id'], f"node115-fde-twin-{r['start']:x}")
PY
for packet in lz4-error-and-limited-display rwlock-delay-entry; do
    python3 -B "research/work-items/RE-012-i3911-$packet/rebuild.py" --self-test
done
```
