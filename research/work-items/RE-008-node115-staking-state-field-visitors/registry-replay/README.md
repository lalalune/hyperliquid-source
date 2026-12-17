# RE-008 #3928 staking field visitor registration

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on `3c1c6e0ed0ebb7d433606c952449c92a998ae664` before and after
the loader change in tests/test_node115_staking_field_visitors.py.
Python 3.12.3 and rustc 1.95.0 (59807616e). Static only.

After sharding (`7df172994096f32f14b0fb033baf71905e615456`),
test_registered_windows_match_the_packet silently skipped all 60 records.
The inline list had zero packet IDs. Loading the shards recovers all 60,
including 36 alternate placements whose prior candidates the test checks.
The assertions and skip condition are unchanged. Upstream `02ffe530d`
already addressed the separate #3928 relocation tests.

## Reproduce

From the repository root, run the same unittest command on both revisions.
The replay used the pinned compiler under ignored work/i3928/rustup.

```sh
make index fde-index
sha256sum artifacts/node/115/hl-node
export RUSTUP_HOME="$PWD/work/i3928/rustup" CARGO_HOME="$PWD/work/i3928/cargo"
python3 -m unittest -v tests/test_node115_staking_field_visitors.py
python3 research/work-items/RE-008-node115-staking-state-field-visitors/verify.py --self-test
```

## Results

offline.log includes the test output and two half-open ELF VA ranges with
their first eight target bytes. At `0x2ba7e90` the CStaking text visitor
uses an alternate placement. At `0x1808c50` the EpochState bytes visitor
matches raw. Across the original windows.json candidates, 24 match raw and
36 match only with the existing relocation operands. All 189 data references
match and all six corruption controls are rejected. This replay adds no
windows or gate credit. Helper and whole-component identity remain open.

The following check reproduces the registration and target slice counts.

```sh
PYTHONPATH=tools python3 - <<'PY'
import csv, hashlib, json, byte_progress
from pathlib import Path
from elf_index import sections
packet = Path('research/work-items/RE-008-node115-staking-state-field-visitors')
rows = json.loads((packet/'windows.json').read_text())['records']
index = json.loads(Path('research/byte-windows.json').read_text())
full = byte_progress.load_registry('.')
for name, db in [('inline', index), ('loaded', full)]:
    ids = {w['id']: w for w in db['windows']}
    hits = [ids[r['id']] for r in rows if r['id'] in ids]
    print(name, len(hits), 'alternate', sum('prior_candidate' in w for w in hits))
elf = Path('artifacts/node/115/hl-node').read_bytes()
text, = [s for s in sections(elf) if s['name'] == '.text']
delta = text['offset'] - text['address']
frames = {(int(r['start_va'],16), int(r['end_va'],16)) for r in
          csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t') if r['section']=='.text'}
bodies = (packet/'bodies.bin').read_bytes()
raw = 0
for r in rows:
    a, b, i = r['start'], r['end'], r['source_offset']
    target = elf[a+delta:b+delta]
    assert (a,b) in frames and hashlib.sha256(target).hexdigest() == r['target_body_sha256']
    equal = bodies[i:i+b-a] == target
    raw += equal
    if a in (0x2ba7e90, 0x1808c50):
        print(hex(a), hex(b), target[:8].hex(), 'raw', equal, 'prior', 'prior_candidate' in ids[r['id']])
print(len(rows), 'FDE and target hash matches, raw', raw)
PY
```
