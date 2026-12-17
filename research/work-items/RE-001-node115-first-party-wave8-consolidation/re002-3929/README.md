# RE-002 #3929 · Wave 8 registry replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d1ce1d9dd913a017f1460667586853ba13dc5524`. Registry sharding
(`7df172994096f32f14b0fb033baf71905e615456`) left zero Wave 8 entries
inline. The count failed before the test could check overlap or compare
the current candidates. Loading all shards restores those checks. The test
also matches component, ELF virtual range and target digest to the census
so a same-size substitution cannot pass on totals alone.

Run from the repository root on the base and with the test patch for
`before.log` and `after.log` respectively. The traceback omits the checkout prefix.

```sh
python3 -m unittest discover -s tests -p test_first_party_wave8_consolidation_115.py -v
```

The original archive has one raw match. Of the same 128 disjoint ranges
(45,862 bytes across 12 components), 111 have replacement candidates.
All original offsets and source hashes remain traceable. Current results
are 29 raw, 99 relocation-only and zero unmatched. Only recorded four-byte
PC32, GOTPCREL and PLT32 fields are masked. All 44,902 unmasked bytes
match. Inverting byte zero of each current source in memory failed comparison
at exactly that offset in all 128 cases.

Static replay of committed bytes only. No Cargo project in this packet,
Rust rebuild, target execution or gate change. The host lacks pinned Rust
1.95.0. Call and data destinations behind masks still need independent
validation. The generation path still reads inline rows and was not used.

## Commands for controls.log at the base revision

```sh
set -e
python3 -V
cargo +stable -V
rustc +stable -V
sha256sum artifacts/node/115/hl-node
(cd research/work-items/RE-001-node115-first-party-wave8-consolidation && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tools python3 - <<'PY'
import json, byte_progress as bp
from collections import Counter
from pathlib import Path
def read(path):
    return json.loads(Path(path).read_bytes())
def wave(rows):
    return [r for r in rows if r['id'].startswith('node115-fp-w8-')]

registry = 'research/byte-windows.json'
print('inline', len(wave(read(registry)['windows'])))
cov = bp.load_coverage(Path.cwd(), registry, read('research/components.json')['components'])
rows = wave(cov['windows'])
print('current', bp.summarize(rows))
print('unequal extents', len(wave(cov.get('extent_mismatches', []))))
packet = Path('research/work-items/RE-001-node115-first-party-wave8-consolidation')
records = {r['start']: r for r in read(packet / 'census.json')['records']}
image = Path('artifacts/node/115/hl-node').read_bytes()
text = next(s for s in bp.sections(image) if s['name'] == '.text')
kinds = Counter()
for w in rows:
    old = w.get('prior_candidate', w)
    if 'pointer' in old:
        old = read(old['path'])[old['pointer'][0]]
    rec = records[w['start']]
    assert old['source']['path'] == str(packet / 'bodies.bin')
    assert old['source']['offset'] == rec['source_offset']
    assert old['source']['body_sha256'] == rec['source_body_sha256']
    ref = w.get('relocations')
    fields = read(ref['path'])['records'][ref['pointer'][1]]['relocations'] if ref else []
    kinds.update((f.get('kind', f.get('type')), f.get('width', 4)) for f in fields)
    off = text['offset'] + w['start'] - text['address']
    target = image[off:off+w['bytes']]
    src = w['source']
    body = bytearray(Path(src['path']).read_bytes()[src['offset']:src['offset']+w['bytes']])
    assert bp.compare(body, target, fields)['relocation_qualified']
    body[0] ^= 255
    assert bp.compare(body, target, fields)['non_relocation_difference_offsets'] == [0]
print('original or prior sources verified', len(rows), 'replacements', sum('prior_candidate' in w for w in rows))
print('current masks (kind, width)', kinds)
print('current first-byte mutations rejected', len(rows))
PY
```
