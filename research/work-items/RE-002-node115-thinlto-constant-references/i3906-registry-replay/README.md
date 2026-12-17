# RE-001 #3906 | Node #115 Foundation and Serde registry replay

Linux x86-64, Python 3.12.3, static only. Base 3a9ef97f0f2ecb1b59df2344b2f3c59c36ee7db3.
Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

After 7df172994096f32f14b0fb033baf71905e615456 the inline list exposed 756
of 81,017 windows on this base. Three ID lookups failed and the external owner
set missed all 1,773 IDs. Wave 4 and 5 found zero of their own rows, so their
conditional dependency and relocation checks never ran and their overlap
checks omitted the shards. The existing registry loader restores those inputs.

The loader alone exposed a second failure at constant record 107. Two compact
prior candidates at 0x5c81610 and 0x5c9cce0 retain source and relocation data
but omit both bounds. For these, require the active and older rows to agree
with the report on identity, target hash and interval, and check source length
and the target FDE. A single missing endpoint still fails. The historical
source bytes and masks still come from the selected candidate.

## Reproduction

Run the first command at the repository root before and after the changes. The second
command extends the same run with the other three census files.

```sh
python3 -m unittest -v tests/test_thinlto_constant_references_115.py tests/test_thinlto_external_slots_115.py tests/test_thinlto_wave4_census_115.py tests/test_thinlto_wave5_census_115.py tests/test_serde_dispatch_references_115.py
python3 -m unittest -v tests/test_thinlto_constant_references_115.py tests/test_thinlto_external_slots_115.py tests/test_thinlto_wave4_census_115.py tests/test_thinlto_wave5_census_115.py tests/test_serde_dispatch_references_115.py tests/test_thinlto_std_vendor_census_115.py tests/test_thinlto_wave2_census_115.py tests/test_thinlto_wave3_census_115.py
```

In offline.log the checkout prefix is removed and the long unordered set
difference is excerpted. The target rows give ID, half-open ELF VA range,
byte length, first eight bytes and full target body SHA-256. Recheck with

```sh
git rev-parse HEAD
python3 --version
uname -sm
sha256sum artifacts/node/115/hl-node
PYTHONPATH=tools python3 - <<'PY'
from pathlib import Path
from hashlib import sha256
import json, byte_progress
from elf_index import sections
node = Path('artifacts/node/115/hl-node').read_bytes()
text, = [s for s in sections(node) if s['name']=='.text']
delta = text['offset'] - text['address']
rows = byte_progress.load_registry('.')["windows"]
for label, group in [('inline', json.loads(Path('research/byte-windows.json').read_bytes())['windows']), ('loaded', rows)]:
    print(label, len(group))
    for prefix in ('node115-w4-thinlto-', 'node115-w5-thinlto-'):
        wave = [r for r in group if r['id'].startswith(prefix)]
        print(prefix, len(wave), sum(r['end']-r['start'] for r in wave))
for w in rows:
    a,b = w['start'],w['end']
    if a in (0x141cc40,0x1dead50,0x1f9df20,0x5c81610,0x5c9cce0):
        body = node[a+delta:b+delta]
        assert sha256(body).hexdigest()==w['target_body_sha256']
        print(w['id'],hex(a),hex(b),len(body),body[:8].hex(),sha256(body).hexdigest())
packet = Path('research/work-items/RE-002-node115-serde-enum-reader-placements')
records = json.loads((packet/'comparison.json').read_bytes())['records']
print('enum placements',len(records),'without relocations',sum(not r['relocations'] for r in records))
PY
```

## Observations and limits

- The external-slot check covers 1,567 bodies (870,026 bytes) and retains
  206 skipped owners. It checks 9,184 placements, 11,261 unresolved fields
  and 28 exact bodies. Constant replay checks 456 bodies (373,014 bytes),
  1,419 placements, 3,925 unresolved fields and five exact bodies. Both
  reject a changed field in each compared body.
- Serde dispatch checks 599 sections (393,492 bytes), 6,457 classified
  fields and 5,790 table cells. The shifted image check and 37 mismatches
  among 41 direct-shape trials remain. Enum replay checks 231 placements,
  69 without relocations.
- Wave 4 and 5 check 1,218 and 185 registered dependency windows respectively.
  On 647ff23d29d6fa7caca1855da69d3ce8353866e3, loading the shards exposed
  a separate orderbook README digest failure in global coverage. The same
  check passed after upstream 3a9ef97f0 restored the evidence pins.
  No local changes to those pins or the comparator.

These overlapping comparisons reproduce existing evidence. No additional
byte credit, function ownership, whole-ELF equivalence or progress gate
is claimed. The remaining masked operands still need independent placement.

## Remaining census failure

On 3a9ef97f0 all ten tests in the changed files passed in the expanded run.
The expanded run passed 20 of 21. The unchanged std/vendor census uses
load_coverage already and found 448 raw-equal windows against 446 expected.
Two exact active hard-link replacements from 27ef47270a092c9403fa4ed8f2e166cf2845476a
have different historical hashes, consistent with the difference. The count
and masks are unchanged. Reconciling the historical census with later exact
placements remains open.

The first command was repeated after fast-forwarding to
2e257cd2cccb84e1a56d54dfdff53d3470824b8d. Compare the active and historical
hashes with the target hashes in offline.log using

```sh
PYTHONPATH=tools python3 - <<'PY'
import byte_progress
for w in byte_progress.load_registry('.')['windows']:
    if w['start'] in (0x5c81610, 0x5c9cce0):
        print(w['id'], w['evidence'])
        print('active', w['source']['body_sha256'])
        print('prior', w['prior_candidate']['source']['body_sha256'])
PY
```
