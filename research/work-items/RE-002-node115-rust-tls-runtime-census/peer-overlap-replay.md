# RE-001 #3929: replay the uncredited write-sampling comparison

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `ee38fbde8dec62a8a014d28f7267553dfddc16a7`. Python 3.12.3,
static reads only; no captured-code execution, rebuild, or network dependency.

## Blocker and evidence

Before this repair, the assigned command
`python3 -B -m unittest discover -s tests -p test_rust_tls_runtime_census_115.py -v`
ran five tests: four passed, and
`test_disjoint_from_registry_and_siblings_or_registered` failed with
`AssertionError: True is not false : overlap at 0x47837f0`.
This reproduced both before the branch switch and on the base above.

The sole peer collision is the last row of
`RE-012-i3911-b-write-sampling/records.json`. That packet's README explicitly
excludes this capture destructor from its new registry credit. The row is
unchanged from the reported failing full-suite revision `7b56eb223`.
Its `source_size` field is absent and its independent source differs from
both the original and promoted TLS candidates, so `repeats_body` does not
recognize it. Broadening that shared helper is unnecessary.

ELF virtual interval `0x47837f0..0x4783873` is one complete 131-byte #115 FDE.
The original census calls it a high-entropy four-copy Tokio drop match.
The transport peer calls its candidate a capture destructor. These labels
do not settle the original source type or cross-crate attribution.
The new check establishes only that this explicitly uncredited experiment
recompares the already-owned bytes; it does not register another owner.

| Body | SHA-256 |
| --- | --- |
| Authenticated target / current raw-equal candidate | `a2424de4b018e8b55c44fe22833495252b2811680bb2b16a07c5a0be5deb2acb` |
| Original census, bodies.bin offset 96355 | `bdfbbc34f2787e45e943adeccc8e184b542adc40582663329cd4d49ddf13c741` |
| Peer rebuilt.hex decoded offsets 1007..1138 | `2cdcb4e77dd9956cc25c6df855da754a33210cf001779939f6e8cc5cecb13e36` |

The peer replay yields 119/131 raw-equal bytes and 119/119 equal bytes outside
three four-byte fields: GOTPCREL at offsets 68 and 119 and PLT32 at 127,
all with addend -4. It reproduces the entire stored comparison, including
difference offsets. The complete canonical peer row is pinned to SHA-256
`d8e2f72d74981dc7b94355319fe86be2419feac9725a740a46460f758c342439`
(JSON sorted keys, compact separators).
15a8312ce7 later rebuilt the peer with serde_json 1.0.152. The row pin is now
`fbab1299826bc38ac457c2758aa6f01abefc6e943df6cd0b49cd70a6ab6af702` and the
source body `42b557b5f68364cc478c8a0f639c7f782315b1f13ae3aad1cc10fb8fe451f0c0`;
only the symbol hash and source-side addresses changed, while the extent,
target digest, relocations and stored comparison are the same. The scanner admits this observation
only at its exact packet path, with the existing owner ID, extent and target
hash, authenticated full node bytes, and source/target body digests.
All other peer and registry overlap checks remain intact.

## Peer rebuild of 2026-12-19

15a8312ce7 rebuilt the peer with serde_json 1.0.152, so its row no longer had the
pin above and `write_sampling_recomparison` refused the unchanged experiment.
Only link-dependent values of the row moved: `source_va`, the symbol hash, the
source addresses of the three bindings and `source_body_sha256`, now
`42b557b5f68364cc478c8a0f639c7f782315b1f13ae3aad1cc10fb8fe451f0c0`.
Old and new bodies differ at offsets 68, 69, 119, 120, 127 and 128, all inside
the three recorded fields. Extent, source offset, relocations, call sites,
target digest and target bindings are equal, and both bodies give the same
comparison with #115 (119/131 raw, 119/119 outside the fields). The canonical
row is now pinned to
`fbab1299826bc38ac457c2758aa6f01abefc6e943df6cd0b49cd70a6ab6af702`.
This replay recomputes both rows from the #115 bytes:

```sh
python3 -B - <<'PY'
import sys,json,subprocess
sys.path.insert(0,'tools')
import byte_progress as bp
from elf_index import sections
peer='research/work-items/RE-012-i3911-b-write-sampling/'
elf=open('artifacts/node/115/hl-node','rb').read()
text=next(s for s in sections(elf) if s['name']=='.text')
off=text['offset']+0x47837f0-text['address'];bodies=[]
for rev in ('15a8312ce7^','15a8312ce7'):
 def blob(name):return subprocess.check_output(['git','show',rev+':'+peer+name])
 row=next(r for r in json.loads(blob('records.json'))['records'] if r['start']==0x47837f0)
 body=bytes.fromhex(blob('rebuilt.hex').decode())[row['source_offset']:][:131]
 assert bp.digest(body)==row['source_body_sha256']
 result=bp.compare(body,elf[off:off+131],row['relocations'])
 assert result==row['comparison'] and result['relocation_qualified'];bodies.append(body)
 print(rev,result['raw_equal_bytes'],bp.digest(json.dumps(row,sort_keys=True,separators=(',',':')).encode()))
print([i for i in range(131) if bodies[0][i]!=bodies[1][i]])
PY
```

## Controls and original acceptance

The added test rejects every single-byte mutation of both 131-byte bodies
(262 cases, including masked operands), truncated bodies, altered row bounds,
source offset, source/target hashes, relocation list, comparison results,
a new credit ID, wrong artifact identity, absent owner and altered owner
ID/target/end/hash. Original symbol/license, unmasked-byte, GOTTPOFF and TLSGD
negative controls remain unchanged. No historical observations, payloads,
registry records, expected census totals or progress gates were edited.

The original `census.json` is byte-identical to the earlier registry replay's
pin `1ea8993f74015a72e62f4db038bac89fd5754044`. The packet verifier reproduces
all 300 original windows / 164,115 bytes: 121 TLS-relaxed windows / 83,344 bytes,
164 relaxation sites, three raw-equal windows, 26 crates.
The historical registered candidates at that pin independently replay as
300 windows / 164,115 bytes, 170 raw-equal, 130 qualified-only, zero unmatched.
These are distinct original-trial and promoted-registry observations.
The following is the exact historical replay used (it reads Git objects,
never changes the checkout):

```sh
python3 -B - <<'PY'
import sys,json,subprocess
from pathlib import Path
from functools import lru_cache
from collections import Counter
sys.path.insert(0,'tools')
import byte_progress as bp
from elf_index import sections
pin='1ea8993f74015a72e62f4db038bac89fd5754044'
@lru_cache(None)
def blob(path):return subprocess.check_output(['git','show',pin+':'+path])
registry=json.loads(blob('research/byte-windows.json'))
p='research/work-items/RE-002-node115-rust-tls-runtime-census/census.json'
census=json.loads(blob(p)); assert blob(p)==Path(p).read_bytes()
rows=list(registry['windows'])
for name in ['dep-rust-alloc-01','dep-rust-core-01','dep-rust-std','dep-vendored-crates-01']:
 path='research/byte-windows/'+name+'.json'
 assert path in registry['shards']
 rows.extend(json.loads(blob(path))['windows'])
rows=[w for w in rows if w['id'].startswith('node115-rust-tls-rt-')]
assert Counter((w['start'],w['end'],w['target_body_sha256']) for w in rows)==Counter((r['start'],r['end'],r['target_body_sha256']) for r in census['records'])
data=Path('artifacts/node/115/hl-node').read_bytes();assert bp.digest(data)==census['target']['sha256']
text=next(s for s in sections(data) if s['name']=='.text')
raw=total=0
for w in rows:
 n=w['end']-w['start'];off=text['offset']+w['start']-text['address'];target=data[off:off+n]
 assert bp.digest(target)==w['target_body_sha256']
 s=w['source'];b=blob(s['path']);assert bp.digest(b)==registry['evidence_sha256'][s['path']]
 assert s['encoding']=='binary';source=b[s.get('offset',0):s.get('offset',0)+s.get('length',n)]
 assert len(source)==n and bp.digest(source)==s['body_sha256']
 reloc=[]
 if w.get('relocations'):
  ref=w['relocations'];b=blob(ref['path']);assert bp.digest(b)==registry['evidence_sha256'][ref['path']]
  reloc=json.loads(b)
  for key in ref['pointer']:reloc=reloc[key]
 result=bp.compare(source,target,reloc);assert result['relocation_qualified'];raw+=result['raw_equal'];total+=n
print(pin,len(rows),total,raw,len(rows)-raw)
PY
```

## Remaining integration blocker

After repair the six-test command passes five tests, including the new
corruptions. The disjointness test passes its original overlap and exact
registry-membership assertions, then fails the unchanged global coverage
check with `ValueError: Overlapping target windows would double count bytes`.
The only detected duplicate is outside this assignment:

- `node115-i3919-l1map-string-dedup-231a5e0`
- `node115-xcopy-231a5e0`

Both cover `0x231a5e0..0x231a796`. Their evidence belongs respectively to
`RE-010-i3919-exchange-l1map-string-dedup/bindings.json` and
`RE-001-node115-exact-copy-registration/strict.json`.
The coordinator must resolve that registry collision; this repair leaves it
visible. No full-suite green claim is made. Whole-node identity, function
ownership, helper/data closure and independent link reproduction remain open.

## Current-candidate diagnostic

A scoped diagnostic of the current 300 registry candidates reproduces the
same 164,115 bytes, 170 raw-equal bodies, and 300 qualified comparisons.
This is explicitly not a substitute for the unchanged global test gate.
It also rejects changed source and target hashes on a promoted candidate.
Reproduce without changing any registry files:

```sh
python3 -B - <<'PY'
import sys,json,copy
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,'tools');import byte_progress as bp
root=Path('.').resolve();reg=bp.load_registry(root)
reg['windows']=[w for w in reg['windows'] if w['id'].startswith('node115-rust-tls-rt-')]
components=json.loads((root/'research/components.json').read_text())['components']
with patch.object(bp,'load_registry',return_value=reg):
 rows=bp.load_coverage(root,'research/byte-windows.json',components)['windows']
assert len(rows)==300 and sum(r['bytes'] for r in rows)==164115
assert all(r['relocation_qualified'] and 'dependency' in r for r in rows)
print(len(rows),sum(r['bytes'] for r in rows),sum(r['raw_equal'] for r in rows))
for field in ('source','target_body_sha256'):
 bad=copy.deepcopy(reg)
 promoted=next(w for w in bad['windows'] if w.get('prior_candidate'))
 if field=='source':promoted['source']['body_sha256']='0'*64
 else:promoted[field]='0'*64
 try:
  with patch.object(bp,'load_registry',return_value=bad):bp.load_coverage(root,'research/byte-windows.json',components)
 except ValueError as e:print('promoted candidate corruption rejected:',field,str(e))
 else:raise AssertionError('accepted corrupted promotion')
PY
```

Observed errors are `Source body digest changed` and
`Target window digest/extent changed`. `make doctor` reports analysis ready
and exact rebuild not ready; required tools and rustc 1.95.0 are installed.
`make index fde-index` was run because `work/index` was absent: both authenticate
#115 and report 135,313 unique starts/FDE records, with no duplicate FDE starts.
`make verify` authenticated artifacts, imported files, source pins and packet
manifests before editing. Final checks also include the direct
`python3 -B research/work-items/RE-002-node115-rust-tls-runtime-census/census.py --verify`
replay and `git diff --check`. Final catalogue, full-suite and integration runs
remain with the coordinator.

Final `make verify` exited 0: authenticated artifacts and signatures,
39 imported files with all pinned source repositories, and 10,059 packet
manifests / 72,953 entries (2,651 grandfathered missing-file references).
The scoped `sha256sum -c MANIFEST.sha256` verified all 24 entries.
