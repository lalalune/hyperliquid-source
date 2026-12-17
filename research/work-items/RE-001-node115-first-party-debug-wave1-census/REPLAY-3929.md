# RE-001 #3929: replay repair on Linux x86-64

Target: node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repair base: `fb902e17b6a05d0b0f6a9669987d044804705360`.
Reported failing suite pin: `7b56eb223`.

## Observed blocker

The requested unittest initially failed because the fresh checkout lacked
`work/index/node-115-fde.tsv`. `make index fde-index` generated the absent
indexes from the authenticated target (135,313 starts and FDE records).
The next run reproduced the substantive failure:

```
RuntimeError: overlap with sibling packet RE-007-node115-dex-registry-cgu-unwind-identity: 0x2773750..0x2773769 vs 0x2773750..0x2773769
```

The original recursive interval collector discards record identity. It interprets
an unwind record referencing this census's existing `window_id` as a new code
claim. The complete tagged-sibling scan found exactly 36 overlapping records,
all in that packet's `records.json`, all exact ranges, with no partial overlaps.
They reference this census's 36 dex-registry windows (900 bytes, 756 raw-equal).
Their target-body hashes, ranges, sizes and FDE ranges match the freshly rebuilt,
target-checked census records. No new code coverage is established.

The scoped test, original verifier, `windows.json` and sibling `records.json`
are byte-identical at the reported pin and repair base. The original verifier's
overlap check also fails with the registry extracted from `7b56eb223`.
Registry SHA-256 values:

- `7b56eb223`: `1f4c03c2b9a62d95351bbff13a905001d0dd6230f2ed2bbb9b9ae33713aa1e6e`
- repair base: `13f7478bd1d00cbbfa84439973729a395418d02c798b8773d27a15df60ebd1f1`
- unchanged sibling records: `eed4f90eccc36646ed22dd44989c2d06bb6c3dc1fbaada713bc4ecdc66a87f26`

The 812 registry rows at the census starts reside in 16 `fp-*.json` shards.
Reading every shard listed by each revision confirms those 812 complete rows
are identical at the reported pin and repair base; there are no newer
promotions of these windows. The historical verifier scans inline registry
rows, not registry shards; that pre-existing scope limitation is unchanged.

## Repair and controls

Only the known unwind packet's `records.json` receives reference handling.
Before separating a reference from competing code intervals, verify schema,
work-item and target identity, component, unique known census ID, exact extent,
size, FDE range and target-body hash against rebuilt census records. Retain all
other rows and nested interval claims for the existing overlap scan. Neither
an exact address match alone nor an arbitrary packet name exempts a claim.

The original four negative controls remain unchanged. The scoped unittest adds
11 controls through the real overlap scanner: corrupt target digest, schema,
component, ID, end address, size, FDE range or target-body hash; duplicate
reference; unrelated exact claim; nested overlap. All are rejected. Authentic
references pass and the input document remains unmodified.

## Reproduction and results

Commands run through the authorized remote controller in `/home/user/jobs/5`:

```
make doctor
make verify
make index fde-index
python3 -B -m unittest discover -s tests -p test_first_party_debug_wave1_census_115.py -v
python3 -B research/work-items/RE-001-node115-first-party-debug-wave1-census/verify.py --rebuild --self-test
git diff --check
```

The scoped suite passes five tests. Fresh rustc 1.95.0 ThinLTO reconstruction
retains 812/812 relocation-qualified windows, 24,816 bytes, 21,087 raw-equal
bytes and all four original negative-control rejections. `make doctor` reports
analysis-ready; exact whole-node rebuild remains unavailable. `make verify`
authenticates inputs/imports and packet manifests.

To repeat the pinned-registry replay without changing tracked evidence:

```python
import importlib.util, json, subprocess, tempfile
from pathlib import Path
p = Path('research/work-items/RE-001-node115-first-party-debug-wave1-census')
spec = importlib.util.spec_from_file_location('replay', p / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    registry = Path(tmp) / 'registry.json'
    registry.write_bytes(subprocess.check_output([
        'git', 'show', '7b56eb223:research/byte-windows.json']))
    m.BYTE_WINDOWS_JSON = registry
    live, bodies = m.build_records(rebuild=True)
    recorded = json.loads((p / 'windows.json').read_text())
    m.verify_records_against_live(recorded, live, (p / 'bodies.bin').read_bytes(), bodies)
    assert m.run_negative_controls(recorded, live, bodies) == 4
```

This replay passed with the original registry and the current sibling tree;
the relevant sibling records are identical at the original pin. This is not a
claim that the entire historical sibling tree was restored. Original evidence,
compiled bodies, Rust source, census numbers and acceptance criteria remain
unchanged. Reference validation does not establish the sibling's CIE/program/
LSDA equivalence, helper closure, whole-ELF equivalence or new completion gates.
Captured code was never executed. Full suite, catalogue and integration runs
remain the coordinator's responsibility.
