# RE-002 #3929 · Replay the shared VecDeque shrink window

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static foundation dependency evidence for `rust-alloc`.

At `5961455595625ddc285cd39e835d9dd02e737fe6`, line 93 of
`tests/test_btree_layout_census_115.py` stopped the 234-window replay before
it compared the bodies (before.log). The same assertion failed on refreshed
base `c12e2ccc9245e0cda98f7b69a3dacf2b29322ac4`. It required every second
promotion to come from the sysroot peer packet. All 22 peer placements survive.
One of the 36 shared windows also has a second promotion through storage wave 4.
The test checks this chain separately and binds recovered source and target
hashes to each census record. No placement or mask changed.

## Evidence

ELF VA [0x24d2dd0, 0x24d2f17) spans 327 bytes in the FDE table. Census
record 72 and archive-admission record 8 have identical source bytes and
eight four-byte relocation fields (301 raw equal). Wave 4 comparison record
67 places seven fields (323 raw equal). The remaining PLT32 operand at +315
is the displacement of the call at 0x24d2f0a to 0x24888d0. Archive binding
information identifies a shrink guard drop. Observing that destination does
not predict it independently. Independent linkage of that helper remains open.
No new byte credit, type identity, full ELF equivalence or gate claim.

## Reproduce from repository root

Python 3.12.3, GNU objdump 2.42. Run the first test before and after the
patch. Final replay base for after.log and proof.log was
`2ae684a4af2ca88ecd9ef51fa0b6f50b452ef84a`. The two related commands produced after.log together with
the patched census test (the final storage self-test repeats the suite's
controls). Checkout prefixes are redacted from before.log and cargo.log.

```sh
D=research/work-items/RE-002-node115-btree-layout-census
python3 tests/test_btree_layout_census_115.py -v
python3 -m unittest -v tests/test_audit_i8597_sysroot_peer_relocations_115.py tests/test_storage_i3910_relocations_wave4_115.py
python3 research/work-items/RE-009-i3910-storage-relocations-wave4/rebuild.py --self-test
```

The optional library check failed during offline workspace resolution for
the binary member (`tikv-jemallocator`, cargo.log). Only the committed
rustc 1.95.0 bodies were compared. No fresh pinned build ran here.

```sh
cargo +stable -V
rustc +stable -V
cargo +stable check --locked --offline --manifest-path "$D/harness/Cargo.toml" --target-dir work/re002-3929/target -p hl_btl_lib
```

For proof.log, use the index from `make index fde-index`. The five mutations
affect only the in-memory registry.

```sh
sha256sum artifacts/node/115/hl-node
grep -E '0x24888d0|0x24d2dd0' work/index/node-115-fde.tsv
objdump -d -M intel --start-address=0x24d2f0a --stop-address=0x24d2f17 artifacts/node/115/hl-node
python3 - <<'PY'
from tests.test_btree_layout_census_115 import BTreeLayoutCensus115Tests as Case, ROOT, byte_progress, sha
Case.setUpClass()
test = Case('test_windows_registered_and_qualified')
w = next(w for w in test.registry['windows'] if w['start'] == 0x24d2dd0)
archive = w['prior_candidate']
layout = archive['prior_candidate']
target = test.read(w['start'], w['end'] - w['start'])
assert sha(target) == w['target_body_sha256']
print('target', sha(target))
import json
for row in (layout, archive, w):
    src = row['source']
    data = (ROOT / src['path']).read_bytes()
    if src['encoding'] == 'hex':
        data = bytes.fromhex(data.decode())
    body = data[src['offset']:src['offset'] + len(target)]
    assert sha(body) == src['body_sha256']
    ref = row['relocations']
    rels = json.loads((ROOT / ref['path']).read_bytes())
    for key in ref['pointer']:
        rels = rels[key]
    print(row['id'], sha(body), 'mask offsets', [r['offset'] for r in rels])
    print(byte_progress.compare(body, target, rels))
for obj, key, bad in [(w, 'evidence', 'wrong'), (archive, 'evidence', 'wrong'),
                      (archive['source'], 'body_sha256', '0'*64), (w, 'end', w['end']+1),
                      (layout, 'target_body_sha256', '0'*64)]:
    original = obj[key]
    obj[key] = bad
    with test.assertRaises(AssertionError):
        test.test_windows_registered_and_qualified()
    obj[key] = original
    print('rejected', key, 'in', obj.get('id', obj.get('path')))
test.test_windows_registered_and_qualified()
print('restored replay OK')
PY
```
