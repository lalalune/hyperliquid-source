"""Re-derive the claims of this packet from the pinned node #115 binary and the committed files (static, no rebuild).

census.py is the unchanged search/verify/register script of RE-002-node115-partial-sibling-bodies (run here on a newer
registry). This script adds the controls:
  1. census.verify() on census.json: complete FDE extents (window and sibling), target digest, relocation-qualified
     comparison with the reused body, the same body qualified at the sibling, recorded destination equality counts;
  2. per record: three one-byte mutations of the reused body outside relocation fields are rejected; the replaced
     candidate (prior_candidate in the registry) is still not relocation-qualified, with the recorded difference count;
  3. registry: each row points at census.json and the reused body, with the record's relocation pointer;
  4. edited records (moved/missing relocation, shortened extent, wrong source offset or counts) are rejected.
"""
import copy, json, runpy, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry  # noqa: E402

HERE = Path(__file__).resolve().parent
REL = HERE.relative_to(Path.cwd().resolve()).as_posix()
m = runpy.run_path(str(HERE / 'census.py'))
EXPECT = {"windows": 3, "bytes": 606, "raw_equal_bytes": 555, "relocations": 14, "equal_destinations": 8,
          "replaced_differences": 84, "distinct_bodies": 3, "rust-core": 1, "vendored-crates": 2}


def main():
    doc = json.loads((HERE / 'census.json').read_bytes())
    total = m['verify'](doc)
    assert total == EXPECT, total
    data, shift, _, _ = m['node']()
    live = {w['id']: w for w in load_registry('.')['windows']}
    stats = dict(mutation_rejections=0, replaced_still_partial=0, registry_rows=0, edit_rejections=0)
    for i, r in enumerate(doc['records']):
        a, b = r['start'], r['end']; n = b - a; T = data[a + shift:b + shift]
        src = m['body'](dict(path=r['source_path'], encoding=r['source_encoding'], offset=r['source_offset'], length=n,
                             body_sha256=r['source_body_sha256']), n)
        masked = set()
        for x in r['relocations']: masked |= set(range(x['offset'], x['offset'] + 4))
        free = [k for k in range(n) if k not in masked]
        for k in (free[0], free[len(free) // 2], free[-1]):
            mut = bytearray(src); mut[k] ^= 1
            assert not compare(bytes(mut), T, r['relocations'])['relocation_qualified'], (hex(a), k)
            stats['mutation_rejections'] += 1
        row = live[r['id']]
        assert row['evidence'] == REL + '/census.json' and row['source']['body_sha256'] == r['source_body_sha256'], r['id']
        assert row['source']['offset'] == r['source_offset'] and row['relocations']['pointer'] == ['records', i, 'relocations']
        stats['registry_rows'] += 1
        old = row['prior_candidate']
        assert old['source']['body_sha256'] == r['replaced_source_body_sha256'], r['id']
        res = compare(m['body'](old['source'], n), T, m['relocations'](old) or [])
        assert not res['relocation_qualified'] and len(res['non_relocation_difference_offsets']) == r['replaced_differences'], r['id']
        stats['replaced_still_partial'] += 1
    edits = (lambda r: r['relocations'][0].update(offset=r['relocations'][0]['offset'] + 1),
             lambda r: r['relocations'].pop(), lambda r: r.update(end=r['end'] - 1),
             lambda r: r.update(source_offset=r['source_offset'] + 1),
             lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1),
             lambda r: r.update(equal_destinations=r['equal_destinations'] + 1))
    for k in range(len(doc['records'])):
        for edit in edits:
            d = copy.deepcopy(doc); edit(d['records'][k])
            try:
                m['verify'](d)
            except (ValueError, TypeError, KeyError):
                stats['edit_rejections'] += 1; continue
            raise AssertionError(('edit accepted', k))
    print(json.dumps({**total, **stats}, sort_keys=True))


if __name__ == '__main__':
    main()
