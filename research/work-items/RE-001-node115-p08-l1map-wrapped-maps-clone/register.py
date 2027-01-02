"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-p08-l1map-wrapped-maps-clone/register.py          check only
  python3 -B research/work-items/RE-001-node115-p08-l1map-wrapped-maps-clone/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from packet_files import unchanged  # noqa: E402

ITEM = 'research/work-items/RE-001-node115-p08-l1map-wrapped-maps-clone'
SHARD = 'research/byte-windows/rust-alloc-p08-l1map-wrapped-maps-clone.json'
LABELS = {
    'clone': ('alloc (rustc 1.95.0 sysroot) derived Clone::clone of a 0x48-byte value: 16 copied bytes, then an L1Map and a '
              'BTreeMap behind newtypes (BTreeMap::clone and L1Map::clone inlined)'),
    'call_mut': ('alloc (rustc 1.95.0 sysroot) <&mut F as FnMut>::call_mut, the map_fold closure of a BTreeMap row collect '
                 'that clones (u64 key, 0x48-byte value) rows'),
}
ROWS = {0x5208e20: 'Value48((u64, u64), WrappedMap(L1Map<u64, u64>), WrappedTree(BTreeMap<u64, Bytes<12>>)); called by clone_subtree 0x52224e0',
        0x561a000: 'row (u64, Value48) as for 0x5208e20, value clone inlined; pushes into a Vec through 0x5628f00'}
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 16) of the probe program '
         'outside its relocation fields; the exception table and the referenced panic locations are equal and every '
         'operand resolves consistently')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text())
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        if not (hashlib.sha256(code).hexdigest() == r['source_body_sha256']):
            raise AssertionError()
        out.append({'id': 'node115-p08-wrapped-maps-%s-%x' % (f['kind'].replace('_', '-'), r['start']), 'label': '%s [stand-in row types: %s] (0x%x)' % (LABELS[f['kind']], ROWS[r['start']], r['start']),
                    'component': 'foundation', 'dependency': 'rust-alloc', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def foreign():
    """Rows other packets keep in this shard."""
    rows = json.loads(Path(SHARD).read_text())['windows'] if Path(SHARD).exists() else []
    return [w for w in rows if not w['evidence'].startswith(ITEM+'/') and not w['source']['path'].startswith(ITEM+'/')]


def main():
    shard = json.dumps({'schema_version': 1, 'windows': windows()+foreign()}, separators=(',', ':'), ensure_ascii=False)+'\n'
    digests = {ITEM+'/records.json': hashlib.sha256(Path(ITEM, 'records.json').read_bytes()).hexdigest(),
               ITEM+'/bodies.bin': hashlib.sha256(Path(ITEM, 'bodies.bin').read_bytes()).hexdigest()}
    if '--write' in sys.argv:
        Path(SHARD).write_text(shard)
        text = Path('research/byte-windows.json').read_text()
        reg = json.loads(text)
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        reg['evidence_sha256'].update(digests)
        style = {'indent': 2} if text.startswith('{\n') else {'separators': (',', ':')}
        Path('research/byte-windows.json').write_text(json.dumps(reg, ensure_ascii=False, **style)+'\n')
    reg = json.loads(Path('research/byte-windows.json').read_text())
    if not (unchanged(SHARD, shard.encode())):
        raise AssertionError('shard is stale')
    if not (SHARD in reg['shards'] and all(reg['evidence_sha256'].get(k) == v for k, v in digests.items())):
        raise AssertionError()
    print('windows', len(windows()), 'shard ok')


if __name__ == '__main__':
    main()
