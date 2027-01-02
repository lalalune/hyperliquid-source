"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-p08-l1map-ring-folds/register.py          check only
  python3 -B research/work-items/RE-001-node115-p08-l1map-ring-folds/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from packet_files import unchanged  # noqa: E402

ITEM = 'research/work-items/RE-001-node115-p08-l1map-ring-folds'
SHARD = 'research/byte-windows/dep-rust-core-l1map-ring-folds.json'
LABEL = ('core (rustc 1.95.0 sysroot) Cloned<vec_deque::Iter>::fold into VecDeque::write_iter, '
         'from VecDeque::clone inside L1Map::clone [stand-in row types]')
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 1) of the probe program '
         'outside its relocation fields; the exception table and the referenced panic location are equal and every '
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
        out.append({'id': 'node115-p08-ring-fold-%x' % r['start'], 'label': LABEL+' (0x%x)' % r['start'],
                    'component': 'foundation', 'dependency': 'rust-core', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def foreign():
    """Rows other packets keep in this shard (RE-001-ring-clones-38dd950 moves its rust-core rows here)."""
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
