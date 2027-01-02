"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-p08-l1map-pair-drop/register.py          check only
  python3 -B research/work-items/RE-001-node115-p08-l1map-pair-drop/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from packet_files import unchanged  # noqa: E402

ITEM = 'research/work-items/RE-001-node115-p08-l1map-pair-drop'
SHARD = 'research/byte-windows/dep-rust-core-l1map-pair-drop.json'
LABEL = ('core (rustc 1.95.0 sysroot) drop_in_place for an L1Map row of a word key and two L1Maps of 0x60-byte '
         'rows [stand-in types]')
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function of the probe program outside its relocation '
         'fields at one codegen unit; the exception table is equal and every operand resolves consistently')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text())
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        if not (hashlib.sha256(code).hexdigest() == r['source_body_sha256']):
            raise AssertionError()
        out.append({'id': 'node115-p08-pair-drop-%x' % r['start'], 'label': LABEL+' (0x%x)' % r['start'],
                    'component': 'foundation', 'dependency': 'rust-core', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def main():
    shard = json.dumps({'schema_version': 1, 'windows': windows()}, separators=(',', ':'), ensure_ascii=False)+'\n'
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
    print('windows', len(json.loads(shard)['windows']), 'shard ok')


if __name__ == '__main__':
    main()
