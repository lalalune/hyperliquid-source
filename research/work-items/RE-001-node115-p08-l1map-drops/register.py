"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-p08-l1map-drops/register.py          check only
  python3 -B research/work-items/RE-001-node115-p08-l1map-drops/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

<<<<<<< HEAD
sys.path.insert(0, 'tools')
from packet_files import kept  # noqa: E402
=======
sys.path.insert(0, str(Path(__file__).resolve().parents[3]/'tests'))
from replaced_rows import packet_rows  # noqa: E402
>>>>>>> origin/main

ITEM = 'research/work-items/RE-001-node115-p08-l1map-drops'
SHARD = 'research/byte-windows/dep-rust-core-l1map-row-drops.json'
LABEL = ('core (rustc 1.95.0 sysroot) drop_in_place for (Vec<row>, L1Map<20-byte key, Vec<u64>>), dropped by '
         'order-book code [stand-in types]')
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function of the probe program outside its relocation '
         'fields; the exception table is equal and every operand resolves consistently')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text())
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        assert hashlib.sha256(code).hexdigest() == r['source_body_sha256']
        out.append({'id': 'node115-p08-row-map-drop-%x' % r['start'], 'label': LABEL+' (0x%x)' % r['start'],
                    'component': 'orderbook', 'dependency': 'rust-core', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def main():
    # Later packets keep rows for neighbouring functions in this shard; only this packet's rows are checked or rewritten.
    stored = json.loads(Path(SHARD).read_text())['windows'] if Path(SHARD).exists() else []
    others = [w for w in stored if w['evidence'] != ITEM+'/records.json']
    ids = {w['id'] for w in windows()}
    # A later packet may have replaced a row; it keeps this packet's row as prior_candidate.
    mine = packet_rows('.', [w for w in stored if w['id'] in ids], Path(ITEM).name)
    digests = {ITEM+'/records.json': hashlib.sha256(Path(ITEM, 'records.json').read_bytes()).hexdigest(),
               ITEM+'/bodies.bin': hashlib.sha256(Path(ITEM, 'bodies.bin').read_bytes()).hexdigest()}
    if '--write' in sys.argv:
        mine = windows()
        Path(SHARD).write_text(json.dumps({'schema_version': 1, 'windows': mine+others}, separators=(',', ':'),
                                          ensure_ascii=False)+'\n')
        text = Path('research/byte-windows.json').read_text()
        reg = json.loads(text)
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        reg['evidence_sha256'].update(digests)
        style = {'indent': 2} if text.startswith('{\n') else {'separators': (',', ':')}
        Path('research/byte-windows.json').write_text(json.dumps(reg, ensure_ascii=False, **style)+'\n')
    reg = json.loads(Path('research/byte-windows.json').read_text())
    live = {w['id']: w for w in json.loads(Path(SHARD).read_text())['windows']}
    assert all(w['id'] in live and kept(live[w['id']], w) for w in windows()), 'shard is stale'
    assert SHARD in reg['shards'] and all(reg['evidence_sha256'].get(k) == v for k, v in digests.items())
    print('windows', len(windows()), 'shard ok')


if __name__ == '__main__':
    main()
