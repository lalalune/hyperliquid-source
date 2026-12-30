"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-002-node115-p07-half-row-map-fold/register.py          check only
  python3 -B research/work-items/RE-002-node115-p07-half-row-map-fold/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
from packet_files import kept  # noqa: E402

ITEM = 'research/work-items/RE-002-node115-p07-half-row-map-fold'
SHARD = 'research/byte-windows/rust-core-p07-half-row-map-fold.json'
NARROW = ('core (rustc 1.95.0 sysroot) <Map<slice::Iter<Row2>, F> as Iterator>::fold of Vec::extend_trusted '
          '(SetLenOnDrop) for a collect() of 0x278-byte rows; F clones the [Half; 2] head through '
          'Cloned::next_unchecked and swaps the two u64 at +0x240/+0x248')
WIDE = ('core (rustc 1.95.0 sysroot) <Map<slice::Iter<Row>, F> as Iterator>::fold of Vec::extend_trusted '
        '(SetLenOnDrop) for a collect() of 0x288-byte rows; F clones the [WideHalf; 2] head through '
        'Cloned::next_unchecked and swaps the two u64 at +0x250/+0x258')
ROWS = {0x294b130: 'called from 0x2370d32; element clone 0x296d3c0, guard drop 0x29e3a80',
        0x294ba70: 'called from 0x22f0a62; element clone 0x296cfa0, guard drop 0x29e5650',
        0x4fcef30: ('called from 0x5b02324; same compiled body as 0x294b130, but its element clone 0x50a8630 '
                    '(1239 B) differs from 0x296d3c0 (1022 B); guard drop 0x50eeea0'),
        0x4fceb70: ('called from 0x5b030e2; same compiled body as 0x294ba70, but its element clone 0x50a8b10 '
                    '(1279 B) differs from 0x296cfa0 (1054 B); guard drop 0x50ef0b0')}
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 16) of the probe program '
         'outside its relocation fields (memcpy GOT slot, element clone, guard drop, _Unwind_Resume)')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text(encoding="utf-8"))
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        assert hashlib.sha256(code).hexdigest() == r['source_body_sha256']
        out.append({'id': 'node115-p07-half-row-fold-%x' % r['start'], 'label': '%s [layout-equivalent stand-in row types; %s] (0x%x)' % (WIDE if '3RowE' in f['symbol'] else NARROW, ROWS[r['start']], r['start']),
                    'component': 'foundation', 'dependency': 'rust-core', 'target': 'node115',
                    'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                    'source': {'path': ITEM+'/bodies.bin', 'encoding': 'binary', 'offset': f['source_offset'],
                               'length': f['length'], 'body_sha256': r['source_body_sha256']},
                    'source_kind': 'sysroot-crate rebuild', 'boundary_basis': BASIS,
                    'evidence': ITEM+'/records.json',
                    'relocations': {'path': ITEM+'/records.json', 'pointer': ['records', i, 'relocations']}})
    return out


def foreign():
    """Rows other packets keep in this shard."""
    rows = json.loads(Path(SHARD).read_text(encoding="utf-8"))['windows'] if Path(SHARD).exists() else []
    return [w for w in rows if not w['evidence'].startswith(ITEM+'/') and not w['source']['path'].startswith(ITEM+'/')]


def main():
    shard = json.dumps({'schema_version': 1, 'windows': windows()+foreign()}, separators=(',', ':'), ensure_ascii=False)+'\n'
    digests = {ITEM+'/records.json': hashlib.sha256(Path(ITEM, 'records.json').read_bytes()).hexdigest(),
               ITEM+'/bodies.bin': hashlib.sha256(Path(ITEM, 'bodies.bin').read_bytes()).hexdigest()}
    if '--write' in sys.argv:
        Path(SHARD).write_text(shard, encoding="utf-8")
        text = Path('research/byte-windows.json').read_text(encoding="utf-8")
        reg = json.loads(text)
        if SHARD not in reg['shards']:
            reg['shards'].append(SHARD)
        reg['evidence_sha256'].update(digests)
        style = {'indent': 2} if text.startswith('{\n') else {'separators': (',', ':')}
        Path('research/byte-windows.json').write_text(json.dumps(reg, ensure_ascii=False, **style)+'\n', encoding="utf-8")
    reg = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    live = {w['id']: w for w in json.loads(Path(SHARD).read_text(encoding="utf-8"))['windows']}
    assert all(w['id'] in live and kept(live[w['id']], w) for w in windows()), 'shard is stale'
    assert SHARD in reg['shards'] and all(reg['evidence_sha256'].get(k) == v for k, v in digests.items())
    print('windows', len(windows()), 'shard ok')


if __name__ == '__main__':
    main()
