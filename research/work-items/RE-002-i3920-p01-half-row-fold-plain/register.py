"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-002-i3920-p01-half-row-fold-plain/register.py          check only
  python3 -B research/work-items/RE-002-i3920-p01-half-row-fold-plain/register.py --write  rewrite shard and digests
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

ITEM = 'research/work-items/RE-002-i3920-p01-half-row-fold-plain'
SHARD = 'research/byte-windows/rust-core-i3920-p01-half-row-fold-plain.json'
WIDE = ('core (rustc 1.95.0 sysroot) <Map<slice::Iter<Row>, F> as Iterator>::fold of Vec::extend_trusted '
        '(SetLenOnDrop) for a collect() of 0x288-byte rows; F clones the [WideHalf; 2] head through '
        'Cloned::next_unchecked and copies the tail fields in place (no exchange of the u64 at +0x250/+0x258)')
ROWS = {0x294b670: 'called from 0x22f1582; element clone 0x296cfa0, guard drop 0x29e5650',
        0x4fce240: ('called from 0x5b01942; same compiled body as 0x294b670, but its element clone 0x50a8b10 '
                    '(1279 B) differs from 0x296cfa0 (1054 B); guard drop 0x50ef0b0')}
BASIS = ('Complete .eh_frame FDE equals the Rust 1.95.0 ThinLTO function (codegen-units = 16) of the probe program '
         'outside its relocation fields (memcpy GOT slot, element clone, guard drop, _Unwind_Resume)')


def windows(root=Path('.')):
    report = json.loads((root/ITEM/'records.json').read_text())
    blob = (root/ITEM/'bodies.bin').read_bytes()
    out = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        code = blob[f['source_offset']:f['source_offset']+f['length']]
        assert hashlib.sha256(code).hexdigest() == r['source_body_sha256']
        out.append({'id': 'node115-i3920-p01-half-row-fold-plain-%x' % r['start'], 'label': '%s [layout-equivalent stand-in row types; %s] (0x%x)' % (WIDE, ROWS[r['start']], r['start']),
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
<<<<<<< HEAD
    live = {w['id']: w for w in json.loads(Path(SHARD).read_text())['windows']}
    assert all(w['id'] in live and kept(live[w['id']], w) for w in windows()), 'shard is stale'
=======
    ids = {w['id'] for w in windows()}
    stored = [w for w in json.loads(Path(SHARD).read_text())['windows'] if w['id'] in ids]
    # A later packet may have replaced a row; it keeps this packet's row as prior_candidate.
    assert packet_rows('.', stored, Path(ITEM).name) == windows(), 'shard is stale'
>>>>>>> origin/main
    assert SHARD in reg['shards'] and all(reg['evidence_sha256'].get(k) == v for k, v in digests.items())
    print('windows', len(windows()), 'shard ok')


if __name__ == '__main__':
    main()
