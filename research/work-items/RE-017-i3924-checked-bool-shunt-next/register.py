'''Register GenericShunt::next of the checked (u64, bool) row collector at 0x4fea5c0.

The source and build are those of RE-001-node115-checked-bool-collect (checked.rs, build.sh).
Its replay.run() rebuilds them and checks this function, its relocation destinations, its LSDA
and the inclusive-bound control. This script keeps the compiled body and registers the window.

  python3 register.py --record OUT     rebuild, check, write bodies.bin and records.json
  python3 register.py --register OUT   rebuild, require identical files, register the window
  python3 register.py --check          committed body against node 115 (no build)
'''
import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SIBLING = Path('research/work-items/RE-001-node115-checked-bool-collect')
spec = importlib.util.spec_from_file_location('replay', SIBLING / 'replay.py')
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)

BIN, DOC = HERE / 'bodies.bin', HERE / 'records.json'
NEXT = 0x4fea5c0
SHARD = 'research/byte-windows/dep-rust-core-02.json'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def node_bytes(start, size):
    image = replay.prior.NODE.read_bytes()
    assert sha(image) == replay.prior.SHA
    elf = ELFFile(io.BytesIO(image))
    pos, = elf.address_offsets(start, size)
    return image[pos:pos + size]


def recheck(doc, raw):
    for r in doc['records']:
        size = r['end'] - r['start']
        body = raw[r['source_offset']:r['source_offset'] + size]
        assert sha(body) == r['source_body_sha256']
        native = node_bytes(r['start'], size)
        assert sha(native) == r['target_body_sha256']
        table = bytes.fromhex(r['lsda'])
        lsda = node_bytes(r['lsda_va'], len(table)) if table else b''
        m = replay.check(r['start'], body, r['relocations'], table, native, lsda)
        assert m == r['comparison']
        print(hex(r['start']), m)


def build(out):
    _, doc = replay.run(Path(out))
    h, = [x for x in doc['records'][0]['helpers'] if x['start'] == NEXT]
    raw = bytes.fromhex(h['source_hex'])
    assert sha(raw) == h['source_sha256'] and len(raw) == h['end'] - h['start'] == 220
    rec = dict(start=h['start'], end=h['end'], source_offset=0, symbol=h['symbol'],
               target_body_sha256=h['target_sha256'], source_body_sha256=h['source_sha256'],
               comparison=h['comparison'], relocations=h['relocations'],
               lsda_va=h['lsda_va'], lsda=h['lsda'], callers=[0x5b9e440, 0x5b9f8a0])
    return raw, dict(target_sha256=replay.prior.SHA, records=[rec])


def window(doc, i):
    r = doc['records'][i]
    a, end = r['start'], r['end']
    return dict(id=f'node115-i3924-checked-bool-shunt-next-{a:x}', component='action-wire',
                dependency='rust-core', target='node115', start=a, end=end,
                target_body_sha256=r['target_body_sha256'],
                label=f'core GenericShunt::next over the owning L1Map<u64, bool> iterator with a key-below-limit check, error tag 250 ({a:#x})',
                evidence=str(DOC),
                source_kind='rustc 1.95.0 ThinLTO build of RE-001-node115-checked-bool-collect/checked.rs (layout stand-in types)',
                source=dict(path=str(BIN), encoding='binary', length=end - a, offset=r['source_offset'],
                            body_sha256=r['source_body_sha256']),
                boundary_basis='Complete #115 FDE with 20-byte LSDA, called by the registered collector 0x5b9e440 and its copy 0x5b9f8a0',
                relocations=dict(path=str(DOC), pointer=['records', i, 'relocations']))


def main(argv):
    mode = argv[0]
    assert mode in ('--record', '--register', '--check')
    if mode == '--check':
        recheck(json.loads(DOC.read_text(), object_pairs_hook=_strict_object_pairs_267_0104), BIN.read_bytes())
        return
    raw, doc = build(argv[1])
    text = (json.dumps(doc, indent=2) + chr(10)).encode()
    if mode == '--record':
        BIN.write_bytes(raw)
        DOC.write_bytes(text)
        recheck(doc, raw)
        return
    assert BIN.read_bytes() == raw and DOC.read_bytes() == text
    recheck(doc, raw)
    reg = replay.load()
    windows = []
    for i in range(len(doc['records'])):
        w = window(doc, i)
        hits = [v for v in reg['windows'] if v['target'] == 'node115' and v['start'] < w['end'] and w['start'] < v['end']]
        assert hits in ([], [w]), hits
        windows.append(w)
    replay.upsert_windows(windows, shard=SHARD, evidence={str(DOC): sha(text), str(BIN): sha(raw)})
    print('registered', [hex(w['start']) for w in windows], 'in', SHARD)


if __name__ == '__main__':
    main(sys.argv[1:])
