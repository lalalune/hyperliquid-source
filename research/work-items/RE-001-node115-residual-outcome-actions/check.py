"""RE-001 #3929. Resolve the alternate OutcomeDeployOperation clone and permission writers."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path('research/work-items')
clone = runpy.run_path(str(ITEMS/'RE-010-i3919-exchange-vote-outcomes/census.py'))
perm = runpy.run_path(str(ITEMS/'RE-001-node115-outcome-sub-deployer-rmp/census.py'))
from byte_progress import compare
import vaults_registry_i3925 as registry

sha = perm['sha']
OP, BORROW, OWN = 0x2938c20, 0x2d1bd20, 0x2d1c2c0
NAMES = ['OutcomeDeployOperation clone for VoteGlobalAction tag 104',
         'SetSubDeployerInput MessagePack borrowed fallible buffer',
         'SetSubDeployerInput MessagePack owned Vec']
BIND = {
    0x3d4f6d0: 0x25e7670, 0x3d50270: 0x25e7940, 0x41c6110: 0x25e8750, 0x41c6610: 0x25e8bf0,
    0x3c0b9e0: 0x275bf40, 0x3c0bab0: 0x275c1f0, 0x3d52310: 0x25eab50, 0x43bd910: 0x231e050,
    0x43bd550: 0x231dc90, 0x64e4d08: 0x64e4d08, 0x7db359: 0x616a93, 0x459fa4: 0x459fa4,
    0x7db360: 0x616a9a, 0x7b375c: 0x5f572c, 0x7b3770: 0x5f5754, 0x7bab00: 0x5f6bf3,
    0x7bab2c: 0x5f6c1f, 0x7bab48: 0x5f6c3b, 0x7bab6d: 0x5f6c60, 0x7bab7a: 0x5f6c6d,
    0x7bab38: 0x5f6c2b,
}
CALLS = [(0x285c300, 0x285c426, OP), (0x2936420, 0x29366a6, OP),
         (0x2902a60, 0x2902c31, 0x226fb50),
         (0x226fb50, 0x226fc3f, BORROW), (0x226fb50, 0x226fc79, BORROW),
         (0x226fb50, 0x226fd7d, BORROW), (0x226fb50, 0x226fdab, OWN),
         (0x2272c10, 0x2272cff, OWN), (0x2272c10, 0x2272d39, OWN),
         (0x2272c10, 0x2272e3d, OWN), (0x2272c10, 0x2272e6b, OWN)]


def operation(left, right):
    c = clone['c']
    im = c.load_image(expected=c.TARGET)
    rows = {r['start']: r for r in c.eh_frame_records(im.blob)[1]}
    a = clone['read_build'](left)
    if not (left.resolve() != right.resolve() and a == clone['read_build'](right)):
        raise AssertionError()
    functions, jumps, locs, sizes = a
    read = lambda va, n: clone['raw'](im, va, n)
    for loc, filename in locs.values():
        if not (loc == read(0x64304c0, 24) and filename == read(0x4449e9, 91)):
            raise AssertionError()
        if not (filename.endswith(b'btree/map.rs\0')):
            raise AssertionError()
    fn = functions[clone['OP']]
    name, body, ops = fn[:3]
    if not (len(body) == 3984 and clone['OTHER'] == OP):
        raise AssertionError()
    c.FIELDS[OP] = list(clone['fields'](OP, ops))
    record = c.check(im, rows, OP, fn)
    record['source_offset'] = 0
    record['slots'] = c.slots(im)
    record['callees'] = []
    for off, (role, dest) in sorted(clone['DIRECT'][OP].items()):
        original = clone['DIRECT'][clone['OP']][off][1]
        record['callees'].append(dict(offset=off, role=role, dest=dest,
                                      target=rows[dest]['end']-dest,
                                      source=sizes.get((clone['OP'], original))))
    table = 0x5fe058
    expected = struct.pack('<13i', *(OP+o-table for o in jumps))
    if not (all(0 <= o < len(body) for o in jumps) and read(table, 52) == expected):
        raise AssertionError()
    for i in range(13):
        wrong = bytearray(expected)
        wrong[i*4] ^= 1
        if not (wrong != read(table, 52)):
            raise AssertionError()
    record['switch'] = dict(base=table, offsets=jumps, table_hex=expected.hex())
    dispatch = read(0x293642f, 35)
    arm = read(0x293669c, 45)
    if not (dispatch.hex() == '488b064883e814b94d000000480f43c84889fb488d055378ccfd48630c884801c1ffe1'):
        raise AssertionError()
    base = 0x2936449 + struct.unpack_from('<i', dispatch, 22)[0]
    if not (base == 0x5fdc9c and base+struct.unpack('<i', read(base+4*(104-20), 4))[0] == 0x293669c):
        raise AssertionError()
    if not (arm.hex() == ('4883c6084989e64c89f7e875250000488d7b08bab00000004c89f6ff154b8eba03'
                         '48c70368000000e9e20e0000')):
        raise AssertionError()
    record['vote'] = dict(table=base, dispatch_hex=dispatch.hex(), arm_hex=arm.hex())
    return record, body


def place(t, image, source, body, addr):
    target = t.read(addr, t.fde[addr]-addr)
    if not (len(target) == len(body) and sha(body) == source['source_body_sha256']):
        raise AssertionError()
    placed = bytearray(body)
    refs = source['relocations']
    links = []
    for f, link in zip(refs, source['bindings'], strict=True):
        off = f['offset']
        dest = BIND[int(link['dest'], 16)]
        if not (body[off:off+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into('<i', placed, off, dest-addr-off-4)
        if 'literal' in link:
            label = link['literal'].encode()
            if not (link['offset_in_literal'] == f['addend']+4):
                raise AssertionError()
            if not (t.read(dest-link['offset_in_literal'], len(label)) == label):
                raise AssertionError()
        elif 'offsets' in link:
            if not (len(link['offsets']) == 5):
                raise AssertionError()
            for i, offset in enumerate(link['offsets']):
                if not (dest+struct.unpack('<i', t.read(dest+4*i, 4))[0] == addr+offset):
                    raise AssertionError()
        elif dest == 0x64e4d08:
            if not (f['kind'] == 9 and t.rela[dest] == (8, 0, 0x2eabb50)):
                raise AssertionError()
        else:
            if not (f['kind'] == 4 and dest in t.fde and target[off-1] == 232):
                raise AssertionError()
        links.append(dict(link, dest=hex(dest), operand=target[off:off+4].hex()))
    stats = compare(body, target, refs)
    if not (stats['relocation_qualified'] and placed == target):
        raise AssertionError()
    if not (placed != target[:-1] and placed != target+b'\0'):
        raise AssertionError()
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (bad != placed):
            raise AssertionError()
    frame = image.frame(addr)
    if not (frame['range'] == len(target) and frame['lsda'] is None):
        raise AssertionError()
    if not (source['frame'] == dict(cie=frame['cie'].hex(), cfa=frame['cfa'].hex())):
        raise AssertionError()
    print(hex(addr), stats['raw_equal_bytes'], 'raw', stats['non_relocation_bytes'], 'outside',
          len(refs), 'fields, placed', len(body))
    return dict(start=addr, end=t.fde[addr], symbol=source['symbol'], frame=source['frame'],
                source_body_sha256=sha(body), target_body_sha256=sha(target), relocations=refs,
                comparison=stats, bindings=links)


def check(left, right, root):
    print('node #115', perm['reader'].SHA)
    op, blob = operation(left, right)
    src, doc = perm['check'](root/'a')
    if not ((src, doc) == perm['check'](root/'b')):
        raise AssertionError()
    t = perm['reader'].Target()
    image = perm['unwind'].Image(t.b, perm['unwind'].TARGET_NAMES)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent, pc, dest in CALLS:
        buf = t.read(parent, t.fde[parent]-parent)
        if not ((pc, 5, 'call', hex(dest)) in md.disasm_lite(buf, parent)):
            raise AssertionError()
    parent = 0x293a800
    buf = t.read(parent, t.fde[parent]-parent)
    if not ((0x293a973, 5, 'jmp', hex(OP)) in md.disasm_lite(buf, parent)):
        raise AssertionError()
    op['tail_jump'] = [parent, 0x293a973, OP]
    arm = OP+op['switch']['offsets'][12]
    if not (arm == 0x2938e7f):
        raise AssertionError()
    if not (t.read(arm+17, 11).hex() == '4b8d04bf4d8d34874d01fe'):
        raise AssertionError()
    if not (t.read(0x2938ee1, 4) == bytes.fromhex('4983c416')):
        raise AssertionError()
    if not (t.read(0x2938eea, 4) == bytes.fromhex('4883c116')):
        raise AssertionError()
    records = [op]
    for addr, r in zip([BORROW, OWN], doc['records'], strict=True):
        off = r['source_offset']
        new = place(t, image, r, src[off:off+r['end']-r['start']], addr)
        new['source_offset'] = len(blob)+off
        records.append(new)
    helpers = []
    for original in (0x3c0b9e0, 0x3c0bab0):
        r = doc['helpers'][hex(original)]
        helpers.append(place(t, image, r, bytes.fromhex(r['source_hex']), BIND[original]))
    ledger = ITEMS/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    for r in records:
        line, = [s.split('\t') for s in ledger.read_text().splitlines() if s.startswith(hex(r['start'])+'\t')]
        if not (not line[-1] and int(line[1], 16) == r['end']):
            raise AssertionError()
    return dict(target_sha256=doc['target_sha256'], callers=CALLS, records=records,
                uncredited_variants=helpers), blob+src


def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    path = str(HERE/'comparison.json')
    existing = registry.load()['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-outcome-actions-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(id=key, component='action-wire', target='node115',
                            label=f'{NAMES[i]} ({a:#x})', start=a, end=r['end'],
                            target_body_sha256=r['target_body_sha256'],
                            source_kind='Rust 1.95.0 ThinLTO derived '+('Clone' if i == 0 else 'Serialize'),
                            boundary_basis='Whole FDE, direct callers, STT_FUNC and matching unwind',
                            source=dict(path=str(HERE/'bodies.bin'), encoding='binary',
                                        offset=r['source_offset'], length=r['end']-a,
                                        body_sha256=r['source_body_sha256']),
                            evidence=path, relocations=dict(path=path, pointer=['records', i, 'relocations'])))
    for path, data in files.items():
        path.write_bytes(data)
    registry.upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json',
                            evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == '__main__':
    if not (__debug__ and sys.argv[4:] in ([], ['--register'])):
        raise AssertionError()
    doc, blob = check(*map(Path, sys.argv[1:4]))
    files = {HERE/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), HERE/'bodies.bin': blob}
    if sys.argv[4:]:
        register(doc, files)
    else:
        for path, data in files.items():
            if not (path.read_bytes() == data):
                raise AssertionError()
