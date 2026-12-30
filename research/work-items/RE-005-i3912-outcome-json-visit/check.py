"""Typed VoteGlobalAction drop, cursor bindings and controls for RE-005 #3912."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError('replay requires assertions')
P = Path(__file__).resolve().parent
PACKETS = P.parent
shared = runpy.run_path(str(PACKETS / 'RE-005-i3912-json-outcome-readers/check.py'))
R, I, U, F, OBJ = (shared[k] for k in ('R', 'I', 'U', 'frames', 'OBJ'))
DIS = Cs(CS_ARCH_X86, CS_MODE_64)
DIS.detail = True
FREE, UNWRAP = 0x64df4a0, 0x64df830
# Drop -> (parent, .rodata jump table, FDE, independent two-CGU peer group)
DROPS = {0x230e5f0: (0x230d620, 0x5ea480, 0xcfe538, 12),
         0x59553f0: (0x5954700, 0x9377b8, 0xfba1b0, 10)}
PARENT = 'drop_in_place$LT$node115_alt_trading_action_deserialize..vote_global..VoteGlobalAction$GT$'
CHILD = 'drop_in_place$LT$node115_alt_trading_action_deserialize..vote_global..SetUsdcEvmContract$GT$'


def frame(path, name, raw):
    (_, body, _, cie, cfi, lsda), = [
        v for v in U.object_frames(OBJ.Object(path.read_bytes()), {len(raw)}) if v[0] == name]
    assert body == raw
    return [cie.hex(), cfi.hex(), lsda.hex() if lsda else None]


def source(path, name, body, ops):
    return dict(name=name, sha256=R.digest(body), body=body.hex(), frame=frame(path, name, body),
                fields=[f for f, _ in ops], refs=[list(w) for _, w in ops])


def instances(folder, prefix):
    defs = {}
    for path in sorted(folder.glob(prefix + '*.rcgu.o')):
        for n, b, ops in R.read_object(path)[0]:
            defs.setdefault(n, []).append((path, n, b, ops))
    return defs


def single(defs, token):
    name, = [n for n in defs if token in n]
    first, *others = defs[name]
    assert all(v[1:] == first[1:] for v in others)
    return first


def drop_probe(folder):
    defs = instances(folder, 'vote_drop.vote_drop.')
    path, name, body, ops = single(defs, CHILD)
    dest, = [v for q, (k, v) in ops if q['kind'] == 4 and k == 'symbol']
    assert 'dying_next' in dest
    (cursor,) = defs[dest]
    helper = source(*cursor)
    if len(cursor[2]) == 938:
        helper['locations'] = shared['base']['data_refs'](folder, dest, [911, 926])
    return source(path, name, body, ops), helper


def collect(out):
    defs = instances(out / 'reference', 'vote_json.vote_json.')
    parent = source(*single(defs, PARENT))
    short = source(*single(defs, CHILD))
    primary, short_cursor = drop_probe(out / 'primary')
    peer, cursor = drop_probe(out / 'peer')
    return dict(target_sha256=R.SHA, parent=parent, primary=primary, peer=peer,
                cursor=cursor, short=short, short_cursor=short_cursor)


def fields(row):
    b = bytes.fromhex(row['body'])
    assert R.digest(b) == row['sha256']
    return b


def body_check(a, row):
    b, t = fields(row), I.body(a)
    fr = F.get(a)
    assert len(b) == len(t) == fr['size']
    raw = [bytes.fromhex(v) if v else None for v in row['frame']]
    assert U.compare(fr, F.read, *raw) == 0
    assert I.pointers[U.PERSONALITY_SLOT] == U.PERSONALITY
    cells = shared['operands'](DIS, b) & shared['operands'](DIS, t)
    rel = row['fields']
    m = R.compare(b, t, rel)
    assert m['relocation_qualified']
    assert not R.compare(bytes([b[0] ^ 1]) + b[1:], t, rel)['relocation_qualified']
    assert not R.compare(b, t, rel[1:])['relocation_qualified']
    assert not U.same_text(b[:-1], bytes(len(b)), t)
    print('FDE', hex(a), hex(I.ends[a]), hex(fr['fde']), 'raw', m['raw_equal_bytes'],
          'fixed', m['non_relocation_bytes'], 'source', R.digest(b), 'target', R.digest(t),
          'CIE CFI LSDA', *(len(x or b'') for x in raw))
    for q, ref in zip(rel, row['refs'], strict=True):
        o = q['offset']
        assert o in cells and b[o:o+4] == bytes(4) and q['width'] == 4 and q['addend'] == -4
        assert R.refers(I, a, o, ref) is not False
        print('field', o, q['kind'], hex(I.operand(a, o)), ref[1] if ref[0] == 'symbol' else ref[0])
    return m


def placed(a, row, dest):
    code = bytearray(fields(row))
    assert [q['offset'] for q in row['fields']] == list(dest)
    for o, s in dest.items():
        struct.pack_into('<i', code, o, s - 4 - a - o)
    assert code == I.body(a)
    for o in dest:
        bad = code.copy()
        bad[o] ^= 1
        assert bad != I.body(a)
    print('placed', hex(a), len(code), R.digest(code), 'individual binding mutations rejected', len(dest))
    return bytes(code)


def find(row):
    b = fields(row)
    return [a for a, e in I.ends.items() if e-a == len(b)
            and R.compare(b, I.body(a), row['fields'])['relocation_qualified']]


def cursor_check(addr, row):
    m = body_check(addr, row)
    assert m['raw_equal_bytes'] == 906 and m['non_relocation_bytes'] == 906
    # The Wave20 link uses earlier, disjoint functions to select these two
    # panic location records. Check the Rust compiler records again here.
    p = PACKETS / 'RE-002-node115-wave20-mono-link'
    report = json.loads((p / 'linked-comparison.json').read_text(encoding="utf-8"))
    rec, = [r for r in report['records'] if r['id'] == f'node115-w20-sysroot-mono-{addr:x}']
    assert report['target_sha256'] == R.SHA and rec['mode'] == 'witness'
    assert rec['source_sha256'] == row['sha256'] and len(set(rec['witnesses'])) >= 2
    assert addr not in rec['witnesses']
    line_a, line_b = rec['locations']
    for off, slot, loc in [(911, line_a, (600, 48)), (926, line_b, (198, 39))]:
        raw, path, line, col = row['locations'][str(off)]
        assert (line, col) == loc and path.endswith('/library/alloc/src/collections/btree/navigate.rs')
        assert bytes.fromhex(raw) == struct.pack('<QQII', 0, len(path), line, col) == I.at(slot, 24)
        assert I.at(I.pointers[slot], len(path)) == path.encode()
        print('location', hex(slot), path, line, col)
    bind = {229: FREE, 298: FREE, 499: FREE, 904: FREE, 911: line_a, 917: UNWRAP, 926: line_b, 932: UNWRAP}
    for q, ref in zip(row['fields'], row['refs'], strict=True):
        dst = bind[q['offset']]
        if dst in (FREE, UNWRAP):
            assert q['kind'] == 9 and ref[0] == 'symbol'
            assert ('_rjem_sdallocx' if dst == FREE else 'unwrap_failed') in ref[1]
        else:
            assert q['kind'] == 2 and ref == ['data', None]
    linked = placed(addr, row, bind)
    original = (p / 'linked-code.bin').read_bytes()
    assert R.digest(original) == report['linked_sha256']
    assert original[rec['offset']:rec['offset'] + rec['length']] == linked


def switch(caller, load, table, size, index, branch, site, target):
    assert caller <= load < branch <= site < I.ends[caller]
    assert I.at(load, 3) == bytes.fromhex('488d0d') and I.operand(load, 3) == table
    assert I.at(load+7, 9) == bytes.fromhex('486304814801c8ffe0')
    arms = [table + r[0] for r in struct.iter_unpack('<i', I.at(table, 4*size))]
    assert len(arms) == size and all(caller <= x < I.ends[caller] for x in arms)
    assert arms[index] == branch and arms.count(branch) == 1
    print('switch', hex(caller), hex(F.get(caller)['fde']), hex(table), size, index, hex(branch))
    shared['edge'](caller, site, target)


def dispatch():
    switch(0x4730610, 0x473078e, 0x7d9b20, 114, 75, 0x4730d81, 0x4730d86, 0x46ad600)
    switch(0x46ad600, 0x46ad713, 0x7d6da8, 7, 2, 0x46ad77e, 0x46ad781, 0x3c7bff0)
    assert I.at(0x473070d, 5).hex() == '83f872757a'
    assert I.at(0x4730da4, 39).hex() == (
        '0f104424080f104c24180f118c24100100000f11842400010000b85f00000048898424f8000000')
    print('VoteGlobalAction::BB tag 0x5f, 32-byte payload at +8, Rows at nested slot 2')


def check(doc):
    assert doc['target_sha256'] == R.SHA
    print('RE-005 #3912 x86-64 node #115', R.SHA)
    assert I.pointers[FREE] == 0x635de30 and I.pointers[UNWRAP] == 0x1680c10
    dispatch()
    parent, primary, peer = (doc[k] for k in ('parent', 'primary', 'peer'))
    short, cursor, short_cursor = (doc[k] for k in ('short', 'cursor', 'short_cursor'))
    assert len(fields(parent)) == 779 and PARENT in parent['name']
    assert len(fields(short)) == 58 and len(fields(short_cursor)) == 922
    assert len(fields(primary)) == len(fields(peer)) == 187 and len(fields(cursor)) == 938
    assert primary['name'] == peer['name'] and CHILD in primary['name']
    assert R.short(primary['name']) == R.short(short['name'])
    assert primary['refs'][1] == ['symbol', short_cursor['name']]
    assert peer['refs'][1] == ['symbol', cursor['name']]
    assert cursor['name'] == short_cursor['name'] and 'dying_next' in cursor['name']
    print('original drop extent', len(fields(short)), short['sha256'], 'primary cursor extent',
          len(fields(short_cursor)), short_cursor['sha256'])
    assert find(primary) == list(DROPS)
    witnesses = find(peer)
    assert len(witnesses) == 22 and not set(witnesses).intersection(DROPS)
    # Assign every disjoint 2-CGU peer to its nearest 1-CGU match by VA.
    # The two target displacement words do not enter this assignment.
    linked, records = b'', []
    for a, (caller, table, fde, count) in DROPS.items():
        body_check(caller, parent)
        assert parent['fields'][0]['offset'] == 33 and I.operand(caller, 33) == table
        text = fields(parent)
        assert text[7:30].hex() == '4883e914b84d000000480f43c14883f86d0f87c8020000'
        kind, offsets = parent['refs'][0]
        assert kind == 'table' and len(offsets) == 110 and offsets[75] == 377
        assert [i for i, d in enumerate(offsets) if d == 377] == [75]
        assert not R.refers(I, caller, 33, ('table', offsets[::-1]))
        target, = [r for q, r in zip(parent['fields'], parent['refs'], strict=True)
                   if q['offset'] == 389 and q['kind'] == 4]
        assert target == ['symbol', short['name']]
        assert text[377:389].hex() == '4883c7084883c4085b415ee9' and I.operand(caller, 389) == a
        print('parent', hex(caller), 'slot 75', hex(table), 'tag', hex(75+20),
              'payload +8', hex(caller+388), I.at(caller+388, 5).hex(), hex(a))
        # A disjoint cohort validates and supplies both referenced symbols.
        peers = [w for w in witnesses if min(DROPS, key=lambda d: abs(w-d)) == a]
        assert len(peers) == count
        assert all(I.operand(w, 117) == FREE for w in peers)
        dest, = {I.operand(w, 167) for w in peers}
        print('peers', list(map(hex, peers)), 'cursor', hex(dest))
        assert dest == (0x2445350 if a == 0x230e5f0 else 0x51dcbd0)
        body_check(peers[0], peer)
        cursor_check(dest, cursor)
        m = body_check(a, primary)
        assert F.get(a)['fde'] == fde and m['raw_equal_bytes'] == 180 and m['non_relocation_bytes'] == 179
        assert primary['refs'][0] == peer['refs'][0] == ['symbol', '_rjem_sdallocx']
        assert [(q['offset'], q['kind']) for q in primary['fields']] == [(48, 9), (167, 4)]
        assert [(q['offset'], q['kind']) for q in peer['fields']] == [(117, 9), (167, 4)]
        bad = R.compare(fields(peer), I.body(a), peer['fields'])
        assert not bad['relocation_qualified']
        print('two CGU control', bad)
        linked += placed(a, primary, {48: FREE, 167: dest})
        records.append(dict(start=a, end=a+187, source_offset=0, symbol=primary['name'],
                            relocations=primary['fields'], refers=primary['refs']))
    assert not R.other_callees(records)
    print('2 complete drops 360/374 raw, 358/358 fixed, 374/374 after placement. No helper credit.')
    return linked


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    path = P / 'drop.json'
    doc = collect(args.build) if args.build else json.loads(path.read_text(encoding="utf-8"))
    linked = check(doc)
    if args.write:
        assert args.build
        path.write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
        (P / 'placed.bin').write_bytes(linked)
    assert json.loads(path.read_text(encoding="utf-8")) == doc and (P / 'placed.bin').read_bytes() == linked
