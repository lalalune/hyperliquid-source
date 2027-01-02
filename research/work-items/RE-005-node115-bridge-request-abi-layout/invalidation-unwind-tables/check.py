"""Compare exception dispatch data for the bridge token array path."""
from pathlib import Path
import struct
import sys
from fde_extents import eh_frame_records, uleb

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'RE-009-i3923-bridge-message-token-fold-115'))
import verify as v

t = v.Target()
print(v.TARGET_SHA)
fdes = {r['start']: r for r in eh_frame_records(t.data)[1]}
# Shared personality CIE and cleanup destinations from the enclosing caller.
cie = fdes[0x3da7c40]['cie']
for site, dest in [(0x3da7cf4, 0x3d3a240), (0x3da7d24, 0x3d93f40),
                   (0x3d93f6d, 0x3d8fae0), (0x3d93fcd, 0x3d8fae0)]:
    raw = t.at(site, 5)[1]
    assert raw[0] == 232 and t.operand(site+1) == dest
    print('call', hex(site), raw.hex(), hex(dest))



def sites(data):
    # Omitted LPStart, omitted or indirect pcrel type table, ULEB call sites.
    assert data[0] == 255 and data[1] in (255, 155)
    i = 2 if data[1] == 255 else 3
    assert data[i] == 1
    n, i = uleb(data, i+1, len(data))
    end = i+n
    rows = []
    while i < end:
        row = []
        for _ in range(4):
            x, i = uleb(data, i, end)
            row.append(x)
        rows.append(row)
    return rows


def check(va, obj, name):
    f = fdes[va]
    print(name, {k: hex(x) for k, x in f.items()})
    raw = obj.read_bytes()
    secs = v.sections(raw)

    def read(s):
        return raw[s['offset']:s['offset']+s['size']]

    tables = {s['name']: read(s) for s in secs}
    symbols = list(struct.iter_unpack('<IBBHQQ', tables['.symtab']))
    refs = {}
    for off, info, add in struct.iter_unpack('<QQq', tables['.rela.eh_frame']):
        sym = symbols[info >> 32]
        refs[off] = secs[sym[3]]['name'], info & 0xffffffff, add + sym[4]
    off, = [k for k, r in refs.items() if r == ('.text.'+name, 2, 0)]
    table, kind, add = refs[off+9]
    assert kind == 2 and add == 0 and table.startswith('.gcc_except_table.')
    candidate = tables[table]
    assert '.rela'+table not in tables
    sec, target = t.at(f['lsda'], len(candidate))
    assert sec == '.gcc_except_table'
    print('LSDA', table, candidate.hex(), target.hex())
    assert candidate == target
    for start, length, pad, action in sites(target):
        assert start+length <= f['end']-va and va+pad < f['end']
        print(hex(va+start), hex(va+start+length), hex(va+pad) if pad else '-', action)
    frame = tables['.eh_frame']
    size, = struct.unpack_from('<I', frame, off-8)
    original = frame[off-8:off-4+size]
    n, = struct.unpack('<I', t.at(f['fde'], 4)[1])
    linked = t.at(f['fde'], n+4)[1]
    print('FDE', original.hex(), linked.hex())
    assert original[12:17] == linked[12:17] and original[16] == 4
    assert original[21:] == linked[21:]
    assert size == n == 100 and f['cie'] == cie
    # Place at the declared FDE and LSDA VAs. The CIE reference is backward.
    placed = bytearray(original)
    fields = [(4, f['fde']+4-cie), (8, va-f['fde']-8),
              (17, f['lsda']-f['fde']-17)]
    for at, value in fields:
        struct.pack_into('<i', placed, at, value)
    assert placed == linked
    for at, value in fields:
        bad = placed.copy()
        struct.pack_into('<i', bad, at, value+1)
        assert bad != linked
    print('placed', placed.hex(), fields, 'raw equal',
          sum(a == b for a, b in zip(original, linked, strict=True)),
          'placed equal', len(placed), 'wrong fields rejected')
    wrong = bytearray(candidate)
    wrong[7] ^= 1
    assert wrong != target
    wrong = bytearray(original[21:])
    wrong[0] ^= 1
    assert wrong != linked[21:]
    print('raw LSDA and CFI lengths', len(target), len(wrong), 'mutations rejected')
    return candidate, bytes(placed)


def build(root):
    found = {}
    for obj in sorted(Path(root, 'release/deps').glob('bridge_hashes_probe.bridge_hashes_probe.*.rcgu.o')):
        for name, body, rels in v.functions(obj):
            if name == 'v_from':
                print('excluded caller', name, len(body), len(t.body(0x3da7c40)))
                assert len(body) != len(t.body(0x3da7c40))
            if 'v_from' in name and '4fold' in name:
                va = 0x3d3a240
            elif 'drop_in_place' in name and 'Token' in name and len(body) == 401:
                va = 0x3d8fae0
            elif 'drop_in_place' in name and 'Token' in name and 'Vec' in name and len(body) == 192:
                va = 0x3d93f40
            else:
                continue
            assert len(body) == len(t.body(va))
            assert va not in found
            print('text', hex(va), body.hex(), 'target', t.body(va).hex())
            print('relocations', [(r['offset'], r['kind'], r['symbol']) for r in rels])
            fields = {i for r in rels for i in range(r["offset"], r["offset"]+r["width"])}
            diff = [i for i, (a, b) in enumerate(zip(body, t.body(va), strict=True)) if a != b]
            print("text mismatch", diff, "outside relocation fields", sorted(set(diff)-fields))
            assert set(diff) <= fields
            found[va] = check(va, obj, name)
    assert set(found) == {0x3d3a240, 0x3d8fae0, 0x3d93f40}
    return found


first, second = map(build, sys.argv[1:])
assert first == second
print('two builds equal', sum(len(x)+len(y) for x, y in first.values()))
