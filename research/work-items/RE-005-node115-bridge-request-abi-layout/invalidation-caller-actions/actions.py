"""Compare message_tokens unwind routing. Adapted from MIT invalidation-unwind-tables."""
import capstone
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
    assert len(target) == 36 and target[27:29] == bytes([127, 0])
    frame = tables['.eh_frame']
    size, = struct.unpack_from('<I', frame, off-8)
    original = frame[off-8:off-4+size]
    n, = struct.unpack('<I', t.at(f['fde'], 4)[1])
    linked = t.at(f['fde'], n+4)[1]
    print('FDE unequal extent', len(original), original.hex(), len(linked), linked.hex())
    assert (size, n) == (76, 72) and f['cie'] == 0x103d604
    assert original[12:17] == linked[12:17]
    assert original[21:] == linked[21:] + bytes(4)
    print('CFI last nonzero byte', len(original.rstrip(b'\0'))-1,
          'trailing zeros', len(original)-len(original.rstrip(b'\0')),
          len(linked)-len(linked.rstrip(b'\0')))
    return candidate, original


def route(data, offset):
    matches = [(pad, action) for start, length, pad, action in sites(data)
               if start <= offset < start+length]
    assert len(matches) <= 1
    return matches[0] if matches else None


def compare(root):
    va = 0x3da7c40
    target = t.body(va)
    obj, name, body, rels = next((o,n,b,r)
        for o in Path(root, 'release/deps').glob('bridge_hashes_probe.bridge_hashes_probe.*.rcgu.o')
        for n,b,r in v.functions(o) if n == 'message_tokens')
    lsda, frame = check(va, obj, name)
    assert len(body) == len(target) == 283
    print('object', body.hex(), 'target', target.hex())
    diff = {i for i,(a,b) in enumerate(zip(body,target)) if a != b}
    assert len(rels) == 8 and len(diff) == 32
    assert diff == {i for r in rels for i in range(r['offset'],r['offset']+4)}
    print('raw equal 251/283, differences', sorted(diff))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(target, va))
    assert sum(i.size for i in ins) == len(target)
    calls = [i for i in ins if i.mnemonic == 'call']
    expected = [(0xf1,0), None, (0xde,0), (0xeb,1)] + [(0,0)]*4
    for i,r,want in zip(calls,rels,expected,strict=True):
        end = i.address+i.size-va
        assert r['offset'] == end-4 and r['addend'] == -4
        assert r['kind'] == (4 if i.size == 5 else 9)
        pc = end-1
        assert route(lsda, pc) == want
        print('call', hex(i.address), i.bytes.hex(), r['symbol'], 'destination or slot',
              hex(t.operand(va+end-4)), 'IP-1', hex(va+pc), 'route', want)
        if want and want[0]:
            pad = next(x for x in ins if x.address == va+want[0])
            print('landing', hex(pad.address), pad.bytes.hex(), pad.mnemonic, pad.op_str)
            assert route(lsda,end) != want
    # Redirect each nonzero pad, then change the vector drop action only.
    for pos,pc in [(7,0x4f),(13,0xb8),(19,0xe8),(21,0xe8)]:
        wrong = bytearray(lsda)
        wrong[pos] ^= 1
        assert route(wrong,pc) != route(lsda,pc)
        print('routing mutation rejected', pos, hex(pc), route(wrong,pc))
    return body, lsda, frame


print('Capstone', capstone.__version__)
a,b = map(compare, sys.argv[1:])
assert a == b
print('two builds identical, LSDA raw 36/36, FDE excluded')
