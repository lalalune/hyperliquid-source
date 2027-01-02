"""Compare message_tokens frame placement. Adapted from MIT invalidation-caller-actions."""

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
    frame = tables['.eh_frame']
    size, = struct.unpack_from('<I', frame, off-8)
    original = frame[off-8:off-4+size]
    n, = struct.unpack('<I', t.at(f['fde'], 4)[1])
    linked = t.at(f['fde'], n+4)[1]
    print('object FDE', hex(off-8), original.hex(), 'target', linked.hex())
    assert n == size == 72 and len(original) == len(linked) == 76
    assert f['cie'] == 0x103d604 and f['lsda'] == 0x30b978
    within = [i for i in refs if off-8 <= i < off-8+76]
    assert sorted(within) == [off, off+9]
    back, = struct.unpack_from('<I', original, 4)
    local = off-4-back
    shared = frame[local:local+32]
    print('local CIE', hex(local), shared.hex())
    assert shared[:4] == struct.pack('<I', 28) and shared[8:13] == b'\x01zPLR'
    bound = bytearray(original)
    print('raw differences', [i for i in range(n+4) if original[i] != linked[i]])
    for pos, value in [(4, f['fde']+4-cie), (8, va-f['fde']-8),
                       (17, f['lsda']-f['fde']-17)]:
        print('field', pos, value)
        struct.pack_into('<i', bound, pos, value)
    print('placed', bound.hex())
    assert bound == linked
    for i in (0, 4, 8, 12, 17, 22, 75):
        bad = bound.copy()
        bad[i] ^= 1
        assert bad != linked
        print('mutation rejected', i)
    return original, candidate


def compare(root):
    built = [(o,n,b,r)
             for o in sorted(Path(root, 'release/deps').glob('bridge_hashes_probe.bridge_hashes_probe.*.rcgu.o'))
             for n,b,r in v.functions(o)]
    (obj,name,body,rels), = [x for x in built if x[1] == 'message_tokens']
    va = 0x3da7c40
    assert len(body) == 283 and v.equal(t, va, body, rels)
    print('caller', body.hex(), t.body(va).hex(), rels)
    assert rels[2]['offset'] == 181 and rels[2]['kind'] == 4
    (_,fold,raw,fields), = [x for x in built if x[1] == rels[2]['symbol']]
    assert '4fold' in fold and len(raw) == 287
    fixed = {i for r in fields for i in range(r['offset'], r['offset']+4)}
    other = [i for i,b in enumerate(raw) if b != t.body(0x3d3a240)[i] and i not in fixed]
    print('fold excluded', raw.hex(), t.body(0x3d3a240).hex(), fields, other)
    assert other and min(other) == 96
    return check(va, obj, name), body, rels, raw, fields


a,b = map(compare, sys.argv[1:])
assert a == b
print('two builds identical, caller FDE 76/76 placed, no masks')
