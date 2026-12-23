"""RE-007 #3916. Static comparison of #115 clearinghouse call graphs. MIT."""
import struct
import sys
from hashlib import sha256
import capstone as c

sys.path.insert(0, 'research/work-items/RE-001-node115-alt-l1map-insert')
from rebuild import Target, SHA

t = Target()
md = c.Cs(c.CS_ARCH_X86, c.CS_MODE_64)
md.detail = True
print(SHA, c.__version__)
pairs=[(0x2bf9e20,0x54dda00),
         (0x54de500,0x54dda00),
         (0x2474c20,0x52473b0),
         (0x24fdae0,0x585f2d0),
         (0x2440700,0x51e0320),
         (0x2c94f00,0x5630000),
         (0x2dc1c50,0x4dd0660),
         (0x2447830,0x51da3a0),
         (0x2c93ba0,0x562e9b0),
         (0x2c935a0,0x562e190),
         (0x2c8a6e0,0x5626460)]
# External dependencies below the first level. Require exact slot pairs,
# but do not assume the pointed-to tables or functions are interchangeable.
bindings = dict(pairs[2:])
bindings.update({
    0x642fba8: 0x64a36e8, 0x642fc20: 0x64a37a8,
    0x2c96c90: 0x5631740, 0x2ca2460: 0x563cec0,
    0x60b06c: 0x927efc, 0x60b2dc: 0x92816c,
    0x60b344: 0x9281d4, 0x60b3d4: 0x928264,
    0x234ef20: 0x5b77ca0, 0x23a34c0: 0x516bc70,
    0x24bc7f0: 0x57ebb00, 0x24c5160: 0x57f7830,
    0x26d6520: 0x51ef100, 0x5ee15f: 0x9171a2,
    0x642faf0: 0x649cc08,
})


def table(a):
    ptr = t.fdes[a]['lsda']
    if ptr is None:
        return b''
    h = t.read(ptr, 6)
    if h[:3] == b'\xff\xff\x01':
        assert h[3] < 128
        n = 4 + h[3]
    else:
        assert h.hex() == 'ff9b8001017b'
        n = 4 + 128
    data = t.read(ptr, n)
    print('lsda', hex(ptr), data.hex())
    return data


def compare(a, b):
    x, y = t.body(a), t.body(b)
    for start, body in [(a, x), (b, y)]:
        print('fde', hex(start), hex(start+len(body)), sha256(body).hexdigest(), body.hex())
    assert table(a) == table(b)
    ins = list(md.disasm(x, a))
    assert sum(i.size for i in ins) == len(x) == len(y)
    placed = bytearray(x)
    used = []
    for i in ins:
        off = i.address - a
        if a in (0x2bf9e20, 0x54de500) and off in (0x14, 0x28):
            assert i.disp_size == 4 and i.disp == (0x7d0 if off == 0x14 else 0x7c8)
            struct.pack_into('<i', placed, off+i.disp_offset, i.disp+0xb70)
            print('context', hex(off), i.op_str, hex(i.disp+0xb70))
            continue
        if 'rip' in i.op_str:
            assert i.disp_size == 4
            field, dest = i.disp_offset, i.address+i.size+i.disp
        elif i.mnemonic in ('call', 'jmp') and i.imm_size == 4:
            field, dest = i.imm_offset, i.operands[0].imm
            if a <= dest < a+len(x):
                continue
        else:
            continue
        new = bindings.get(dest, dest)
        print('ref', hex(off), i.mnemonic, hex(dest), hex(new),
              t.imports.get(dest, hex(t.relative.get(dest, 0))))
        struct.pack_into('<i', placed, off+field, new-b-off-i.size)
        if dest != new:
            used.append(dest)
    if a == 0x2bf9e20:
        assert len(used) == 15 and set(used) == set(dict(pairs[2:]))
    assert placed == y
    raw = [j for j in range(len(x)) if x[j] != y[j]]
    print('raw differences', raw)
    print('placed', hex(a), hex(b), len(x)-len(raw), len(x))
    return len(x), len(raw)


totals = [compare(*pair) for pair in pairs]
print('comparison positions, raw unequal', list(map(sum, zip(*totals))))
for old in sorted(bindings):
    saved = bindings[old]
    bindings[old] += 1
    # Repeat the placement calculation for the affected field using its
    # original PC. A single wrong binding must break at least one pair.
    hits = []
    for a, b in pairs:
        for i in md.disasm(t.body(a), a):
            if 'rip' in i.op_str and i.address+i.size+i.disp == old:
                k = i.disp_offset
            elif i.mnemonic in ('call', 'jmp') and i.imm_size == 4 and i.operands[0].imm == old:
                k = i.imm_offset
            else:
                continue
            at = b+i.address-a
            actual = at+i.size+struct.unpack('<i', t.read(at+k, 4))[0]
            assert actual == saved and actual != bindings[old]
            hits.append(hex(at))
    assert hits
    print('rejected +1', hex(old), hits)
    bindings[old] = saved
