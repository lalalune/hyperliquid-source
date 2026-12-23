# SPDX-License-Identifier: MIT
"""RE-012 #11361 compare usage map access paths in one #115 image."""
from pathlib import Path
import sys
import capstone

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'dense-volume'))
import dense as d

x, b, check = d.x, d.b, d.check
writer = (0x4ef4c00, 0x4ef4560, 0x4ecead0, 0x4eff000)
reader = (0x2a8a600, 0x2b6e540, 0x2b41610, 0x26fe6d0)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def raw(a, n):
    off = b.image.offset(a)
    return b.image.blob[off:off+n]


def body(a):
    lo, hi = b.image.exact_fde(a)
    return raw(lo, hi-lo)


def compare(a, z, pairs, corrupt=None):
    left, right = body(a), bytearray(body(z))
    if corrupt is not None:
        right[corrupt] ^= 1
    placed = bytearray(left)
    print('PAIR %x %x raw %d/%d' % (a, z, sum(i == j for i, j in zip(left, right, strict=True)), len(left)))
    print('writer', left.hex())
    print('reader', right.hex())
    for ins in md.disasm(left, a):
        if ins.mnemonic == 'call' and ins.imm_size:
            off, size = ins.imm_offset, ins.imm_size
        elif 'rip' in ins.op_str:
            off, size = ins.disp_offset, ins.disp_size
        else:
            continue
        i = ins.address-a+off
        check(size == 4 and off+size == ins.size, 'rel32')
        src = a+i+4+int.from_bytes(left[i:i+4], 'little', signed=True)
        dst = pairs.pop(src, src)
        print('edge %x -> %x paired %x -> %x' % (a+i, src, z+i, dst))
        placed[i:i+4] = (dst-z-i-4).to_bytes(4, 'little', signed=True)
    check(not pairs and placed == right, 'placed bytes')


def probe(ids, n, oracle, patches=None):
    m = x.Machine(b.image, patches)
    b.configure(m, None, [], 0, 0)
    m.real.update(writer+reader)
    key = x.HEAP_BASE
    m.memory.put_bytes(key, d.key(n))
    base = b.exchange+0x14d8
    for row, suffix in d.table(m.memory, base, b.entry, ids, oracle, 96, 72):
        m.memory.put_bytes(row+56, bytes(12))
    w = m.run(writer[0], {x.RDI:base, x.RSI:key})
    r = m.run(reader[0], {x.RDI:b.exchange, x.RSI:key})
    ptr = b.entry+96*ids.index(n)+8 if n in ids else 0
    check((w, r) == (ptr, ptr or b.rel[0x64e71a8]), 'pointer')
    print('lookup %d %d %x %x' % (len(ids), n, w, r))
    return m.seen


if __name__ == '__main__':
    loc = {0x649eb20:0x64379f0, 0x649eb38:0x6437a08,
           0x649e948:0x6437880, 0x649eb08:0x64379d8}
    for a, z in loc.items():
        print('location %x %x %x' % (a, z, b.rel[a]), raw(a, 24).hex(), raw(z, 24).hex())
        check(raw(a, 24) == raw(z, 24) and b.rel[a] == b.rel[z], 'location')
    for i, edges in [(2, {}), (1, {writer[2]:reader[2]}), (3, loc)]:
        compare(writer[i], reader[i], edges.copy())
        try:
            compare(writer[i], reader[i], edges.copy(), {1:117, 2:1, 3:243}[i])
        except ValueError as e:
            check(str(e) == 'placed bytes', 'control')
            print('REJECT pair', i)
        else:
            raise AssertionError('mutation')
    oracle = d.rust()
    seen = set()
    ids = list(range(32, 88, 2))+list(range(33, 88, 2))
    for group, keys in [([], [43]), ([43], [43, 44]), (ids, range(96))]:
        for n in keys:
            seen.update(probe(group, n, oracle))
    for addr, old in [(0x4ef4cb1, 8), (0x4ef4caa, 5)]:
        check(raw(addr, 1)[0] == old, 'anchor')
        try:
            probe(ids, 43, oracle, {addr:old-1})
        except ValueError as e:
            check(str(e) == 'pointer', 'control')
            print('REJECT %x' % addr)
        else:
            raise AssertionError('mutation')
    b.dump((*writer, *reader, 0x55f5af0, 0x2b91990),
           seen | {0x55f5b55, 0x55f5b61, 0x2b919bd})
