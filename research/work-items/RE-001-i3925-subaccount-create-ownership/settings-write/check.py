"""MIT. Static creation slice after the second settings lookup."""
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import x, SHA, check

image = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
for va in (0x285c7e0, 0x2b6e540, 0x26fe590, 0x26f6360):
    print(*map(hex, image.exact_fde(va)))
sp, state, dest = x.STACK_TOP-2048, x.HEAP_BASE+512, x.HEAP_BASE+4096
child = bytes.fromhex('72ae7e166d40c792e7dbbf70ea32b1e8914e802d')
token, hit = 0x9876543210abcdef, state+0x1100


def replay(pair, occupied, patch=None):
    vm = x.Machine(image, patch)
    m, r = vm.memory, vm.regs
    r[x.RSP], r[x.R13] = sp, state
    m.put_bytes(sp+32, child)
    m.put_bytes(sp+0x1b0, pair[:120])
    m.put_bytes(sp+0x90, pair[120:])
    m.put_bytes(state+0x890, bytes(range(64)))
    m.put_bytes(dest-8, b'\xcd'*144)
    calls = []

    def hashed(_):
        calls.append(pc)
        check((r[x.RDI], r[x.RSI]) == struct.unpack('<QQ', bytes(range(48,64))), 'seeds')
        check(m.bytes_at(r[x.RDX],20) == child, 'hash key')
        r[x.RAX] = token

    def lookup(_):
        calls.append(pc)
        p = r[x.RDX]
        check(r[x.RDI] == state+0x8a0 and r[x.RSI] == token, 'index')
        check(m.bytes_at(m.read(p,8),20) == child and
              m.bytes_at(p+8,16) == bytes(range(16)), 'predicate')
        r[x.RAX] = hit if occupied else 0

    def entry(_):
        calls.append(pc)
        p = r[x.RDI]
        common = state+0x888
        table = state+0x8a0
        expected = (struct.pack('<5Q',0,common,hit,table,token) if occupied else
                    struct.pack('<3Q',table,common,token)+child)
        check(m.bytes_at(p,len(expected)) == expected, 'entry')
        r[x.RAX] = dest

    vm.calls = {0x2b6e540:hashed, 0x26fe590:lookup, 0x26f6360:entry}
    pc = 0x285cc57
    for _ in range(150):
        if pc == 0x285d01d:
            break
        pc = vm.step(x.decode(vm.read_code,pc))
    else:
        raise ValueError('no join')
    row = m.bytes_at(dest,128)
    check(m.bytes_at(dest-8,8) == m.bytes_at(dest+128,8) == b'\xcd'*8, 'guard')
    check(calls == ([] if row == b'\xcd'*128 else [0x285cf2f,0x285cf5e,0x285cfab]), 'order')
    return row


def vectors():
    base = bytearray(struct.pack('<13dIId', *range(1,14), 1, 0xa5bc12df, 14))
    yield base+base
    for i in range(120):
        other = base.copy()
        other[i] ^= 1
        yield base+other
    for i in [*range(0,104,8),112]:
        for a,b in [(0.,-0.), (float('nan'),float('nan')), (float('inf'),float('-inf'))]:
            pair = base+base
            struct.pack_into('<d',pair,i,a)
            struct.pack_into('<d',pair,i+120,b)
            yield pair
    base[104:108] = bytes(4)
    for i in range(40,104):
        other = base.copy()
        other[i] ^= 128
        yield base+other
    yield base+bytes(120)


cases = list(vectors())
rows = subprocess.check_output([sys.argv[1]],input=b''.join(cases))
check(len(rows)==128*len(cases),'rust')
writes = 0
for i,pair in enumerate(cases):
    want = rows[i*128:][:128]
    for occupied in (False,True):
        check(replay(pair,occupied)==want,('case',i,occupied))
    writes += want[0]==1
    print(i,pair.hex(),want.hex())
print('pairs',len(cases),'writes per pass',writes)
for i,va,old,new in [(0,0x285cc83,0x90,0x98),(106,0x285cdfc,0xc8,0xc0),
                     (1,0x285cfdc,0x08,0x10),(1,0x285d01c,0x78,0x70)]:
    check(image.blob[image.offset(va)]==old,'anchor')
    check(replay(cases[i],False,{va:new})!=rows[i*128:][:128], 'mutation')
    print('rejected',i,hex(va),old,new)
