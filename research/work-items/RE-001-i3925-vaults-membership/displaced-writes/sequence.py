"""MIT. Static #115 writer chains over synthetic storage."""
import hashlib
import struct
import subprocess
from sparse import lanes
from replay import IMAGE, CTX, USER, ROW, CTRL, ROOT, copy, compare
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX

if not (__debug__):
    raise AssertionError()
seeds = (314159, 271828)


def fixtures():
    vm = cpu.Machine(IMAGE)
    vm.real = {0x45927a0}
    homes = {}
    for i in range(2000):
        key = i.to_bytes(20, 'big')
        vm.memory.put_bytes(USER, key)
        h = vm.run(0x4717440, {RDI: seeds[0], RSI: seeds[1], RDX: USER})
        homes.setdefault(h & 63, (key, h))
        if len(homes) == 64:
            break
    if not (len(homes) == 64):
        raise AssertionError()
    for a in range(64):
        b = (a+16) % 64
        x, y, z = [homes[k][0] for k in (a, b, (a+56) % 64)]
        ledger = bytearray(320)
        struct.pack_into('<9Q', ledger, 96, 4, ROW, 2, CTRL, 63, 0, 2, *seeds)
        struct.pack_into('<3Q', ledger, 296, ROOT, 0, 2)
        rows = bytearray(608)
        rows[304:] = bytes([173])*304
        table = bytearray(512) + bytearray([255])*80
        for j in range(56):
            table[512+(a+j)%64] = 128
        for j, (home, slot) in enumerate(((a,b),(b,a))):
            key, h = homes[home]
            struct.pack_into('<q', rows, j*152+72, 42-91*j)
            struct.pack_into('<Q20s', rows, j*152+120, h, key)
            table[512+slot] = h >> 57
            struct.pack_into('<Q', table, 504-slot*8, j)
        table[576:] = table[512:528]
        leaf = bytearray(232)
        leaf[8:48] = b''.join(sorted((x,y)))
        leaf[230] = 2
        moves = b''.join(struct.pack('<BQ20s', (a+j)%2, 101+j, key)
                         for j,key in enumerate((z,x,y,z,x,y)))
        yield ledger+rows+table+leaf+moves


def snapshots(inputs, corrupt=False):
    vm = cpu.Machine(IMAGE)
    lanes(vm)
    vm.real = {0x45927a0,0x4717440,0x3ee6740,0x4717ed0,0x3ec8320,
               0x3708fc0,0x3506430,0x43bd550,0x3edb5d0}
    mem = vm.memory
    vm.slots = {0x64dfb50:compare,0x64df568:copy,0x64df508:copy}
    mem.statics.update({slot:slot for slot in vm.slots})
    mem.statics[0x64e6320] = 0x3edb5d0
    for a,data in enumerate(inputs):
        mem.reset(0xc000)
        mem.put_bytes(CTX,data[:320])
        mem.put_bytes(ROW,data[320:928])
        mem.put_bytes(CTRL-512,data[928:1520])
        mem.put_bytes(ROOT,data[1520:1752])
        for j in range(6):
            direction,n,key = struct.unpack_from('<BQ20s',data,1752+29*j)
            mem.put_bytes(USER,key)
            vm.seen.clear()
            old = mem.read(CTX+312,8)
            vm.run(0x4472ea0 if direction else 0x447db40,{RDI:CTX,RSI:USER,RDX:n})
            if j == 0:
                if not ({0x3edb924,0x3edb929,0x3ec8420} <= vm.seen):
                    raise AssertionError()
                for index,slot in enumerate((a,(a+16)%64)):
                    if not (mem.read(CTRL-8*(slot+1),8) == index):
                        raise AssertionError()
                if corrupt:
                    mem.put_bytes(CTRL-8*(a+1),struct.pack('<Q',1))
                    continue
            elif corrupt:
                yield mem.read(CTX+112,8)
                break
            else:
                if not (0x3ee67b7 in vm.seen and 0x3ec8320 not in vm.seen):
                    raise AssertionError()
            if not (mem.read(CTX+112,8) == 3):
                raise AssertionError()
            yield (bytes([mem.read(CTX+312,8)!=old])+mem.bytes_at(CTX,320)
                   +mem.bytes_at(ROW,608)+mem.bytes_at(CTRL-512,592)+mem.bytes_at(ROOT,232))


inputs = list(fixtures())
wire = b''.join(inputs)
raw = list(snapshots(inputs))
expected = bytearray()
for r in raw:
    out = bytearray(r)
    for pad in (116,148):
        start = 321+304+pad
        out[start:start+4] = bytes([173])*4
    expected.extend(out)
actual = subprocess.check_output(['work/vsequence'],input=wire)
for name,data in [('inputs',wire),('static',b''.join(raw)),('masked',expected),('Rust',actual)]:
    print(name,len(data),hashlib.sha256(data).hexdigest())
print('raw differences',sum(a!=b for a,b in zip(actual,b''.join(raw),strict=True)))
if not (actual == expected):
    raise AssertionError(next((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b))
print('swaps',len(inputs),'snapshots',len(raw),'occupied',len(raw)-len(inputs))
bad = list(snapshots(inputs,True))
if not (bad == [4]*64):
    raise AssertionError()
print('wrong reverse index caused extra append',len(bad))
