from sparse import lanes
"""Static #115 debit/credit through reserve and reprobe on synthetic allocations."""
from replay import IMAGE, CTX, USER, ROW, CTRL, ROOT, copy, compare
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX, RAX
import hashlib
import struct
import subprocess
from collections import Counter

NEW_ROWS = ROW + 0x6000
INDEX = ROW + 0x9000

def fixtures():
    for size in (8,16,32,64):
        cap = size-1 if size <= 8 else size*7//8
        for deleted in (cap-cap//2+1,cap-2):
            n = cap-deleted
            for i in range(64):
                key = bytes((i*11+j*19)%256 for j in range(20))
                ledger = bytearray(320)
                capacity = n if n and i&2 else 56
                struct.pack_into('<9Q',ledger,96,capacity,ROW,n,CTRL,size-1,0,n,123+i,789+n)
                struct.pack_into('<3Q',ledger,296,ROOT,0,1)
                rows = bytearray([173])*8512
                table = bytearray(size*8)+bytearray([255])*(size+16)
                for j in range(cap):
                    tag = (j+i)%128 if j<n else 128
                    table[8*size+j] = table[8*size+16+(j-16)%size] = tag
                    if j<n:
                        struct.pack_into('<Q',table,8*(size-j-1),j)
                        struct.pack_into('<Q',rows,152*j+120,(tag<<57)|((j+16)%cap))
                leaf = bytearray(232)
                leaf[8:28] = key if i%8<4 else bytes([255])*20
                leaf[230] = 1
                yield struct.pack('<BQ',i%2,2**63-1-i)+key+ledger+rows+table+leaf

def analyze(inputs,patches=None):
    vm = cpu.Machine(IMAGE,patches=patches)
    lanes(vm)
    vm.real = {0x45927a0,0x4717440,0x3ee6740,0x4717ed0,0x3ec8320,
               0x3708fc0,0x3506430,0x43bd550,0x3edb5d0}
    mem = vm.memory
    counts = Counter()
    def alloc(m):
        sizes.append(m.regs[RDI])
        mem.put_bytes(INDEX,bytes(sizes[-1]))
        m.regs[RAX] = INDEX
    def fill(m):
        dest = m.regs[RDI]
        mem.put_bytes(dest,bytes([m.regs[RSI]&255])*m.regs[RDX])
        m.regs[RAX] = dest
    def grow(m):
        if not (m.regs[RDI]==ROW and m.regs[RSI]==304*n):
            raise AssertionError()
        mem.put_bytes(NEW_ROWS,mem.bytes_at(ROW,8512))
        m.regs[RAX] = NEW_ROWS
    vm.slots = {0x64df480:alloc,0x64df750:fill,0x64df588:grow,0x64dfb50:compare,
                0x64df568:copy,0x64df508:copy}
    vm.calls = {0x3ddd030:lambda m: None}
    mem.statics.update({slot:slot for slot in vm.slots})
    mem.statics[0x64e6320] = 0x3edb5d0
    for data in inputs:
        mem.reset(0xc000)
        sizes = []
        credit,units = struct.unpack_from('<BQ',data)
        mem.put_bytes(USER,data[9:29])
        mem.put_bytes(CTX,data[29:349])
        mem.put_bytes(ROW,data[349:8861])
        n = mem.read(CTX+112,8)
        size = mem.read(CTX+128,8)+1
        mem.put_bytes(CTRL-size*8,data[8861:-232])
        mem.put_bytes(ROOT,data[-232:])
        vm.run(0x4472ea0 if credit else 0x447db40,{RDI:CTX,RSI:USER,RDX:units})
        new = mem.read(CTX+104,8)
        counts[bool(sizes),new==NEW_ROWS] += 1
        if not (not sizes):
            raise AssertionError()
        index = mem.bytes_at(INDEX,sizes[0]) if sizes else mem.bytes_at(CTRL-size*8,size*9+16)
        yield (bytes([mem.read(CTX+312,8)!=1])+mem.bytes_at(CTX,320)
               +mem.bytes_at(new,8512)+index+mem.bytes_at(ROOT,232))
    if not patches:
        if not ({0x44730cd,0x447dd6d,0x3ec8400,0x3edb9ba,0x3ec8420,0x3ec85d7,0x3ec8454,0x3ec8644} <= vm.seen):
            raise AssertionError()
        print('index relocated, rows relocated',sorted(counts.items()))

inputs = list(fixtures())
raw = list(analyze(inputs))
expected = bytearray()
for data,result in zip(inputs,raw):
    n = struct.unpack_from('<Q',data,29+112)[0]
    out = bytearray(result)
    for pad in (116,148):
        start = 321+152*n+pad
        out[start:start+4] = bytes([173])*4
    expected.extend(out)
print("reserve",sum(struct.unpack_from("<Q",r,137)[0]>0 for r in raw))
print("reserve by credit and row relocation",sorted(Counter((data[0],struct.unpack_from("<Q",r,105)[0]==NEW_ROWS) for data,r in zip(inputs,raw,strict=True) if struct.unpack_from("<Q",r,137)[0]).items()))
old = subprocess.check_output(["work/vold"],input=b"".join(inputs))
if not (old == bytes(struct.unpack_from("<Q",r,137)[0]==0 for r in raw)):
    raise AssertionError()
print("prior writer",old.count(0),"stopped",old.count(1),"returned")
actual = subprocess.check_output(['work/vwriter'],input=b''.join(inputs))
for name,data in [('inputs',b''.join(inputs)),('static',b''.join(raw)),('masked',expected),('Rust',actual)]:
    print(name,len(inputs),len(data),hashlib.sha256(data).hexdigest())
print('raw differences',sum(a!=b for a,b in zip(actual,b''.join(raw),strict=True)))
if not (actual==expected):
    raise AssertionError(next((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b))
for va,old,new in [(0x3ec85d2,57,58),(0x3edb903,57,58)]:
    if not (cpu.Machine(IMAGE).read_code(va,1)==bytes([old])):
        raise AssertionError()
    changed = sum(x!=y for x,y in zip(raw,analyze(inputs,{va:new}),strict=True))
    if not (changed):
        raise AssertionError()
    print(hex(va),old,'->',new,changed,'changed')
