"""Read the pinned ELF with the existing static interpreter. Stop before hashing."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[1]/'RE-011-node115-bridge-request-abi-emulation'))
import verify as v

image = v.load_image()
rel = image.relative()
def read(va, n):
    off = image.offset(va)
    return image.blob[off:off+n]

for va in (0x4526230, 0x44e6c40):
    a, b = image.exact_fde(va)
    print('fde', hex(a), hex(b), hashlib.sha256(read(a, b-a)).hexdigest())
for a,b in [(0x7d3724,0x7d3728),(0x4526640,0x45266ac),(0x4526b94,0x4526c3b),(0x4526cba,0x4526cd2)]:
    print(hex(a), read(a,b-a).hex())
assert 0x7d3708 + int.from_bytes(read(0x7d3724,4),'little',signed=True) == 0x4526640
assert rel[0x64e0148] == 0x5cda910

class Stop(Exception):
    pass

def observe(req, data, large, patches=None):
    h = v.Harness(image, rel, patches)
    def absorb(m):
        raise Stop('abi', h.mem.bytes_at(m.regs[v.RSI], m.regs[v.RDX]))
    def error(m):
        raise Stop('reject', struct.pack('<QQ',m.regs[v.RDI],m.regs[v.RSI]))
    def alloc(m):
        size = m.regs[v.RDI]
        if large and size != 21:
            raise Stop('allocate',struct.pack('<Q',size))
        h._malloc(m)
    for slot, fn in [(0x64e0148,absorb),(v.SLOT_ALLOC_ERR,error),(v.SLOT_MALLOC,alloc)]:
        target = h.mem.statics[slot]
        h.m.calls[target] = h.m.slots[target] = fn
    h.mem.put_bytes(v.REQ_ADDR,req)
    if data:
        h.mem.put_bytes(v.VEC_ADDR,data)
    try:
        h.m.run(v.INNER_HASH_VA,{v.RDI:v.OUT_ADDR,v.RSI:v.REQ_ADDR})
    except Stop as result:
        return result.args
    raise AssertionError('missed stop')

stdin, want = bytearray(), bytearray()
counts = {}
def case(n,nonce,large=False):
    data = b'' if large else bytes((j*71+j//32*19)%256 for j in range(32*n))+b'poison'
    req = struct.pack('<B7sQQQQ',7,b'padding',nonce,min(n+9,2**64-1),v.VEC_ADDR,n)
    kind,raw = observe(req,data,large)
    counts[kind] = counts.get(kind,0)+1
    print(kind,n,nonce,len(raw),raw.hex())
    stdin.extend(req[:24]+struct.pack('<Q',0x123456)+req[32:]+struct.pack('<I',len(data))+data)
    want.extend(raw)
    if n == 3:
        for va,val in [(0x4526646,16),(0x4526675,12)]:
            changed = observe(req,data,False,{va:val})
            assert changed[0] == kind and changed[1] != raw
            print('mutation',hex(va),val,'changed',sum(a!=b for a,b in zip(raw,changed[1])))
for i,n in enumerate([0,1,2,3,4,7,8,9,15,16,17,31,32,33]):
    case(n,[0,2**64-1,2**63,0x102030405060708][i%4])
for n in [2**58-1,2**58,2**58+1,2**59-1,2**59,2**59+1,2**63,2**64-1]:
    case(n,0,True)
for exe in sys.argv[1:]:
    got = subprocess.check_output([exe],input=stdin)
    assert got == want, (len(got),len(want))
    print(Path(exe).name,counts,'equal',len(got),hashlib.sha256(got).hexdigest())
