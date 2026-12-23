"""MIT. Differential check for settings map probes in node #115."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import x, SHA, check

im = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
get, read, write = 0x4716f00, 0x3ee6280, 0x26fe590
for a,b in [(get,0x4716fd3),(read,0x3ee63bc),(write,0x26fe6cc)]:
    check(im.exact_fde(a)==(a,b),'extent')
    code = x.decode_range(im,a,b)
    print(hex(a),hex(b),len(code),hashlib.sha256(b''.join(i.data for i in code)).hexdigest())
for pc,to in [(0x3c182c4,get),(0x4716f96,read),(0x285cf5e,write)]:
    check(x.decode(x.Machine(im).read_code,pc).target==to,'xref')
    print(hex(pc),hex(to))
base,key,pred,ctrl,rows = [x.HEAP_BASE+i*1024 for i in range(1,6)]
child = bytes.fromhex('72ae7e166d40c792e7dbbf70ea32b1e8914e802d')
def fixture(n,start,offset,flip=None,bad=False):
    controls = bytearray([255]*64)
    slots = bytearray(64)
    body = bytearray([173]*1024)
    for i in range(4):
        k = bytearray(child)
        if i!=n-1:
            k[19] ^= 1
        body[i*256+232:i*256+252] = k
    query = bytearray(child)
    if flip is not None:
        query[flip] ^= 2
    if n:
        for j in range(offset//16):
            for lane in range(16):
                controls[(start+8*j*(j+1)+lane)%64] = 128
        slot = (start+8*(offset//16)*(offset//16+1)+offset%16)%64
        if n>1:
            controls[start] = 53
        controls[slot] = 53
        slots[slot] = n if bad else n-1
    return bytes([n,start])+query+controls+slots+body

class Bounds(Exception):
    pass

def run(vm,data):
    m = vm.memory
    n,start = data[:2]
    token = (53<<57)+start
    m.put_bytes(base,struct.pack('<9Q',4,rows,n,ctrl,63,3,n,11,22))
    m.put_bytes(key,data[2:22])
    m.put_bytes(pred,struct.pack('<3Q',key,rows,n))
    m.put_bytes(ctrl,data[22:86]+data[22:38])
    m.put_bytes(ctrl-512,struct.pack('<64Q',*data[86:150][::-1]))
    m.put_bytes(rows,data[150:])
    calls = []
    def hashed(cpu):
        check([cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX)]==[11,22,key],'hash ABI')
        calls.append(1)
        cpu.regs[x.RAX] = token
    def bounds(cpu):
        check(cpu.regs[x.RDI]==cpu.regs[x.RSI]==n,'bound')
        check(cpu.regs[x.RDX]==check_value[len(out)],"location")
        raise Bounds
    m.statics[0x64df620] = im.relative()[0x64df620]
    check_value = (0x647a850,0x6437880)
    vm.slots = {im.relative()[0x64df620]:bounds}
    vm.calls = {0x4717440:hashed}
    vm.real = {read}
    out = []
    for fn,args,origin,stride in [(get,[base,key],rows,256),(write,[base+24,token,pred],ctrl,-8)]:
        try:
            address = vm.run(fn,dict(zip((x.RDI,x.RSI,x.RDX),args)))
            out.append(255 if not address else (address-origin)/stride)
        except Bounds:
            out.append(254)
    check(len(calls)==int(n>1),'hash count')
    return out

cases = [fixture(0,0,0),fixture(1,0,0)]
for i in range(20):
    cases.extend([fixture(n,63,0,i) for n in (1,4)])
for start in range(64):
    for offset in (0,1,15,16,31,32,47,48,63):
        cases.append(fixture(2+start%3,start,offset))
cases.append(fixture(4,62,1,bad=True))
expected = subprocess.check_output([sys.argv[1]],input=b''.join(cases))
check(len(expected)==len(cases)*2,'size')
vm = x.Machine(im)
digest = hashlib.sha256()
for i,data in enumerate(cases):
    actual = run(vm,data)
    ref = expected[i*2:i*2+2]
    check(actual==list(ref),(i,actual,ref))
    digest.update(data+ref)
    if i in (0,1,2,43,50,len(cases)-1):
        print(i,data[:150].hex(),ref.hex())
print('pairs',len(cases),'visited',len(vm.seen),'transcript',digest.hexdigest())
for i,pc,old,new in [(1,0x4716f2c,0xe8,0xe7),(43,0x4716fac,8,7),
                     (43,0x3ee6319,232,231),(43,0x26fe63c,248,247)]:
    check(im.blob[im.offset(pc)]==old,hex(pc))
    result = run(x.Machine(im,{pc:new}),cases[i])
    check(result!=list(expected[2*i:2*i+2]),'mutation')
    print('rejected',i,hex(pc),old,new,result)
