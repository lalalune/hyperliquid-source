"""MIT. Static #115 entry, reserve and post-move lookup paths."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import SHA, check, x

im = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
entry, reserve, get = 0x26f6360, 0x231dc90, 0x4716f00
for a,b in [(entry,0x26f67f0),(reserve,0x231dd79),(get,0x4716fd3),(0x3ee6280,0x3ee63bc)]:
    check(im.exact_fde(a)==(a,b), 'FDE')
    print(hex(a),hex(b),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+b-a]).hexdigest())
vm = x.Machine(im)
for pc in (0x26f66f3,0x26f6731):
    check(x.decode(vm.read_code,pc).target==reserve,'reserve xref')
slots = {0x64df480:0x6355830,0x64df588:0x635a7a0,0x64df498:0x141e264}
for s,t in slots.items():
    check(im.relative()[s]==t,'slot')
    print(hex(s),hex(t))
base, ctrl, arg, key, old, new = [x.HEAP_BASE+1024*i for i in (1,2,3,4,5,16)]
token = (71<<57)+31
child = bytes.fromhex('72ae7e166d40c792e7dbbf70ea32b1e8914e802d')


class Failed(Exception):
    pass


def run(cpu,n,failures):
    m = cpu.memory
    m.statics.update(slots)
    m.statics[0x64df508] = 1
    m.put_bytes(base,struct.pack('<9Q',n,old,n,ctrl,31,28-n,n,11,22))
    m.put_bytes(arg,struct.pack('<3Q',base+24,base,token)+child)
    m.put_bytes(ctrl-256,b'\xff'*304)
    m.put_bytes(new-8,b'\x66'*(16+256*max(1,2*n)))
    keys = [bytes([child[0]^i])+child[1:] for i in range(1,n+1)]+[child]
    for i,k in enumerate(keys[:-1]):
        lane = (31+i)%32
        m.write(ctrl+lane,1,71)
        m.write(ctrl-8*(lane+1),8,i)
        m.put_bytes(old+256*i,bytes([i+1])*224+struct.pack('<Q',token)+k+bytes(4))
    m.copy(ctrl+32,ctrl,16)
    original = m.bytes_at(old,256*n)
    requests = []

    def alloc(c):
        r = c.regs
        if n:
            check(r[x.RDI]==old,'old pointer')
        requests.append(r[x.RSI if n else x.RDI])
        # Table metadata changes before allocation, even on the first request.
        lane = (31+n)%32
        check(m.read(ctrl+lane,1)==71 and m.read(ctrl-8*(lane+1),8)==n,'bucket')
        check(m.read(base+48,8)==n+1 and m.read(base+16,8)==n,'ordering')
        if len(requests)<=failures:
            r[x.RAX] = 0
        else:
            m.copy(new,old,256*n)
            m.put_bytes(old,b'\xde'*(256*n))
            r[x.RAX] = new

    def failed(c):
        check((c.regs[x.RDI],c.regs[x.RSI])==(8,requests[-1]),'error ABI')
        raise Failed

    def copy(c):
        r = c.regs
        m.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        r[x.RAX] = r[x.RDI]

    cpu.real = {reserve,0x3ee6280}
    cpu.slots = {slots[0x64df588 if n else 0x64df480]:alloc, slots[0x64df498]:failed, 1:copy}
    cpu.calls = {0x4717440:lambda c: c.regs.__setitem__(x.RAX,token)}
    offsets = []
    try:
        row = cpu.run(entry,{x.RDI:arg})
    except Failed:
        check(m.bytes_at(old,n*256)==original and m.read(base+8,8)==old,'failed move')
    else:
        check(row==new+n*256 and m.read(base+8,8)==new,'new pointer')
        check(m.bytes_at(new,n*256)==original,'old rows')
        check(m.bytes_at(row+224,28)==struct.pack('<Q',token)+child,'new key')
        check(m.bytes_at(row,8)==bytes(8),'initial marker')
        for k in keys+[bytes(20)]:
            m.put_bytes(key,k)
            found = cpu.run(get,{x.RDI:base,x.RSI:key})
            offsets.append(found-new if found else (1<<64)-1)
    cap = m.read(base,8)
    check(m.bytes_at(new-8,8)==m.bytes_at(new+cap*256,8)==b'\x66'*8,'guards')
    result = requests+[0]*(2-len(requests))+[cap]+[m.read(base+i,8) for i in (16,48,40)]+offsets
    return struct.pack('<'+'Q'*len(result),*result)


cases = [(n,f) for n in (0,1,2,3,7,15,16,17,27) for f in range(2 if n<2 else 3)]
ref = subprocess.check_output([sys.argv[1]],input=b''.join(bytes(pair) for pair in cases))
at = 0
for n,f in cases:
    actual = run(vm,n,f)
    check(actual==ref[at:at+len(actual)],(n,f,actual.hex()))
    at += len(actual)
    print(n,f,struct.unpack('<6Q',actual[:48]),actual[48:].hex() or 'error-call')
check(at==len(ref),'size')
print('transitions',len(cases),'queries',at//8-6*len(cases),'transcript',hashlib.sha256(ref).hexdigest())

# Probe the size calculation without allocating a large buffer.
for count in ((1<<55)-1,1<<55,(1<<56)-1,1<<56,(1<<64)-1):
    asked = []
    def reject(c):
        asked.append(c.regs[x.RSI])
        c.regs[x.RAX] = 0

    vm.slots = {slots[0x64df588]:reject}
    vm.memory.put_bytes(arg,b'\x55'*24)
    vm.run(reserve,{x.RDI:arg,x.RSI:2,x.RDX:old,x.RCX:count,x.R8:8,x.R9:256})
    raw = vm.memory.bytes_at(arg,24)
    expected = [count*256] if count*256 <= (1<<63)-8 else []
    check(asked == expected and raw[:16] == struct.pack('<QQ',1,8 if asked else 0),'limit')
    print('limit',count,asked,raw.hex())

for site,before,after,n,f in [(0x26f66ea,1,2,3,0),(0x26f6728,1,2,3,1),
                              (0x26f6715,1,2,3,1),(0x26f66d6,0x76,0x72,1,1)]:
    check(im.blob[im.offset(site)]==before,'site')
    a = run(vm,n,f)
    b = run(x.Machine(im,{site:after}),n,f)
    check(a!=b,'undetected mutation')
    print('rejected',hex(site),before,after,n,f,a[:48].hex(),b[:48].hex())
