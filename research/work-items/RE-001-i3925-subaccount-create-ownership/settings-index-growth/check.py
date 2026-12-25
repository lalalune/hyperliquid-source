"""MIT. Interpret #115 child index replacement through free and readback."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import x, check, SHA

im = x.load_image(expected=SHA)
entry, grow, drop, get = 0x26f6360, 0x3ed89a0, 0x3ddd030, 0x4716f00
slots = {0x64e63e0:grow, 0x64df480:0x6355830, 0x64df4a0:0x635de30, 0x64df490:0x141e251}
base, arg, key, ctrl, new, rows = [x.HEAP_BASE+1024*i for i in (1,2,3,4,5,8)]
child = bytes.fromhex('72ae7e166d40c792e7dbbf70ea32b1e8914e802d')


def words(*v):
    return struct.pack('<'+'Q'*len(v), *v)


def cap(n):
    return n-1 if n <= 8 else n*7//8


class Stop(Exception):
    pass


def trial(cpu, n, mixed, fail=False):
    m = cpu.memory
    m.reset(32768)
    m.statics.update(slots)
    m.statics.update({0x64df508:1, 0x64df750:2})
    k = cap(n)
    size = max(4,2*n)
    events = []
    header = words(64,rows,k,ctrl,n-1,0,k,11,22)
    m.put_bytes(base,header)
    keys = [bytes([child[0]^i])+child[1:] for i in range(1,k+1)]+[child]
    hashes = [((i+1 if mixed else 71)<<57)+n-1+(i%2*n if mixed else 0) for i in range(k+1)]
    m.put_bytes(arg,words(base+24,base,hashes[k])+child)
    original = b''.join(bytes([i+1])*224+words(hashes[i])+keys[i]+bytes(4) for i in range(k))
    m.put_bytes(rows,original)
    lanes = [(1<<64)-1]*n
    for i in range(k):
        group, lane = divmod(i,16)
        lanes[(n-1+8*group*(group+1)+lane)%n] = i
    tags = bytes(hashes[i]>>57 if i<k else 255 for i in lanes)
    before = words(*reversed(lanes))+tags.ljust(16,b'\xff')+tags[:16]
    m.put_bytes(ctrl-8*n,before)
    m.put_bytes(new-8,b'G'*8+bytes(size*9+16)+b'G'*8)

    def alloc(c):
        events.append(('alloc',c.regs[x.RDI]))
        c.regs[x.RAX] = 0 if fail else new

    def fill(c):
        r = c.regs
        check((r[x.RDI],r[x.RSI],r[x.RDX])==(new+8*size,255,size+16),'fill')
        m.put_bytes(r[x.RDI],b'\xff'*r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def release(c):
        r = c.regs
        events.append(('free',r[x.RDI]-ctrl,r[x.RSI],r[x.RDX]))
        check(m.bytes_at(base+24,32)==words(new+8*size,size-1,cap(size)-k,k),'publish')
        m.put_bytes(ctrl-8*n,b'\xde'*len(before))

    def copy(c):
        r = c.regs
        m.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def error(c):
        events.append(('error',c.regs[x.RDI],c.regs[x.RSI]))
        raise Stop

    cpu.slots = {1:copy,2:fill,0x6355830:alloc,0x635de30:release,0x141e251:error}
    cpu.real = {grow,drop,0x3ee6280}
    try:
        result = cpu.run(entry,{x.RDI:arg})
    except Stop:
        check(fail and m.bytes_at(base,72)==header and m.bytes_at(ctrl-n*8,len(before))==before,'failure')
        check(m.bytes_at(rows,k*256)==original,'failure rows')
        return events, b''
    check(not fail and result==rows+k*256,'append')
    check(m.bytes_at(base,72)==words(64,rows,k+1,new+size*8,size-1,cap(size)-k-1,k+1,11,22),'header')
    check(m.bytes_at(rows,k*256)==original and m.bytes_at(result+224,28)==words(hashes[k])+child,'rows')
    check(m.bytes_at(new-8,8)==m.bytes_at(new+size*9+16,8)==b'G'*8,'guards')
    actual = m.bytes_at(new,size*9+16)
    expected = subprocess.check_output([sys.argv[1]],input=words(n,*lanes,*hashes))
    check(actual==expected,('index',n,actual.hex(),expected.hex()))
    for i,addr in enumerate(keys+[bytes(20)]):
        m.put_bytes(key,addr)
        cpu.calls = {0x4717440:lambda c: c.regs.__setitem__(x.RAX,hashes[i%(k+1)])}
        found = cpu.run(get,{x.RDI:base,x.RSI:key})
        check(found==(rows+256*i if i<=k else 0),'readback')
    return events,actual


if __name__ == '__main__':
    print(SHA,sys.version.split()[0])
    for a,b in [(entry,0x26f67f0),(grow,0x3ed9141),(drop,0x3ddd0d2),(get,0x4716fd3),(0x3ee6280,0x3ee63bc)]:
        check(im.exact_fde(a)==(a,b),'FDE')
        print(hex(a),hex(b),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+b-a]).hexdigest())
    for s,t in slots.items():
        check(im.relative()[s]==t,'slot')
        print(hex(s),hex(t))
    vm = x.Machine(im)
    for n in (4,8,16,32,64):
        for mixed,fail in [(False,False),(True,False),(False,True)]:
            events,data = trial(vm,n,mixed,fail)
            length = 18*n+16
            check(events==[('alloc',length), ('error',16,length) if fail else ('free',-8*n,9*n+16,0)],'events')
            print(n,mixed,fail,events,data.hex() or 'stopped')
    check({0x26f64ac,grow,0x3ed8fed,drop,0x3ddd096,0x3ed8fb1} <= vm.seen,'xref')
    for pc,old,new_byte in [(0x3ed8ed1,8,7),(0x3ed8ed6,224,216),(0x3ddd074,17,18)]:
        check(im.blob[im.offset(pc)]==old,'mutation site')
        try:
            events,_ = trial(x.Machine(im,{pc:new_byte}),32,True)
            check(events[-1]==('free',-256,304,0),'release size')
        except ValueError as e:
            reason = str(e).split(',')[0]
            check(reason in ("('index'",'release size'),'unexpected divergence')
            print('rejected',hex(pc),old,new_byte,reason.strip("('"))
        else:
            raise ValueError('mutation survived')
