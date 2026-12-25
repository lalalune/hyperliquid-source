"""MIT. Double saturation through the #115 settings caller."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'settings-index-growth'))
from check import (x, im, SHA, check, words, cap, child, slots, Stop,
                   grow, drop, entry, get, rows, new, ctrl)

state = x.HEAP_BASE+512
base, moved = state+0x888, rows+16384
sp = x.STACK_TOP-2048
actor = struct.pack('<13dIId', *range(1,14), 7, 0xabcdefff, 14)
reserve = 0x231dc90
links = {**slots, 0x64df588:0x635a7a0, 0x64df498:0x141e264}


def invoke(cpu, value):
    m = cpu.memory
    m.put_bytes(sp-1024,b'\xcd'*2048)
    m.put_bytes(sp+32,child)
    m.put_bytes(sp+0x1b0,value)
    m.put_bytes(sp+0x90,bytes(120))
    cpu.regs[x.RSP],cpu.regs[x.R13] = sp,state
    pc = 0x285cc57
    for _ in range(50000):
        if pc == 0x285d01d:
            return cpu.regs[x.RAX]
        cpu.seen.add(pc)
        pc = cpu.step(x.decode(cpu.read_code,pc))
    raise ValueError('join')


def trial(cpu,n,fail,inplace=False):
    m = cpu.memory
    m.reset(65536)
    m.statics.update({**links,0x64df508:1,0x64df750:2})
    k, size = cap(n),2*n
    token = (71<<57)+n-1
    lanes = [(1<<64)-1]*n
    original = bytearray()
    for i in range(k):
        g,l = divmod(i,16)
        lanes[(n-1+8*g*(g+1)+l)%n] = i
        original.extend(bytes([i+1])*224+words(token)+bytes([child[0]^(i+1)])+child[1:]+bytes(4))
    tags = bytes(71 if i<k else 255 for i in lanes)
    before = words(*reversed(lanes))+tags.ljust(16,b'\xff')+tags[:16]
    header = words(k,rows,k,ctrl,n-1,0,k,11,22)
    m.put_bytes(base,header)
    m.put_bytes(rows,bytes(original))
    m.put_bytes(ctrl-8*n,before)
    m.put_bytes(new,bytes(9*size+16))
    expected = subprocess.check_output([sys.argv[1]],input=words(n,*lanes,*([token]*(k+1))))
    dest = rows if inplace else moved
    events = []
    pending = words(new+8*size,size-1,cap(size)-k-1,k+1,11,22)

    def snapshot():
        check(m.bytes_at(base,72)==words(k,rows,k)+pending,'pending descriptor')
        check(m.bytes_at(rows,len(original))==original,'pending rows')
        check(m.bytes_at(new,len(expected))==expected,'pending index')

    def alloc(c):
        events.append(('index',c.regs[x.RDI]))
        c.regs[x.RAX] = 0 if fail==-1 else new

    def release(c):
        r = c.regs
        events.append(('free',r[x.RDI]-ctrl,r[x.RSI]))
        check(m.bytes_at(base,72)==words(k,rows,k,new+8*size,size-1,cap(size)-k,k,11,22),'release')
        m.put_bytes(ctrl-8*n,b'\xde'*len(before))

    def resize(c):
        r = c.regs
        snapshot()
        check(r[x.RDI]==rows,'resize pointer')
        events.append(('rows',r[x.RSI]))
        r[x.RAX] = 0
        if len(events)-2>fail:
            if not inplace:
                m.copy(dest,rows,len(original))
                m.put_bytes(rows,b'\xdd'*len(original))
            r[x.RAX] = dest

    def error(c):
        events.append(('stop',c.regs[x.RDI],c.regs[x.RSI]))
        raise Stop

    def memory(c):
        r = c.regs
        if r[x.RDI]==new+8*size:
            check((r[x.RSI],r[x.RDX])==(255,size+16),'fill')
            m.put_bytes(r[x.RDI],b'\xff'*(size+16))
        else:
            m.copy(r[x.RDI],r[x.RSI],r[x.RDX])
        r[x.RAX] = r[x.RDI]

    cpu.real = {0x26fe590,entry,grow,drop,reserve,0x3ee6280,get}
    cpu.calls = {a:lambda c:c.regs.__setitem__(x.RAX,token) for a in (0x2b6e540,0x4717440)}
    cpu.slots = {1:memory,2:memory,0x6355830:alloc,0x635de30:release,
                 0x635a7a0:resize,0x141e251:error,0x141e264:error}
    length = 9*size+16
    want = [('index',length)]
    if fail==-1:
        want.append(('stop',16,length))
    else:
        want.extend([('free',-8*n,9*n+16),('rows',512*k)])
        if fail:
            want.append(('rows',256*(k+1)))
        if fail==2:
            want.append(('stop',8,256*(k+1)))
    try:
        ptr = invoke(cpu,actor)
    except Stop:
        check(fail in (-1,2),'unexpected stop')
        if fail==2:
            snapshot()
        else:
            check(m.bytes_at(base,72)==header and m.bytes_at(ctrl-8*n,len(before))==before,'original')
            check(m.bytes_at(rows,len(original))==original,'original rows')
    else:
        check(fail in (0,1) and ptr==dest+256*k,'result')
        check(m.bytes_at(base,72)==words(k+1 if fail else k*2,dest,k+1)+pending,'installed')
        check(m.bytes_at(new,len(expected))==expected and m.bytes_at(dest,len(original))==original,'stable')
        check(m.bytes_at(ptr,128)==words(1)+actor and m.bytes_at(ptr+224,28)==words(token)+child,'child')
    check(events==want,events)
    return events,m.bytes_at(base,72)


if __name__=='__main__':
    print(SHA,sys.version.split()[0])
    vm = x.Machine(im)
    for a in (0x285c7e0,0x26fe590,entry,grow,drop,reserve,0x3ee6280):
        start,end = im.exact_fde(a)
        check(a==start,'FDE')
        print(hex(a),hex(end),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+end-a]).hexdigest())
    for s,t in links.items():
        check(im.relative()[s]==t,'slot')
        print(hex(s),hex(t))
    for n in (4,8,16,32,64):
        for f in (-1,0,1,2):
            for same in ([False,True] if f in (0,1) else [False]):
                events,data = trial(vm,n,f,same)
                print(n,f,same,events,data.hex())
    check({0x285cfab,0x26f64ac,0x26f66f3,0x26f6731,0x231dd0b,0x26f67a7}<=vm.seen,'calls')
    for pc,old,bad in [(0x26f66ea,1,2),(0x26f6715,1,2)]:
        check(vm.read_code(pc,1)==bytes([old]),'site')
        try:
            trial(x.Machine(im,{pc:bad}),16,1)
        except ValueError as e:
            check(str(e).startswith("[('index'") if pc==0x26f66ea else str(e)=='installed','mutation')
            print('rejected',hex(pc),str(e))
        else:
            raise ValueError('survived')
