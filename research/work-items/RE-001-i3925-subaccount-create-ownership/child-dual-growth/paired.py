"""MIT. Child index replacement followed by full row-vector reserve."""
import sys
from pathlib import Path
import hashlib
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'child-index-rebuild'))
from rebuild import (im, SHA, x, entry, get, slots, grow, drop, base, ctrl, rows,
                     cap, words, state, child, sp, new, check, Stop, arg, key)

reserve = 0x231dc90
links = dict(slots)
links.update({0x64df588:0x635a7a0,0x64df498:0x141e264})


def trial(cpu,n,mixed,failures,inplace):
    m,r = cpu.memory,cpu.regs
    m.reset(32768)
    m.statics.update(links)
    m.statics[0x64df750] = 2
    k,size = cap(n),2*n
    dest = rows if inplace else rows+12288
    events = []
    m.put_bytes(base,words(k,rows,k,ctrl,n-1,0,k,11,22))
    keys = [bytes([child[0]^i])+child[1:] for i in range(1,k+1)]+[child]
    hashes = [((i+1 if mixed else 71)<<57)+n-1+(i%2*n if mixed else 0) for i in range(k+1)]
    m.put_bytes(sp+32,child)
    cpu.regs[x.RSP],cpu.regs[x.R13] = sp,state
    original = b''.join(words(hashes[i])+bytes([i+1])*64+keys[i]+bytes(4) for i in range(k))
    m.put_bytes(rows,original+b"\xcd"*96)
    lanes = [(1<<64)-1]*n
    for i in range(k):
        group, lane = divmod(i,16)
        lanes[(n-1+8*group*(group+1)+lane)%n] = i
    tags = bytes(hashes[i]>>57 if i<k else 255 for i in lanes)
    before = words(*reversed(lanes))+tags.ljust(16,b'\xff')+tags[:16]
    m.put_bytes(ctrl-8*n,before)
    m.put_bytes(new-8,b'G'*8+bytes(size*9+16)+b'G'*8)

    m.put_bytes(dest+96*k,b'\xcd'*(96*k))
    expected = subprocess.check_output([sys.argv[1]],input=words(n,*lanes,*hashes))

    def header(c,p,l,count):
        return words(c,p,l,new+8*size,size-1,cap(size)-count,count,11,22)

    def alloc(c):
        check(not events and r[x.RDI]==9*size+16,'index request')
        events.append(('alloc',r[x.RDI]))
        r[x.RAX] = new

    def fill(c):
        check((r[x.RDI],r[x.RSI],r[x.RDX])==(new+8*size,255,size+16),'fill')
        m.put_bytes(r[x.RDI],b'\xff'*r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def release(c):
        check(len(events)==1 and m.bytes_at(base,72)==header(k,rows,k,k),'release')
        check((r[x.RDI],r[x.RSI])==(ctrl-8*n,len(before)),'old table')
        events.append(('free',len(before)))
        m.put_bytes(ctrl-8*n,b'\xde'*len(before))

    def resize(c):
        attempt = len(events)-2
        check(attempt in (0,1) and r[x.RDI]==rows,'order')
        check(m.bytes_at(base,72)==header(k,rows,k,k+1),'pending')
        check(m.bytes_at(new,len(expected))==expected,'index')
        check(r[x.RSI]==96*(2*k if not attempt else k+1),'request')
        events.append(('resize',r[x.RSI]))
        if attempt<failures:
            r[x.RAX] = 0
            return
        if not inplace:
            m.copy(dest,rows,96*k)
            m.put_bytes(rows,b'\xde'*(96*k))
        r[x.RAX] = dest

    def error(c):
        check((r[x.RDI],r[x.RSI])==(8,96*(k+1)),'error')
        events.append(('error',8,r[x.RSI]))
        raise Stop

    cpu.slots = {2:fill,0x6355830:alloc,0x635de30:release,0x635a7a0:resize,0x141e264:error}
    cpu.real = {entry,get,grow,drop,reserve}
    cpu.calls = {0x2b6e540:lambda c:r.__setitem__(x.RAX,hashes[k])}
    pc = 0x285d01d
    try:
        for _ in range(50000):
            if pc==0x285d0c2:
                break
            cpu.seen.add(pc)
            pc = cpu.step(x.decode(cpu.read_code,pc))
        else:
            raise ValueError('join')
    except Stop:
        check(failures==2 and 0x26f6fe0 in cpu.seen,'failure')
        check(m.bytes_at(base,72)==header(k,rows,k,k+1),'terminal descriptor')
        check(m.bytes_at(rows,96*k+96)==original+b'\xcd'*96,'retained')
    else:
        check(failures<2,'success')
        check(m.bytes_at(base,72)==header(k+1 if failures else 2*k,dest,k+1,k+1),'descriptor')
        model = subprocess.check_output([sys.argv[2]],input=words(hashes[k])+child+original)
        check(r[x.RAX]==dest+int.from_bytes(model[:8],'little'),'result')
        check(m.bytes_at(dest,len(model)-8)==model[8:],'row')
    check(m.bytes_at(new,len(expected))==expected,'final index')
    check({0x26f6df4,grow,drop,0x26f6e82,reserve}<=cpu.seen and
          (0x26f6f59 in cpu.seen)==bool(failures),'calls')
    print(n,mixed,failures,inplace,events,m.bytes_at(base,72).hex(),hashlib.sha256(expected).hexdigest())


if __name__=='__main__':
    print(SHA,sys.version.split()[0])
    for a in (entry,grow,drop,reserve,get,0x285c7e0):
        start,end = im.exact_fde(a)
        check(a==start,'start')
        print(hex(a),hex(end),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+end-a]).hexdigest())
    for s,t in links.items():
        check(im.relative()[s]==t,'slot')
        print(hex(s),hex(t))
    for n in (4,8,16,32,64):
        for mixed in (False,True):
            for failures in range(3):
                for inplace in ([False] if failures==2 else [False,True]):
                    trial(x.Machine(im),n,mixed,failures,inplace)
    for pc,old,alt,why in [(0x26f6f3d,1,2,'request'),(0x3ee0c55,5,4,'index')]:
        check(im.blob[im.offset(pc)]==old,'mutation')
        try:
            trial(x.Machine(im,{pc:alt}),32,True,1,False)
        except ValueError as e:
            check(str(e)==why,str(e))
            print('rejected',hex(pc),old,alt,why)
        else:
            raise ValueError('survived')
