"""MIT. Interpret #115 child index replacement through free and readback."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'child-index96'))
from follow import x, check, SHA, im, table as base, child, words, sp, state, insert as entry, lookup as get
from check import cap, Stop, drop, ctrl, new, rows

grow = 0x3ee0720
slots = {0x64e6280:grow, 0x64df480:0x6355830, 0x64df4a0:0x635de30, 0x64df490:0x141e251}
arg, key = rows+8192, rows+8256


def trial(cpu, n, mixed, fail=False):
    m = cpu.memory
    m.reset(32768)
    m.statics.update(slots)
    m.statics.update({0x64df750:2})
    k = cap(n)
    size = max(4,2*n)
    events = []
    header = words(64,rows,k,ctrl,n-1,0,k,11,22)
    m.put_bytes(base,header)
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

    def error(c):
        events.append(('error',c.regs[x.RDI],c.regs[x.RSI]))
        raise Stop

    cpu.slots = {2:fill,0x6355830:alloc,0x635de30:release,0x141e251:error}
    cpu.real = {entry,get,grow,drop}
    cpu.calls = {0x2b6e540:lambda c:c.regs.__setitem__(x.RAX,hashes[k])}
    try:
        pc = 0x285d01d
        for _ in range(50000):
            if pc==0x285d0c2:
                break
            cpu.seen.add(pc)
            pc = cpu.step(x.decode(cpu.read_code,pc))
        else:
            raise ValueError('join')
        result = cpu.regs[x.RAX]
    except Stop:
        check(fail and m.bytes_at(base,72)==header and m.bytes_at(ctrl-n*8,len(before))==before,'failure')
        check(m.bytes_at(rows,k*96+96)==original+b'\xcd'*96,'failure rows')
        check(0x3ee0d31 in cpu.seen and drop not in cpu.seen,'failure path')
        return events, b''
    check(not fail and result==rows+k*96+8,'append')
    check(m.bytes_at(base,72)==words(64,rows,k+1,new+size*8,size-1,cap(size)-k-1,k+1,11,22),'header')
    check(m.bytes_at(rows,k*96)==original and m.bytes_at(result-8,8)==words(hashes[k]) and m.bytes_at(result+64,20)==child,'rows')
    check(m.bytes_at(new-8,8)==m.bytes_at(new+size*9+16,8)==b'G'*8,'guards')
    actual = m.bytes_at(new,size*9+16)
    expected = subprocess.check_output([sys.argv[1]],input=words(n,*lanes,*hashes))
    check(actual==expected,('index',n,actual.hex(),expected.hex()))
    for i,addr in enumerate(keys+[bytes(20)]):
        m.put_bytes(key,addr)
        m.put_bytes(arg,words(key,rows,k+1))
        found = cpu.run(get,{x.RDI:base+24,x.RSI:hashes[i%(k+1)],x.RDX:arg})
        if i<=k:
            check(new+8<=found<=new+8*size and m.read(found-8,8)==i,'readback')
        else:
            check(found==0,'miss')
    check({0x26f6df4,grow,0x3ee0d6d,drop,0x3ddd096,0x3ee0c56} <= cpu.seen,'xref')
    return events,actual


if __name__ == '__main__':
    print(SHA,sys.version.split()[0])
    for a,b in [(entry,0x26f6fee),(grow,0x3ee0ec1),(drop,0x3ddd0d2),(get,0x26fe80c),(0x285c7e0,0x285d19b)]:
        check(im.exact_fde(a)==(a,b),'FDE')
        print(hex(a),hex(b),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+b-a]).hexdigest())
    for s,t in slots.items():
        check(im.relative()[s]==t,'slot')
        print(hex(s),hex(t))
    for n in (4,8,16,32,64):
        for mixed,fail in [(False,False),(True,False),(False,True)]:
            events,data = trial(x.Machine(im),n,mixed,fail)
            length = 18*n+16
            check(events==[('alloc',length), ('error',16,length) if fail else ('free',-8*n,9*n+16,0)],'events')
            print(n,mixed,fail,events,data.hex() or 'stopped')
    for pc,old,new_byte in [(0x3ee0c55,5,4),(0x3ee0c51,0x40,0x00)]:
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
