"""MIT. Static child entry from the live handler through reserve."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'child-index96'))
from follow import x, im, SHA, check, table, sp, state, child, rows, ctrl, words, lookup, insert

reserve = 0x231dc90
moved = rows+8192
slots = {0x64df480:0x6355830, 0x64df588:0x635a7a0, 0x64df498:0x141e264}


class Failed(Exception):
    pass


def run(cpu, case, inplace):
    n, failures, first, second, cap, count = case
    m, r = cpu.memory, cpu.regs
    m.reset(32768)
    m.statics.update(slots)
    token = (43<<57)+31
    original = b''.join(words(token)+bytes([i])*64+bytes([i])+child[1:]+bytes(4)
                        for i in range(1,n+1))
    dest = rows if inplace else moved
    m.put_bytes(rows,original)
    m.put_bytes(dest+n*96,b'\xcd'*(96*max(1,n)))
    m.put_bytes(dest-8,b'G'*8)
    m.put_bytes(dest+96*max(1,2*n),b'G'*8)
    m.put_bytes(sp+32,child)
    r[x.RSP],r[x.R13] = sp,state

    def header(c,p,l,k):
        return words(c,p,l,ctrl,31,28-k,k,11,22)

    def index(k):
        lanes = [2**64-1]*32
        for i in range(k):
            lanes[(31+i)%32] = i
        tags = bytes(43 if i<k else 255 for i in lanes)
        return words(*reversed(lanes))+tags+tags[:16]

    m.put_bytes(table,header(n,rows,n,n))
    m.put_bytes(ctrl-256,index(n))
    requests = []

    def allocate(c):
        check(m.bytes_at(table,72)==header(n,rows,n,n+1),'publication')
        check(m.bytes_at(ctrl-256,304)==index(n+1),'buckets')
        if n:
            check(r[x.RDI]==rows,'realloc pointer')
        requests.append(r[x.RSI if n else x.RDI])
        if len(requests)<=failures:
            r[x.RAX] = 0
        else:
            if not inplace:
                m.copy(dest,rows,n*96)
                m.put_bytes(rows,b'\xde'*(n*96))
            r[x.RAX] = dest

    def error(c):
        check((r[x.RDI],r[x.RSI])==(8,requests[-1]),'error args')
        raise Failed

    cpu.calls = {0x2b6e540:lambda c:r.__setitem__(x.RAX,token)}
    cpu.slots = {slots[0x64df588 if n else 0x64df480]:allocate,slots[0x64df498]:error}
    cpu.real = {lookup,insert,reserve}
    pc = 0x285d01d
    try:
        for _ in range(10000):
            if pc==0x285d0c2:
                break
            cpu.seen.add(pc)
            pc = cpu.step(x.decode(cpu.read_code,pc))
        else:
            raise ValueError('join')
    except Failed:
        check(count==n and 0x26f6fe0 in cpu.seen,'failure')
        check(m.bytes_at(rows,96*n)==original,'retained')
        dest_ptr = rows
    else:
        check(count==n+1,'success')
        expected = subprocess.check_output([sys.argv[2]],input=words(token)+child+original)
        check(r[x.RAX]==dest+int.from_bytes(expected[:8],'little'),'pointer')
        check(m.bytes_at(dest,count*96)==expected[8:],'contents')
        dest_ptr = dest
    check(requests==[v for v in (first,second) if v],'requests')
    check(m.bytes_at(table,72)==header(cap,dest_ptr,count,n+1),'header')
    check(m.bytes_at(ctrl-256,304)==index(n+1),'index')
    check(m.bytes_at(dest-8,8)==m.bytes_at(dest+96*max(1,2*n),8)==b'G'*8,'guards')
    check(m.bytes_at(dest+count*96,96*(max(1,2*n)-count))==b'\xcd'*(96*(max(1,2*n)-count)),'tail')
    return hashlib.sha256(m.bytes_at(dest_ptr,96*count)).hexdigest()


if __name__=='__main__':
    print(SHA,sys.version.split()[0])
    for addr in (0x285c7e0,lookup,insert,reserve):
        a,b = im.exact_fde(addr)
        print(hex(a),hex(b),hashlib.sha256(im.blob[im.offset(a):im.offset(a)+b-a]).hexdigest())
    for s,t in slots.items():
        check(im.relative()[s]==t,'relocation')
        print(hex(s),hex(t))
    vm = x.Machine(im)
    for pc in (0x26f6e82,0x26f6f59):
        check(x.decode(vm.read_code,pc).target==reserve,'xref')
    for line in subprocess.check_output([sys.argv[1]]).splitlines():
        case = tuple(map(int,line.split()))
        for inplace in (False,True) if case[0] and case[-1]>case[0] else (False,):
            print(*case,int(inplace),run(vm,case,inplace))
    for pc,old,bad,f in [(0x26f6e78,96,80,0),(0x26f6f4f,96,80,1),(0x26f6f3d,1,2,1)]:
        check(im.blob[im.offset(pc)]==old,'site')
        try:
            run(x.Machine(im,{pc:bad}),(7,f,1344,768*f,8 if f else 14,8),False)
        except ValueError as e:
            check(str(e)=='requests',str(e))
            print('rejected',hex(pc),old,bad,e)
        else:
            raise ValueError('survived')
