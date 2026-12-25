"""MIT. Child table immediately after settings inheritance, no growth."""
import sys
import subprocess
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'settings-dual-growth'))
from dual import x, im, SHA, check, words, sp, state, child

table = state+0x968
rows,ctrl = x.HEAP_BASE+8192,x.HEAP_BASE+4096
lookup,insert = 0x26fe6d0,0x26f6bd0
bounds = im.relative()[0x64df620]


class BadIndex(Exception):
    pass


def replay(cpu,k,hit,start,invalid=False):
    m,r = cpu.memory,cpu.regs
    m.reset(16384)
    token = (43<<57)+start
    lanes = [2**64-1]*32
    data = bytearray()
    for i in range(k):
        key = bytearray(child)
        if i!=hit:
            key[i%20] ^= 1+i//20
        data.extend(words(token)+bytes([i+1])*64+key+bytes(4))
        lanes[(start+i)%32] = i
    if invalid:
        lanes[start] = k

    def image():
        tags = bytes(43 if i!=2**64-1 else 255 for i in lanes)
        return words(*reversed(lanes))+tags+tags[:16]

    def descriptor(count):
        return words(28,rows,count,ctrl,31,28-count,count,11,22)

    def hashed(c):
        check((r[x.RDI],r[x.RSI])==(11,22) and m.bytes_at(r[x.RDX],20)==child,'hash')
        r[x.RAX] = token

    def stop(c):
        check((r[x.RDI],r[x.RSI])==(k,k),'bounds')
        raise BadIndex

    initial = image()
    m.put_bytes(table,descriptor(k))
    m.put_bytes(ctrl-256,initial)
    m.put_bytes(rows,data+b'\xcd'*(96*(28-k)))
    m.put_bytes(sp+32,child)
    r[x.RSP],r[x.R13] = sp,state
    m.statics[0x64df620] = bounds
    cpu.calls = {0x2b6e540:hashed}
    cpu.slots = {bounds:stop}
    cpu.real = {lookup,insert}
    pc = 0x285d01d
    try:
        for _ in range(10000):
            if pc==0x285d0c2:
                break
            cpu.seen.add(pc)
            pc = cpu.step(x.decode(cpu.read_code,pc))
        else:
            raise ValueError('join')
    except BadIndex:
        check(invalid and insert not in cpu.seen and 0x26fe7f9 in cpu.seen,'stop')
        check(m.bytes_at(table,72)==descriptor(k) and m.bytes_at(ctrl-256,304)==initial,'index')
        check(m.bytes_at(rows,len(data))==data,'stable')
        return 'bounds'
    check(not invalid and {lookup,insert}<=cpu.seen,'path')
    expected = subprocess.check_output([sys.argv[1]],input=words(token)+child+data)
    offset = int.from_bytes(expected[:8],'little')
    count = (len(expected)-8)//96
    if count>k:
        lanes[(start+k)%32] = k
    check(r[x.RAX]==rows+offset,'pointer')
    check(m.bytes_at(table,72)==descriptor(count),'descriptor')
    check(m.bytes_at(ctrl-256,304)==image(),'index')
    check(m.bytes_at(rows,2688)==expected[8:]+b'\xcd'*(96*(28-count)),'rows')
    return offset,m.bytes_at(rows+offset-8,96).hex()


if __name__=='__main__':
    print(SHA,sys.version.split()[0],child.hex(),hex(bounds))
    for addr in (0x285c7e0,lookup,insert):
        a,b = im.exact_fde(addr)
        check(a==addr,'FDE')
        print(hex(a),hex(b))
    for start in (0,15,29,31):
        for k in (0,1,15,16,20,27):
            for hit in sorted({-1,0,k-1}):
                if hit<k:
                    print(start,k,hit,*replay(x.Machine(im),k,hit,start))
        print(start,20,replay(x.Machine(im),20,-1,start,True))
    for pc,old,bad,why in [(0x26fe762,5,4,'pointer'),(0x26f6d70,2,3,'rows'),(0x26f6dcc,8,16,'pointer')]:
        check(im.blob[im.offset(pc)]==old,'site')
        try:
            replay(x.Machine(im,{pc:bad}),20,19 if pc==0x26fe762 else -1,31)
        except ValueError as e:
            check(str(e)==why,str(e))
            print('rejected',hex(pc),why)
        else:
            raise ValueError('survived')
