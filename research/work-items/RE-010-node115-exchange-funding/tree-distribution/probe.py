"""Static begin-block read, header move and reset. No target process."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import img, slots, helper, f, x, OWNER, CH, STACK, MAX, fragment, missing

base = f.SELF-24
ring = CH+0x2000
data = CH+0x2400
shared = CH+0x4000


class Stop(Exception):
    pass


def case(height, count, stop, patch=None):
    m = x.Machine(img, patch)
    mem = m.memory
    mem.reset()
    for slot in (0x64e7898, 0x64e78a8, 0x64df4a0):
        mem.statics[slot] = slots[slot]
    m.regs[x.RSP], m.regs[x.RBX] = STACK, OWNER
    def items(n, factor):
        return [(i, [f.to_bits((i+1)*factor)]*(1+i%3)) for i in range(n)]
    n = (7, 17, 71)[height]
    maps = {k: [] for k,_ in f.MAPS}
    cases = [f.Case('tree','btree',items(n,0.0001),0,maps,0,height=height,chunks=[2,6,6] if height==2 else [3]),
             f.Case('ring','deque',items(3,-0.001),0,maps,0,cap=5,head=4)]
    mem.heap[:f.USED] = helper.fresh(cases[0])
    lengths = {}
    def link(node, h):
        size = mem.read(node+0x16a,2)
        for j in range(size):
            lengths[mem.read(node+8+8*j,8)] = node+0x70+24*j
        if h:
            for j in range(size+1):
                child = mem.read(node+0x170+j*8,8)
                mem.write(child,8,node)
                mem.write(child+0x168,2,j)
                link(child,h-1)
    link(mem.read(base+0x140,8),height)
    assert sorted(lengths)==list(range(n))
    addresses = [lengths[i] for i in range(n)]
    for i, (key, vec) in enumerate(cases[1].items):
        at = ring+32*((4+i)%5)
        for j,v in enumerate([key,4,data+32*i,len(vec)]):
            mem.write(at+8*j,8,v)
        for j,v in enumerate(vec):
            mem.write(data+32*i+8*j,8,v)
        addresses.append(at+24)
    for j,v in enumerate([5,ring,4,3]):
        mem.write(base+512+0x138+8*j,8,v)
    for a,v in [(STACK+24,OWNER),(STACK+0x280,16),(STACK+0x288,missing),
                (STACK+0x290,0),(OWNER+0x3ac8,base),(OWNER+0x7c8,CH),
                (OWNER+0x3ad0,2),(OWNER+0x7d0,2)]:
        mem.write(a,8,v)
    for i,num in enumerate([count,4]):
        for off,v in [(16,num),(80,0),(0x4c8,0)]:
            mem.write(CH+i*1296+off,8,v)
    rates, events, writes = {}, [], []
    def read(cpu):
        i,rem = divmod(cpu.regs[x.RDI]-base-24,512)
        assert not rem
        c = cases[i]
        c.key = cpu.regs[x.RSI]
        _, (res,_) = helper.run(c)
        assert res[0] in ('some','none')
        cpu.regs[x.RAX] = int(res[0]=='some')
        cpu.xmm_result = res[1] if len(res)>1 else x.POISON
    def insert(cpu):
        assert cpu.regs[x.RDI] == STACK+96
        k = cpu.regs[x.RSI]
        rates[k] = cpu.xmm[0] & MAX
        assert len(rates)<=64
        mem.write(shared+k*16,8,k)
        mem.write(shared+k*16+8,8,rates[k])
        for j,v in enumerate([64,shared,0,len(rates)]):
            mem.write(STACK+96+8*j,8,v)
    def release(cpu):
        assert (cpu.regs[x.RDI],cpu.regs[x.RSI])==(missing,128)
        events.append('released')
    def settle(cpu):
        i,rem = divmod(cpu.regs[x.RSI]-CH,1296)
        assert not rem and events[0]=='released'
        assert writes == addresses[:n*i], "order"
        h = cpu.regs[x.R8]
        assert [mem.read(h+j*8,8) for j in range(4)]==[64,shared,0,len(rates)], 'header'
        events.append(i)
        events.extend(mem.read(shared+k*16+8,8) for k in range(len(rates)))
        if i==stop:
            raise Stop
        mem.write(cpu.regs[x.RDI],8,0)
    m.slots.update({f.RATE:read,0x44770f0:settle,0x635de30:release})
    m.calls[0x2dc13a0]=insert
    fragment(m,0x2bdfbb8,(0x2bdfda9,),20000)
    before = mem.heap[:]
    pc = 0x2bdfda9
    try:
        for _ in range(10000):
            pc = fragment(m,pc,(0x2bdffa4,0x2be01b4),1000)
            if pc==0x2be01b4:
                break
            writes.append(m.regs[x.RDX]+16)
            pc=m.step(x.decode(m.read_code,pc))
        else:
            raise AssertionError('iteration')
    except Stop:
        pass
    assert writes==addresses[:[0,n,n+3][stop]], 'order'
    for a in writes:
        before[a-x.HEAP_BASE:a-x.HEAP_BASE+8]=bytes(8)
    assert before==mem.heap, 'footprint'
    return [*events[1:], 'lengths', *(mem.read(a,8) for a in addresses)]


if __name__=='__main__':
    for addr in (0x2bdf8f0, f.RATE, 0x44770f0, 0x635de30):
        print('FDE', *map(hex,img.exact_fde(addr)))
    for h,n in enumerate((7,17,71)):
        for c in (0, min(n,36), min(n+1,64)):
            for stop in range(3):
                print(h,c,stop,':',*case(h,c,stop))
    for va,old,new,reason in [(0x2bdfdb4,0x70,0x60,'header'),
                              (0x2be0123,0x78,0x70,'order'),
                              (0x2bdffa7,16,8,'footprint')]:
        assert img.blob[img.offset(va)]==old
        try:
            case(2,64,2,{va:new})
        except AssertionError as exc:
            assert str(exc)==reason
            print('rejected',hex(va),old,new,reason)
        else:
            raise AssertionError('mutation survived')
