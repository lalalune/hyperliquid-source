"""Static #115 signed volume tree projection. MIT."""
import sys, subprocess
from pathlib import Path
from collections import Counter
q=Path(__file__).resolve().parent
sys.path.insert(0,str(q.parent/"volume-ring"))
import check_ring as ring
from check_ring import x, v, decode, ins, calls, compare, mask
from check import sha

slots={0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df508:"memcpy@",
       0x64df568:"memmove@",0x64e93d0:0x36fc5f0,0x64e90d0:0x36e9040}
for line in subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True).splitlines():
    if line.startswith("00000000064") and int(line[:16],16) in slots:
        val=slots[int(line[:16],16)]
        assert (val in line if isinstance(val,str) else int(line.split()[-1],16)==val)
        print(line)
seen,cache,edges=Counter(),{},Counter()
def reset(machine):
    global m,mem,r,free
    m=machine
    mem,r=m.memory,m.regs
    free=x.HEAP_BASE+32768

def run(pc, allocation=None, indirect=()):
    global free
    m.push(0)
    for _ in range(30000):
        if not pc:
            return
        if pc not in ins:
            lo,hi=v.fde(pc)
            assert pc==lo
            print("FDE",hex(lo),hex(hi),sha(v.read(lo,hi-lo)))
            ins.update(decode(lo,hi))
        i=ins[pc]
        seen[pc]+=1
        nxt=pc+i.size
        slot=None
        if 'rip' in i.op_str:
            slot=nxt+i.disp
            assert slot in slots,hex(slot)
            if i.mnemonic=="mov":
                r[getattr(x,i.op_str.split(",")[0].upper())]=slot
                pc=nxt
                continue
        if i.mnemonic=="call" or (i.mnemonic=="jmp" and not i.op_str.startswith("0x")):
            if i.mnemonic=="call":
                m.push(nxt)
            if i.op_str.startswith("0x"):
                target=i.operands[0].imm
            else:
                if slot is None:
                    slot=r[getattr(x,i.op_str.upper())]
                target=slots[slot]
            edges[pc,slot or target]+=1
            if slot is None or slot in indirect or slot in (0x64e93d0,0x64e90d0):
                pc=target
                continue
            dst,src,n=r[x.RDI],r[x.RSI],r[x.RDX]
            if allocation is not None and slot not in (0x64df508,0x64df568):
                dst=allocation(slot,dst,src,n)
            elif slot==0x64df480:
                assert dst in (232,328,1536),dst
                dst,free=free,free+dst+16
            elif slot==0x64df4a0:
                dst=x.POISON
            else:
                assert n<=1536 and (slot==0x64df568 or abs(dst-src)>=n)
                mem.put_bytes(dst,mem.bytes_at(src,n))
            for reg in x.VOLATILE+(x.RDX,):
                r[reg]=x.POISON
            r[x.RAX]=dst
            pc=m.pop()
            continue
        try:
            if pc not in cache:
                cache[pc]=x.decode(m.read_code,pc)
                assert cache[pc].next==nxt
            pc=m.step(cache[pc])
        except Exception:
            print(i)
            raise
    raise AssertionError("loop")

def put(p,*values):
    for j,val in enumerate(values):
        mem.write(p+j*8,8,val)

def rows(p):
    def walk(node,height):
        n=mem.read(node+0xe6,2)
        assert 0<n<=11
        for i in range(n+1):
            if height:
                yield from walk(mem.read(node+0xe8+8*i,8),height-1)
            if i<n:
                yield mem.read(node+0xb8+4*i,4),node+16*i
    n=mem.read(p+24,8)
    data=mem.read(p+8,8)
    cap=mem.read(p,8)
    h=mem.read(p+16,8)
    if cap==1<<63:
        result=list(walk(data,h))
    else:
        result=[]
        for j in range(n):
            a=data+24*((h+j)%cap)
            result.append((mem.read(a,4),a+8))
    keys=[k^0x80000000 for k,_ in result]
    assert len(keys)==n and keys==sorted(set(keys))
    return result

def case(route,h,keys,offset=2):
    reset(ring.m)
    r[:]=[x.POISON]*16
    r[x.RSP]=x.STACK_TOP-512
    mem.reset(65536)
    p=x.HEAP_BASE
    out,data=p+64,p+256
    put(p,67,data,h,64)
    for j in range(64):
        put(data+24*((j+h)%67),(4*(j-32)+offset)&mask,j+1,j+1000)
    result=[]
    for key in keys:
        r[x.RDI],r[x.RSI],r[x.RDX]=out,p,key
        run(route[1])
        r[x.RDI]=out
        run(route[2])
        ptr=r[x.RAX]
        active=rows(p)
        assert dict(active)[key]==ptr
        result.extend([int(mem.read(p,8)==1<<63),len(active),mem.read(ptr,8),mem.read(ptr+8,8)])
        put(ptr,mem.read(ptr,8)+3,mem.read(ptr+8,8)+7)
    for k,a in active:
        result.extend([k,mem.read(a,8),mem.read(a+8,8)])
    return " ".join(map(str,result))

def report():
    for (site,target),n in sorted(edges.items()):
        print("edge",hex(site),hex(target),n)
    print("unique instructions",len(seen),"steps",sum(seen.values()))
if __name__=="__main__":
    cases=[]
    for h in (0,1,32,66):
        for j in range(65):
            key=(4*(j-32)+1)&mask
            keys=[(-126)&mask,key,key,(-82)&mask,126,1<<31,mask>>1,mask]
            a,b=[case(route,h,keys) for route in calls]
            assert a==b
            cases.append(((h,*keys),a))
    for route in calls:
        bad=case(route,65,[1],0)
        print("zero key truncation",bad[:50])
        assert bad.startswith("1 33 0 0 ")
    report()
    print("sample",cases[0])
    compare(q,cases,"rows.len() < 64","rows.len() < 65")
    compare(q,cases,"Self::Tree(tree) => tree.entry(key).or_default()","Self::Tree(tree) => tree.entry(key).or_insert([1,2])")
