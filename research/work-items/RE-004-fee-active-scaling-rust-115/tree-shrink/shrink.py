"""Static #115 retained small trees. MIT."""
from pathlib import Path
import sys
q=Path(__file__).resolve().parent
sys.path.insert(0,str(q.parent/'tree-volume'))
import tree as t
from tree import x,mask,put,calls,compare
from check import rel
indirect={0x64e6900:0x43bbf00,0x64eab90:0x455fe90,0x64eac98:0x455de90,0x64e6530:0x43bbf00}
for slot,target in indirect.items():
    assert rel[slot][0]==target
    print(hex(slot),hex(target),rel[slot][1])
t.slots.update(indirect)
assert rel[0x64df588][0]==0x635a7a0
t.slots[0x64df588]=0x635a7a0
print("resize",rel[0x64df588])
m=t.ring.m
mem,r=m.memory,m.regs
p=x.HEAP_BASE

def setup(p,base,n):
    # Root with equally filled leaves, including the separators in the count.
    leaves=(n+12)//12 if n>11 else 0
    put(p,1<<63,base if n else 0,int(bool(leaves)),n)
    nodes={}
    if not n:
        return nodes
    def row(node,i,j):
        mem.write(node+184+4*i,4,(4*j-62)&mask)
        put(node+16*i,j+1,1000+j)
    def header(node,parent,idx,count,size):
        nodes[node]=size
        put(node+176,parent)
        mem.write(node+228,2,idx)
        mem.write(node+230,2,count)
    if not leaves:
        header(base,0,0,n,232)
        for j in range(n):
            row(base,j,j)
    else:
        header(base,0,0,leaves-1,328)
        j=0
        for i in range(leaves):
            node=base+328+i*232
            put(base+232+8*i,node)
            count=(n-j+1)//(leaves-i)-1
            header(node,base,i,count,232)
            for k in range(count):
                row(node,k,j)
                j+=1
            if i+1<leaves:
                row(base,i,j)
                j+=1
        assert j==n
    return nodes

def allocate(slot,dst,src,n):
    if slot==0x64df588:
        old=live.pop(dst)
        assert src>old
        a=allocate(0x64df480,src,0,0)
        mem.put_bytes(a,mem.bytes_at(dst,old))
        return a
    if slot==0x64df4a0:
        assert live.pop(dst)==src
        return x.POISON
    assert slot==0x64df480 and (dst in (232,328) or 0<dst<=1536 and dst%24==0),(hex(slot),dst,src,n)
    a=t.free
    t.free+=dst+16
    live[a]=dst
    return a

def case(route,n,keys):
    global live
    t.reset(m)
    r[:]=[x.POISON]*16
    r[x.RSP]=x.STACK_TOP-512
    mem.reset(65536)
    live=setup(p,p+256,n)
    out=p+64
    result=[]
    for key in keys:
        r[x.RDI],r[x.RSI],r[x.RDX]=out,p,key
        t.run(route[1],allocate,indirect)
        r[x.RDI]=out
        t.run(route[2],allocate,indirect)
        ptr=r[x.RAX]
        active=t.rows(p)
        assert dict(active)[key]==ptr
        cap=mem.read(p,8)
        if cap!=1<<63:
            assert live=={mem.read(p+8,8):24*cap}
        result.extend([int(cap==1<<63),len(active),mem.read(ptr,8),mem.read(ptr+8,8)])
        put(ptr,mem.read(ptr,8)+3,mem.read(ptr+8,8)+7)
    for k,a in active:
        result.extend([k,mem.read(a,8),mem.read(a+8,8)])
    return " ".join(map(str,result))

if __name__=='__main__':
    cases=[]
    for n in range(34):
        for j in range(2*n+1):
            key=(2*j-64)&mask
            if not key: key=1
            keys=[key,key,1<<31,mask>>1]
            a,b=[case(route,n,keys) for route in calls]
            assert a==b
            cases.append(((n,*keys),a))
    t.report()
    print("sample",cases[0])
    compare(q,cases,"tree.len() < 32","tree.len() < 31")
    compare(q,cases,"tree.len() < 32","tree.len() <= 32")
    compare(q,cases,"tree.len() < 32","false")
