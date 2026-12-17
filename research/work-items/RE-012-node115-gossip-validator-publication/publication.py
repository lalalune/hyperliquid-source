"""Static #115 execution publication with synthetic expanded state and queue."""
from pathlib import Path
import sys
import struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-stake-projection'))
from stake115 import Stake, x, NIL, MAX, STATE, INIT, words, CONTEXT
from state115 import CTX, CNT

OUTER,CANDIDATES,EXCLUDED,CLONED,WEIGHT = (
    x.HEAP_BASE+i for i in (0x220000,0x230000,0x310000,0x312000,0x314000))


def key(i):
    return i.to_bytes(20,'big')


class Publication(Stake):
    def step(self,row):
        # Keep the identity load and copy. The IP refresh between them is separate.
        if row.va==0x4dfe756:
            return 0x4dfe7b2
        if row.va==0x4dfe807:
            m = self.machine
            assert m.regs[x.RSI]==self.flag and m.regs[x.RDX]==STATE+0x18f8
            assert self.raw(m.regs[x.RCX],21)==b'\1'+key(self.local)
            return 0x4dfe94c
        return super().step(row)

    def make_set(self,addr,base,items):
        def put(p,values,parent=0,index=0):
            assert len(values)<=11
            self.put(p,words(parent)+b''.join(key(i) for i in values))
            self.w(p+0xe4,2,index)
            self.w(p+0xe6,2,len(values))
        n = len(items)
        self.put(addr,words(base if n else 0,int(n>11),n))
        values = sorted(items)
        if n<=11:
            put(base,values)
        else:
            mid = n//2
            put(base,values[mid:mid+1])
            self.put(base+0xe8,words(base+512,base+1024))
            put(base+512,values[:mid],base,0)
            put(base+1024,values[mid+1:],base,1)

    def addresses(self,a):
        def walk(p,h):
            n = self.r(p+0xe6,2)
            assert n<=11
            for i in range(n+1):
                if h:
                    yield from walk(self.r(p+0xe8+i*8,8),h-1)
                if i<n:
                    yield int.from_bytes(self.raw(p+8+20*i,20),'big')
        p,h,n = [self.r(a+i,8) for i in (0,8,16)]
        rows = list(walk(p,h)) if n else []
        assert len(rows)==n and (not n or p>=x.HEAP_BASE+0x60000 and p<OUTER)
        return rows

    def lookup(self,p,base,desc):
        head,items = desc
        n = len(items)
        if head is None:
            assert n<=11
            self.put(p,words(NIL,base if n else 0,0,n))
            self.put(base,words(0))
            self.w(base+0x16a,2,n)
        else:
            self.put(p,words(n+1,base,head,n))
        for i,(k,v,w) in enumerate(sorted(items)):
            row = base+32*((i+(head or 0))%(n+1))
            self.put(row if head is not None else base+8+i*20,key(k))
            self.put(row+20 if head is not None else base+0xe4+i*12,struct.pack('<IQ',v,w))

    def choices(self,p,base,desc):
        head,items = desc
        n = len(items)
        assert n<=5
        if head is None:
            self.put(p,words(NIL,base if n else 0,0,n))
            self.w(base+0x2ca,2,n)
        else:
            self.put(p,words(n+1,base,head,n))
        for i,item in enumerate(items):
            idx = i if head is None else (i+head)%(n+1)
            self.lookup(base+64*idx,base+1024+i*512,item)

    def source(self,entries,head):
        n = len(entries)
        p = STATE+0x19a8
        if head is None:
            assert n<=11
            self.put(p,words(NIL,OUTER if n else 0,0,n))
            self.put(OUTER,words(0))
            self.w(OUTER+0x29e,2,n)
        else:
            self.put(p,words(n+1,OUTER,head,n))
        for i,(k,desc) in enumerate(sorted(entries,key=lambda t:t[0])):
            row = OUTER+64*((i+(head or 0))%(n+1))
            self.put(row if head is not None else OUTER+0x1c0+i*20,key(k))
            self.choices(row+24 if head is not None else OUTER+8+i*40,
                         CANDIDATES+i*4096,desc)

    def selected(self,a):
        def item(k,v):
            return [int.from_bytes(self.raw(k,20),'big'),self.r(v,4),self.r(v+4,8)]
        def walk(p,h):
            n = self.r(p+0x16a,2)
            assert n<=11
            for i in range(n+1):
                if h:
                    yield from walk(self.r(p+0x170+i*8,8),h-1)
                if i<n:
                    yield item(p+8+i*20,p+0xe4+i*12)
        cap,p,h,n = [self.r(a+i,8) for i in (0,8,16,24)]
        if cap==NIL+1:
            return None
        if cap==NIL:
            rows = list(walk(p,h))
            assert len(rows)==n>64
            return rows
        assert h==0 and n<=cap and n<=64
        return [item(p+i*32,p+i*32+20) for i in range(n)]


    def row(self,jail,i,entry):
        if jail:
            return super().row(jail,i,entry)
        assert i==0
        u,k = entry
        self.put(WEIGHT,key(k)+bytes(4)+words(10,MAX))
        return words(u,0,0,1,WEIGHT,0,1,0,0,0)

    def message(self,a):
        assert self.schedule==[[90,91],[],0] and self.r(CNT+16,8)==1
        j,s = self.r(a+8,8),self.r(a+32,8)
        assert self.r(a+16,8)==self.r(a+40,8)==1
        assert self.r(j,8)==90 and self.r(s,8)==91
        assert self.addresses(j+8)==[57] and self.addresses(s+40)==[]
        self.put(INIT,self.raw(s+8,32))
        return [self.selected(a+48),self.addresses(a+80),self.addresses(a+104),
                self.r(a+128,8),self.r(a+136,1),self.r(a+144,8),self.addresses(a+152),
                self.values()]

    def evaluate(self,q):
        (self.local,entries,head,sign,sh,excluded,cloned,word,flag,execution,closed,chain) = q
        self.start([88,89])
        self.put(x.HEAP_BASE+0x50000,self.materialized)
        self.w(CTX+0x260,1,int(self.local is None))
        if self.local is not None:
            self.put(CTX+0x261,key(self.local))
        self.table([[key(k).hex(),key(v).hex()] for k,v in sign],sh)
        self.put(STATE+0x19c8,self.raw(CONTEXT+0xd0,32))
        self.make_set(STATE+0x1a78,EXCLUDED,excluded)
        self.make_set(STATE+0x1be8,CLONED,cloned)
        self.w(STATE+16,8,word)
        self.w(STATE+0x4998,1,flag)
        self.source(entries,head)
        schedule,result,permit,count = self.publish([[[90,[key(57).hex()]]],[[91,1]],execution,
                                                    None,0,closed,[2,1],[2,0],chain])
        assert [permit,count]==([1,0] if closed else [2,1])
        return result
