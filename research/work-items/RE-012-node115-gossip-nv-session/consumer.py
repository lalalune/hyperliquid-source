"""Read the connected #115 NV consumer and its actual transaction map helpers."""
import struct
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-nv-bootstrap'))
from replay import (Replay, ENTRY, Done, F, WAKER, QUEUE, COUNT, STATE, PAIRS, batch,
    words, RDI, RSI, RCX, RAX, RSP, RDX, R12, R14, MAX, load_image, SHA256)
from rows import hash32, v
from staking_listed_set115 import R9, R15


W=F+0x4000
DATA=F+0x6000


def block_body(row,explicit=False):
    head=row.header.wire()+b'\0'
    assert row.proof is None
    return b'\0'+head+(b'\1'+row.encode()[len(head):] if explicit else b'\0')


class Session(Replay):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        m.step_limit=3_000_000
        read=self.memory.bytes_at
        self.memory.bytes_at=lambda p,n: read(p,n) if n else b''
        for pc,fn in [(0x5ab4390,self.frame),(0x5a45860,self.discard)]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        # Use the actual update, finalization and permutation this time.
        for slot in (0x64e0148,0x64e0150):
            dest=self.memory.statics[slot]
            m.real.skip.remove(dest)
            del m.slots[dest]
        dest=self.memory.statics[0x64df598]
        assert dest==0x6355900
        m.real.skip.add(dest)
        m.slots[dest]=self.calloc
        dest=self.memory.statics[0x64e80e0]
        m.real.skip.add(dest)
        m.slots[dest]=self.mismatch

    def render(self,m):
        if m.regs[RSI]==0x448063:
            self.memory.put_bytes(m.regs[RDI],words(0,1,0))
            return
        super().render(m)

    def calloc(self,m):
        size=m.regs[RDI]*m.regs[RSI]
        assert size<=10_000_000
        m.regs[RDI]=size
        self.h_malloc(m)
        self.memory.put_bytes(m.regs[RAX],bytes(size))

    def frame(self,m):
        assert self.memory.read(m.regs[RSI]+32,8)==10_000_000
        self.memory.put_bytes(m.regs[RDI],words(len(self.raw),DATA,len(self.raw)))

    def produce(self,raw):
        self.raw=raw
        assert len(raw)<=0x3000
        self.memory.put_bytes(W,bytes(0x920))
        self.memory.put_bytes(DATA,raw)
        try:
            self.machine.run(0x5a806f0,{RDI:W,RSI:WAKER})
            raise AssertionError('unexpected producer return')
        except Done:
            return self.pair
        except Exception:
            print('producer last instruction',hex(self.pc))
            raise

    def mismatch(self,m):
        assert m.regs[R9]==0x64b9210
        pairs=[struct.unpack('<2Q',self.memory.bytes_at(m.regs[i],16)) for i in (RSI,RDX)]
        self.label='hardfork:%d:%d:%d:%d'%(*pairs[0],*pairs[1])
        raise Done

    def publish(self,m):
        assert m.regs[RDI]==QUEUE+0x80
        assert self.memory.bytes_at(m.regs[RSI],16)==words(0,self.current)
        self.sent=True

    def next_pair(self):
        m=self.machine
        if self.tx:
            self.current,self.blob,self.closed=self.tx.pop(0)
            self.sent=False
            self.memory.write(QUEUE+0x1c0,8,int(self.closed))
            m.regs[RCX]=0
            m.regs[RAX]=self.current
        else:
            m.regs[RCX]=self.live
            m.regs[RAX]=self.live_b
        return 0x5a8724f

    def store(self):
        read=self.memory.read
        cap,ptr,head,n=struct.unpack('<4Q',self.memory.bytes_at(F+0x128,32))
        c,p,h,size=struct.unpack('<4Q',self.memory.bytes_at(F+0x148,32))
        assert n==size and n<=cap and n<=c
        keys=[self.memory.bytes_at(ptr+((head+i)%cap)*32,32) for i in range(n)]
        result={}
        def tree(node,height):
            count=read(node+0x1c2,2)
            assert count<=11
            if height:
                for i in range(count+1):
                    yield from tree(read(node+0x1c8+8*i,8),height-1)
            for i in range(count):
                yield node+32*i,read(node+0x168+8*i,8)
        def ring():
            for i in range(size):
                at=p+((h+i)%c)*40
                yield at,read(at+32,8)
        for at,owner in (tree(p,h) if c==1<<63 else ring()):
            key=self.memory.bytes_at(at,32)
            size=read(owner+32,8)
            blob=self.memory.bytes_at(read(owner+24,8),size) if size else b''
            assert key==hash32(blob)
            result[key]=owner
        assert set(keys)==set(result)
        return [result[k] for k in keys]

    def step(self,op):
        m=self.machine
        pc=op.va
        read=self.memory.read
        self.pc=pc
        if pc==0x5a80a2c:
            assert m.regs[RAX]==20 and m.regs[RDX]&0xffffffff==0
        if pc==0x5a80bc5:
            m.regs[RAX]=2
            return 0x5a80c13
        if pc==0x5a80de7:
            assert (m.regs[RSI],m.regs[RDX],m.regs[RCX])==(DATA,len(self.raw),10_000_000)
        if pc==0x5a80ede:
            assert m.regs[RSI]==W+0x98
            self.pair=struct.unpack('<2Q',self.memory.bytes_at(m.regs[RDX],16))
            raise Done
        if pc==0x5a80f35:
            base=m.regs[RSP]+0x3e8
            tag=read(base,1)
            self.detail=str(tag)
            if tag==0:
                self.detail+=':'+str(read(base+8,8))
            if tag==3:
                self.detail+=':%d:%d'%(read(base+1,1),read(base+2,1))
            if tag==5:
                assert read(base+24,8)==0x451270
                name=self.memory.bytes_at(read(base+8,8),read(base+16,8)).decode('ascii')
                self.detail+=':%d:%s'%(read(base+4,4),name)
            self.pair=('error',tag)
            raise Done
        if pc==0x5a826b5 and self.initial:
            self.initial=False
            return 0x5a860f2
        if pc==0x5a861b3:
            assert (m.regs[RSI],m.regs[RDX])==(1000,0x64b91f8)
            assert read(F+16,8)==0 and read(F+0x110,8)==self.start
            for i in range(self.stale*2):
                assert read(read(PAIRS+i*8,8),8)==1
            assert self.memory.bytes_at(F+0x128,72)==words(0,1,0,0,0,8,0,0,100000)
            if self.limit is not None:
                self.memory.write(F+0x168,8,self.limit)
            return self.next_pair()
        if pc==0x5a88977:
            assert m.regs[RCX]==0x64b9240
            assert m.regs[RDI]==F+0x128 and m.regs[RDX]==self.current
            self.hash=self.memory.bytes_at(m.regs[RSI],32)
            assert self.hash==hash32(self.blob)
        if pc==0x5a8897c:
            self.order=self.store()
        if pc==0x5a87d03:
            assert self.sent!=self.closed
            self.trace_tx.append((self.hash.hex(),int(self.sent)))
        if pc==0x5a888ba:
            assert m.regs[RAX]&255==1
            assert read(F+0x1b9,1)==3
            return self.next_pair()
        if pc==0x4fad870:
            self.lookups.append(self.memory.bytes_at(m.regs[RAX],32))
        if pc==0x57f5ee0 and m.regs[RSI] and len(self.trace_tx)<self.total:
            return self.insn(op)
        return super().step(op)

    def observe(self,blobs,row,start=41,stale=0,closed=(),explicit=False,
                expected=(3,11),limit=None):
        rows=batch(stale,start,lengths=())+[row]
        self.prepare(rows,'ok',STATE)
        self.stale=stale
        self.limit=limit
        self.total=len(blobs)
        self.start=start
        self.initial=True
        self.owner='present' if explicit else 'absent'
        self.missing=None
        self.attachments=row.attachments
        self.lookups=[]
        self.order=[]
        self.trace_tx=[]
        self.workers=[]
        self.queries=[]
        self.replies=[]
        self.yields=0
        self.samples=0
        self.times=(0,)
        self.reports=set()
        self.label=''
        put=self.memory.put_bytes
        read=self.memory.read
        self.top=F+0x9000
        self.live,self.live_b=self.produce(block_body(row,explicit))
        assert self.live!='error' and self.live and bool(self.live_b)==explicit
        self.memory.write(self.live,8,3)
        if self.live_b:
            self.memory.write(self.live_b,8,3)
        self.indices={self.live:0}
        self.tx=[]
        ids={}
        for i,blob in enumerate(blobs):
            zero,owner=self.produce(b'\1'+v(len(blob))+blob)
            assert zero==0 and owner
            self.memory.write(owner,8,3)
            self.tx.append((owner,blob,i in closed))
            ids[owner]=i
        assert self.cursor<F
        put(F,bytes(0x3100))
        put(F,words(stale,PAIRS if stale else 8,stale,1<<63))
        put(F+0xc8,words(QUEUE,COUNT))
        put(F+0x100,words(*expected,start))
        put(QUEUE,bytes(0x200))
        put(COUNT+16,words(0))
        put(WAKER,words(WAKER+8,0))
        try:
            self.machine.run(ENTRY,{RDI:F,RSI:WAKER})
            raise AssertionError('unexpected consumer return')
        except Done:
            pass
        except Exception:
            print('last instruction',hex(self.pc),'tx',len(self.trace_tx))
            raise
        assert read(COUNT+16,8)==sum(sent for _,sent in self.trace_tx)
        assert len(self.trace_tx)==self.total and self.top<F+0x200000
        assert self.yields==self.total
        assert read(F+0x110,8)==start
        return (self.label,read(F+16,8),','.join(k.hex() for k in self.lookups) or '-',
                ','.join(str(ids[o]) for o in self.order) or '-',
                ','.join(h+':'+str(ok) for h,ok in self.trace_tx) or '-')
