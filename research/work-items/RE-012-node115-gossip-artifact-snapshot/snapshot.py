"""Static read/write projections for the #115 node artifact lock."""
from pathlib import Path
import sys
import struct

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-map-quorum'))
from machine import Maps, DATA, CONFIG, GATE, HEIGHT, FIRST, OUT, PAIRS, LEFT, key
from staking_listed_set115 import (
    SHA256, load_image, HEAP_BASE, Insn, RDI, RSI, RDX, RCX, R8, R9, R14, R15, RBX, RAX,
)

BASE=HEAP_BASE+0x20000
LOCK=BASE+0x6a8
WRITE=HEAP_BASE+0x21000
CALLER=HEAP_BASE+0x22000
READERS=(0x29d0dd0,0x4f19600)
RELEASE={
    0x4fc1240:(RBX,0x6a8),
    0x2a517ab:(R14,0x6a8),0x2a51bab:(RDI,0),
    0x4fc0bfb:(R14,0x6a8),0x4fc0ffb:(RDI,0)
}


class Snapshot(Maps):
    def __init__(self,image):
        super().__init__(image)
        m=self.machine
        for pc,fn in [(0x5c842e0,self.clock),(0x5c84210,self.elapsed)]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        # The base decoder does not implement LOCK XADD. Limit this
        # extension to the three exact encodings at five known sites.
        for pc,(reg,disp) in RELEASE.items():
            raw=bytes.fromhex({R14:"f0490fc186a8060000",RDI:"f0480fc107",RBX:"f0480fc183a8060000"}[reg])
            assert m.read_code(pc,len(raw))==raw
            m.cache[pc]=Insn(pc,len(raw),'release')
        # Two byte-wide compare/exchanges surround the optional report.
        for pc in (0x4fccb32,0x4fccb4e):
            assert m.read_code(pc,5)==bytes.fromhex("f0410fb00f")
            m.cache[pc]=Insn(pc,5,"cmpxchg",("m",R15,None,1,0,False),("r",RCX),1)
        report=self.memory.statics[0x64e70a0]
        m.real.skip.add(report)
        m.slots[report]=self.report
        self.execute=m.step
        m.step=self.step

    def step(self,op):
        m=self.machine
        if op.op=='release':
            reg,disp=RELEASE[op.va]
            addr=m.regs[reg]+disp
            if reg==RBX:
                assert addr-0x6b8 in self.live and self.live[addr-0x6b8]==0x708
            else:
                assert addr==LOCK
            old=self.memory.read(addr,8)
            assert m.regs[RAX]==(1<<64)-16
            self.memory.write(addr,8,m.add_sub(old,m.regs[RAX],0,8,False))
            m.regs[RAX]=old
            self.events.append(('release',old))
            return op.next
        if op.op=='cmpxchg' and self.machine.address(op.a)==LOCK:
            self.events.append(('exchange',self.memory.read(LOCK,8),m.get(op.b,8)))
        if op.va in (0x24ea7d0,0x245c8c0,0x584b8e0,0x522c0f0):
            assert self.memory.read(LOCK,8)==16
            self.events.append(('clone',op.va))
        return self.execute(op)

    def report(self,m):
        assert m.regs[RDI]==BASE+0x30
        assert self.memory.read(LOCK,8)==0 and self.memory.read(BASE+0x28,1)==1
        self.events.append(('report',))

    def clock(self,m):
        m.keep_rdx=True
        m.regs[RAX]=m.regs[RDX]=0

    def elapsed(self,m):
        self.memory.put_bytes(m.regs[RDI],bytes([1])+bytes(23))

    def start(self,track):
        self.init()
        self.events=[]
        self.memory.put_bytes(BASE,bytes(0x6f8))
        self.memory.write(BASE+0x128,4,0 if track else 1_000_000_000)
        self.memory.put_bytes(CALLER,struct.pack('<QQII',0x449029,25,387,0))

    def value(self, pairs, fraction, tree, index, at):
        mem=self.memory
        if tree:
            assert 0<len(pairs)<=11
            mem.put_bytes(at,bytes(0x1c8))
            mem.write(at+0x1c2,2,len(pairs))
            for i,(k,v) in enumerate(pairs):
                mem.put_bytes(at+8+20*i,k)
                mem.put_bytes(at+0xe4+20*i,v)
            table=(1<<63,at,0,len(pairs))
        else:
            cap=len(pairs)+1
            head=cap-1
            for i,(k,v) in enumerate(pairs):
                mem.put_bytes(at+((i+head)%cap)*40,k+v)
            table=(cap,at,head,len(pairs))
        self.live[at]=0x1c8 if tree else cap*40
        return struct.pack('<QQQQQQdQ',1,index^0x5555,*table,fraction,index)

    def publish(self, value):
        mem=self.memory
        mem.put_bytes(WRITE,value+struct.pack('<QQ',BASE,CALLER))
        self.machine.run(0x4f23720,{RDI:BASE+0x130,RSI:WRITE,RDX:0,RCX:0x649dc58})
        assert mem.read(LOCK,8)==0
        assert mem.bytes_at(LOCK+8,64)==value

    def snapshot(self,reader):
        self.memory.put_bytes(CONFIG,bytes([0xc8])*64)
        self.machine.run(reader,{RDI:CONFIG,RSI:BASE+0x130,RDX:BASE,RCX:CALLER,
                                  R8:0,R9:0x64479a0 if reader==READERS[0] else 0x64b8738})
        assert self.memory.read(LOCK,8)==0
        assert self.memory.read(CONFIG+56,8)==0xc8c8c8c8c8c8c8c8

    def vote_map(self):
        self.hashes=0
        self.trace=[]
        self.rejected=[]
        self.decode([(key(7),7)],True)
        self.decode([(key(1),1),(key(2),2)],False)
        self.memory.put_bytes(DATA+64,FIRST)
        self.machine.run(GATE,{RDI:OUT,RSI:2,RDX:HEIGHT,RCX:DATA,R8:CONFIG})
        return self.memory.read(OUT,1),list(self.trace)
