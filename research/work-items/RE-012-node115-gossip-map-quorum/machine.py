"""RE-012. Map constructors, collection and quorum using the #115 interpreter."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[2]/"tools"), str(HERE.parent/"RE-012-node115-gossip-signer-quorum")]
import struct
from policy import Policy, LEFT, MSG, ERROR
from staking_listed_set115 import (
    load_image, RDI, RSI, RDX, RCX, R8, RAX, HEAP_BASE, Panicked, Halt
)
GATE, LOOKUP = 0x56471b0, 0x561b550
OUT, DATA, CONFIG = [HEAP_BASE+n for n in (0x100,0x200,0x300)]
ROWS, PAIRS = HEAP_BASE+0x30000, HEAP_BASE+0x50000
FIRST = bytes(range(32))
HEIGHT = (1<<60)+2051


def key(n):
    return n.to_bytes(20,'big')


def sig(n):
    return bytes((n+i)&255 for i in range(65))


class Maps(Policy):
    def __init__(self, im):
        super().__init__(im)
        self.memory.statics[0x64f01d8] = 0
        addr = self.memory.statics[0x64df588]
        self.machine.real.skip.add(addr)
        self.machine.slots[addr]=self.realloc
        for addr, fn in [(0x38d2920,self.vote),(0x232be90,self.vector),(0x5630000,self.drop_err)]:
            self.machine.real.skip.add(addr)
            self.machine.calls[addr]=fn

    def init(self):
        super().init()
        self.live = {}

    def h_malloc(self, m):
        super().h_malloc(m)
        ptr = m.regs[RAX]
        self.live[ptr] = m.regs[RDI]
        assert ptr + self.live[ptr] <= self.top < ROWS

    def h_free(self, m):
        ptr = m.regs[RDI]
        assert self.live.pop(ptr) == m.regs[RSI]
        super().h_free(m)

    def realloc(self, m):
        # Handle both shrink-to-fit and growth. Moving the allocation
        # ensures that the following tree cannot overwrite live rows.
        old, size = m.regs[RDI], m.regs[RSI]
        prior = self.live.pop(old)
        assert 0 < size < 65536
        m.regs[RDI] = size
        self.h_malloc(m)
        self.memory.copy(m.regs[RAX], old, min(prior, size))
        self.memory.put_bytes(old, bytes([0xd3])*prior)

    def vector(self,m):
        assert m.regs[RDX] == 0x2455370
        self.memory.write(m.regs[RDI], 1, 0x12)
        self.memory.copy(m.regs[RDI]+8, m.regs[RSI], 24)

    def drop_err(self,m):
        tag = self.memory.read(m.regs[RDI],2)
        assert tag in (0x7e,0x12e), tag
        self.rejected.append(tag)

    def vote(self,m):
        assert self.memory.bytes_at(m.regs[RSI],40) == struct.pack('<Q',HEIGHT)+FIRST
        self.hashes+=1
        self.memory.put_bytes(m.regs[RDI],MSG)

    def log_error(self,m):
        self.logs += 1

    def recover(self,m):
        assert self.memory.bytes_at(m.regs[RDX],32) == MSG
        raw=self.memory.bytes_at(m.regs[RSI],65)
        assert raw==sig(raw[0])
        self.trace.append(raw[0])
        self.calls+=1
        addr=self.lookup[raw[0]]
        if addr is None:
            self.memory.write(m.regs[RDI],1,1)
            self.memory.write(m.regs[RDI]+8,8,ERROR)
        else:
            self.memory.put_bytes(m.regs[RDI],b'\0'+addr)

    def decode(self,rows,second):
        src=ROWS+int(second)*0x10000
        dest=DATA+int(second)*32
        for i,(k,s) in enumerate(rows):
            self.memory.put_bytes(src+96*i,k+bytes(4)+sig(s)+bytes(7))
        assert len(rows) <= 200
        if rows:
            self.live[src] = len(rows)*96
        self.memory.put_bytes(OUT,struct.pack('<QQQ',len(rows),src,len(rows)))
        self.machine.run(0x2dd25f0 if second else 0x2dafd30,
                         {RDI:dest-int(second)*8,RSI:OUT})
        if second:
            assert self.memory.read(dest-8,8)==0
        return self.memory.read(dest+24,8)

    def check_map(self,chain, left,right, pairs, fraction, lookup, tree=False):
        self.init()
        self.hashes=0
        self.trace=[]
        self.rejected=[]
        self.lookup=lookup
        l2=self.decode(right,True)
        l1=self.decode(left,False)
        self.memory.put_bytes(DATA+64,FIRST)
        if tree:
            assert 0<len(pairs)<=11
            self.memory.write(PAIRS+0x1c2,2,len(pairs))
            for i,(k,v) in enumerate(pairs):
                self.memory.put_bytes(PAIRS+8+20*i,k)
                self.memory.put_bytes(PAIRS+0xe4+20*i,v)
            table=(1<<63,PAIRS,0,len(pairs))
        else:
            cap=len(pairs)+1
            head=len(pairs)//2
            for i,(k,v) in enumerate(pairs):
                self.memory.put_bytes(PAIRS+((i+head)%cap)*40,k+v)
            table=(cap,PAIRS,head,len(pairs))
        self.memory.put_bytes(CONFIG+16,struct.pack('<QQQQd',*table,fraction))
        self.machine.run(GATE,{RDI:OUT,RSI:chain,RDX:HEIGHT,RCX:DATA,R8:CONFIG})
        assert self.top<ROWS
        return (self.memory.read(OUT,1),self.hashes,l1,l2,self.trace,self.rejected)

