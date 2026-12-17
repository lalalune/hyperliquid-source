"""Static #115 replay conversion and replica writer observations."""
import sys
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'RE-012-node115-gossip-nv-mempool'))
from noop import Action, span, bundle, load_image
from observe import RAX, RDI, RSI, RDX, RCX, RSP, words, hash32, SHA256, ZERO
from runner import PAIRS, RESULT
from staking_listed_set115 import HEAP_BASE

NOOP = b'\x81\xa4type\xa4noop'
KEY = bytes(range(32))


class Converter(Action):
    def __init__(self,im):
        super().__init__(im)
        m = self.machine
        dest = self.memory.statics[0x64e0ad8]
        assert dest == 0x1536a90
        m.real.skip.remove(dest)
        del m.slots[dest]
        self.memory.statics[0x64f00a0] = 1
        self.memory.statics[0x64f00a8] = 0
        for slot,fn in [(0x64df9d8,self.parse),(0x64df9e0,self.curve),(0x64df9e8,self.public)]:
            dest = self.memory.statics[slot]
            m.real.skip.add(dest)
            m.slots[dest] = fn
        m.calls[0x4f32560] = self.drop
        m.real.skip.add(0x4f32560)
        m.calls[0x14cca30] = self.error
        m.real.skip.add(0x14cca30)

    def error(self,m):
        # Error allocation and backtrace do not enter either writer.
        assert m.regs[RDI] in (3,6)
        m.regs[RAX] = 1

    def grow(self,m):
        old,size = m.regs[RDI],m.regs[RSI]
        before, = [n for kind,n,i,*_ in self.log if kind=="malloc" and i==self.ids[old]]
        m.regs[RDI] = size
        self.h_malloc(m)
        self.memory.copy(m.regs[RAX],old,min(size,before))

    def parse(self,m):
        compact = self.memory.bytes_at(m.regs[RDX],64)
        assert compact == self.blob[-65:-1]
        self.signature = compact+bytes([m.regs[RCX]&255])
        self.memory.put_bytes(m.regs[RSI],self.signature)
        m.regs[RAX] = 1

    def curve(self,m):
        assert self.memory.bytes_at(m.regs[RDX],65) == self.signature
        digest = self.memory.bytes_at(m.regs[RCX],32)
        assert digest == hash32(self.blob[:-65])
        self.calls.append(self.signature.hex()+digest.hex())
        self.key = bytes([self.signature[0]^9])*64
        self.memory.put_bytes(m.regs[RSI],self.key)
        m.regs[RAX] = int(self.signature[0]!=255)

    def public(self,m):
        assert self.memory.bytes_at(m.regs[RCX],64) == self.key
        assert self.memory.read(m.regs[RDX],8) == 65
        self.memory.put_bytes(m.regs[RSI],b'\4'+self.key)
        m.regs[RAX] = 1

    def drop(self,m):
        self.dropped.append((self.index,self.memory.read(m.regs[RDI],2)))

    def step(self,op):
        m = self.machine
        if op.va==0x4fad4a3:
            self.index += 1
            self.blob = self.memory.bytes_at(m.regs[RSI],m.regs[RDX])
            assert self.blob == self.rows[self.index][1]
        if op.va==0x36abcd5:
            self.flow.append('recover')
        if op.va==0x4fad4a6:
            self.tags.append(self.memory.read(m.regs[RSP]+0x130,2))
        return super().step(op)

    def convert(self,rows,success=0x1a2):
        self.prepare([],'ok')
        self.index = -1
        self.rows,self.tags,self.calls,self.dropped,self.flow = rows,[],[],[],[]
        self.top = HEAP_BASE+0x60000
        put = self.memory.put_bytes
        a = self.alloc(words(1,1)+bytes(0x370))
        put(a+0x28,words(ZERO+1))
        put(a+0x50,words(11,23,100))
        put(a+0x120,struct.pack('<III',(1970<<13)|0x1a,0,0)+KEY[:20])
        entries = b''
        for key,raw in rows:
            n = len(raw)
            entries += key+words(self.alloc(words(1,1,n,self.alloc(raw),n)))
        b = self.alloc(words(1,1,len(rows),self.alloc(entries),len(rows)))
        put(PAIRS-16,words(a,b))
        self.block = self.alloc(bytes(0x88))
        put(self.block+0x58,words(2,0,0,0,0,123))
        assert self.cursor <= HEAP_BASE+0x60000
        assert self.machine.run(0x4fad300,{RDI:self.block,RSI:PAIRS-16,RDX:100})==self.block
        assert len(self.tags)==len(rows)
        assert self.dropped==[(i,v) for i,v in enumerate(self.tags) if v!=success]
        read = self.memory.read
        assert read(self.block+16,8) == self.tags.count(success)
        assert self.memory.bytes_at(self.block+24,32)==words(101,100,11,23)

    def write(self,json=False):
        # Both serializers write to a Vec. Provision spare capacity ahead
        # of time to avoid making growth assumptions in the output probe.
        buf = self.alloc(bytes(0x20000))
        vec = self.alloc(words(0x20000,buf,0))
        writer = self.alloc(words(vec,0x1000400))
        run = self.machine.run
        if json:
            context = self.alloc(words(0x100,writer))
            value = run(0x5075db0,{RDI:context,RSI:0x916910,RDX:21,RCX:self.block})
            assert value == 0
        else:
            assert run(0x4d6d890,{RDI:RESULT,RSI:self.block,RDX:writer})==RESULT
            assert self.memory.read(RESULT,8)==ZERO+4
        n = self.memory.read(vec+16,8)
        assert self.cursor<HEAP_BASE+0x60000 and n<=0x20000
        return self.memory.bytes_at(buf,n)


