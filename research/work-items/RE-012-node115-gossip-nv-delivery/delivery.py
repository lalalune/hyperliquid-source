"""Observe #115's complete ready/pending paths with no live I/O."""
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-client-batch'))
from runner import Batch, words, HEAP_BASE, RESULT, NONE, RAX, RDI, RSI, RDX, RCX, R8, load_image, SHA256
from rows import batch, wire
from staking_listed_set115 import Insn, R12, R13

F=HEAP_BASE+0x40000
WORK=F+0x400
LOCK=F+0x800
STATE=LOCK+0x18
CONFIG=F+0x1000
QUEUE=F+0x1800
COUNT=F+0x2000
TIMER=F+0x2400
MAX=(1<<64)-1
OK=0x44


def bits(x):
    return struct.unpack('<Q',struct.pack('<d',x))[0]


class Delivery(Batch):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        for pc,fn in [(0x4f16620,self.setting),(0x581b0c0,self.publish),(0x5a52490,self.release)]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        for slot,fn in [(0x64e0b18,self.report),(0x64e0ae8,self.warn),(0x64e0990,self.time),
                        (0x64e13a0,self.sleep),(0x64e0858,self.poll_timer),
                        (0x64df588,self.grow)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn
        self.memory.statics[0x64f01a8]=0
        self.memory.statics[0x64f0198]=0
        # The shared decoder handles wide cmpxchg. These three are byte operations.
        for pc,base,offset,raw in [(0x5a817d3,R13,16,'f0410fb04d10'),
                                   (0x5a818d3,R12,0,'f0410fb00c24'),
                                   (0x5a81aa9,R12,0,'f0410fb00c24')]:
            assert m.read_code(pc,6)==bytes.fromhex(raw)
            m.cache[pc]=Insn(pc,6,'cmpxchg',('m',base,None,1,offset,False),('r',RCX),1)
        assert m.read_code(0x5a2f7e3,4)==bytes.fromhex('490fa5f0')
        m.cache[0x5a2f7e3]=Insn(0x5a2f7e3,4,'shld',('r',R8),('r',RSI),8,target=None)
        # Direct calls normally poison the volatile SIMD registers. The
        # optional setting has one additional return word in xmm0.
        stub=m.stub
        def call(fn):
            stub(fn)
            if fn==self.setting:
                m.xmm[0]=self.setting_bits
        m.stub=call

    def grow(self,m):
        old,size=m.regs[RDI],m.regs[RSI]
        assert size>=128 and size&15==0
        m.regs[RDI]=size
        self.h_malloc(m)
        self.memory.copy(m.regs[RAX],old,size//2)

    def time(self,m):
        t=self.times[min(self.samples,len(self.times)-1)]
        self.samples+=1
        seconds,nanos=divmod(t,1_000_000_000)
        self.memory.put_bytes(m.regs[RDI],struct.pack('<III',(1970<<13)|0x1a,seconds,nanos))

    def setting(self,m):
        assert (m.regs[RDI],m.regs[RSI],m.regs[RCX],m.regs[R8])==(CONFIG+0x140,CONFIG+16,0,0x64b9140)
        assert self.memory.bytes_at(m.regs[RDX],24)==words(0,0x93b91a,20)
        assert self.memory.read(LOCK+16,1)==0
        self.events.append('setting')
        fraction=self.settings[min(self.ticks,len(self.settings)-1)]
        m.regs[RAX]=int(fraction is not None)
        self.setting_bits=fraction if fraction is not None else bits(0.125)

    def sleep(self,m):
        assert self.memory.read(LOCK+16,1)==0
        assert (m.regs[RSI],m.regs[RDX])==(0,10_000_000)
        self.events.append('sleep')
        self.memory.put_bytes(m.regs[RDI],words(0,TIMER)+bytes(0x60))
        self.memory.write(TIMER,8,2)

    def poll_timer(self,m):
        self.polls+=1
        if self.polls<=self.pending:
            m.regs[RAX]=1
            return
        m.regs[RAX]=0
        self.ticks+=1
        if self.ticks>=self.delays:
            if self.stop=='close':
                self.memory.write(QUEUE+0x1c0,8,1)
            else:
                self.memory.write(STATE+0x60,8,MAX)
        assert self.ticks<=self.delays+1

    def release(self,m):
        assert self.memory.read(TIMER,8)==1

    def report(self,m):
        if m.regs[RCX]==0x64b92b8:
            assert m.regs[RSI]==0x44726e
            def field(i):
                at=self.memory.read(m.regs[RDX]+16*i,8)
                return self.memory.read(self.memory.read(at,8),8)
            self.events.append('warn:'+':'.join(str(field(i)) for i in range(1,5)))
        else:
            assert m.regs[RCX] in (0x64b9158,0x64b9170)
            if m.regs[RCX]==0x64b9170:
                self.events.append('rejected')

    def warn(self,m):
        assert m.regs[RDI]==0x43460d

    def stake(self,m):
        assert self.memory.read(LOCK+16,1)==1
        super().stake(m)

    def publish(self,m):
        assert self.memory.read(LOCK+16,1)==0
        assert m.regs[RDI]==QUEUE+0x80
        row=self.memory.bytes_at(m.regs[RSI],16)
        assert row==self.pairs[self.sent*16:self.sent*16+16]
        self.events.append('send:'+str(self.memory.read(F+0x110,8)))
        self.sent+=1
        if self.stop==f'after{self.sent}':
            self.memory.write(QUEUE+0x1c0,8,2*self.sent+1)

    def feed(self,rows,start,base=0,execution=0,frac=bits(0.7),settings=(None,),stop='ok',
             delays=1,times=(0,),pending=0):
        self.prepare(rows,stop,STATE)
        self.settings=settings
        self.stop=stop
        self.delays=delays
        self.times=times
        self.pending=pending
        self.polls=self.samples=self.sent=self.ticks=0
        self.events=[]
        put=self.memory.put_bytes
        read=self.memory.read
        put(F,bytes(0x120))
        put(F,words(0,8,0))
        put(F+0xc8,words(QUEUE,COUNT))
        put(F+0xf0,words(LOCK,CONFIG))
        put(F+0x110,words(start))
        put(LOCK+16,words(0))
        put(STATE+0x20,words(base))
        put(STATE+0x60,words(execution))
        put(STATE+0x88,words(frac))
        put(QUEUE,bytes(0x200))
        put(COUNT+16,words(0))
        if stop=='closed':
            put(QUEUE+0x1c0,words(1))
        for i in range(len(rows)):
            put(WORK,words(F)+self.pairs[i*16:i*16+16]+bytes(0x228))
            while True:
                self.machine.run(0x5a897e0,{RDI:RESULT,RSI:WORK,RDX:TIMER+0x100})
                tag=read(RESULT,1)
                if tag!=0x45:
                    assert read(WORK+0x220,1)==1
                    break
                assert read(WORK+0x220,1)==read(WORK+0x218,1)==3
                assert read(F+16,8)==0 and read(F+0x110,8)==start
                assert self.polls<=pending
            if tag!=OK:
                break
        if tag==46:
            assert read(RESULT+8,8)==read(RESULT+24,8)==27
            assert self.memory.bytes_at(read(RESULT+16,8),27)==b'Too many unconfirmed blocks'
        if tag==48:
            self.events.append('parent:'+str(read(RESULT+8,8)))
        n=read(F+16,8)
        assert read(LOCK+16,1)==0
        assert read(COUNT+16,8)==self.sent
        assert not n or self.memory.bytes_at(read(F+8,8),16*n)==self.pairs[:16*n]
        return (tag,n,read(F+0x110,8),read(STATE+0x88,8),self.sent,','.join(self.events))
