"""Interpret #115 step sampling up to the grouping gate, using synthetic clocks."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-012-node115-abci-latency-observers'))
from construct import Construct, x, require, CONFIG, CLOCK, OBSERVER, SELECT

STATE, START, NODE = (CONFIG+i for i in (0x1000,0x1100,0x2000))
BEGIN, L1 = 0x5b298d0, 0x5b2a130
DIFF, TIMER = 0x5c84210, 0x5c842e0
LOOKUPS = (0x4dca370,0x4dc50c0)
HOSTS = (0x4da5d60,0x4da7e20)
WIDTH = (8,1)
EMPTY = struct.pack('<4Q',0,8,0,0)


class Steps(Construct):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.real = {DIFF,OBSERVER,SELECT,*LOOKUPS,*HOSTS,0x57f7a90,0x57f4db0}
        self.calls = {TIMER:self.timer,0x516de50:self.promote,0x5161e20:self.promote,
                      0x585bfc0:self.release_empty,0x585d9b0:self.release_empty,
                      0x51ef6f0:self.insert,0x51f1d30:self.insert}
        self.slots.update({0x1547530:self.observe,0x154ce40:self.gate})

    def step(self,row):
        if row.va in (0x5b2994a,0x5b2a1ab):
            require(row.op=='cvtsi2sd' and row.size==6,'nanos conversion')
            word = self.get(row.b,4)
            self.set_low(row.a[1], x.to_bits(float((word^0x80000000)-0x80000000)))
            return row.next
        return super().step(row)

    def timer(self,m):
        require(m.regs[x.RDI]==1,'monotonic')
        m.regs[x.RAX],m.regs[x.RDX] = self.times.pop(0)
        self.keep_rdx = True
        self.flow.append('timer')

    def promote(self,m):
        require(m.memory.bytes_at(m.regs[x.RSI],32)==EMPTY,'empty conversion')
        m.memory.put_bytes(m.regs[x.RDI],bytes(24))
        self.flow.append('promote')

    def release_empty(self,m):
        require(m.regs[x.RDI]==STATE and m.memory.bytes_at(STATE,32)==EMPTY,'empty drop')
        self.flow.append('drop')

    def insert(self,m):
        dest,entry,value = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(m.memory.read(entry,8)==STATE+8,'tree address')
        require(m.memory.read(entry+(8,32)[self.kind],WIDTH[self.kind])==self.tag,'tree key')
        m.memory.copy(NODE,value,608)
        m.memory.put_bytes(dest,struct.pack('<3Q',NODE,0,0))
        self.flow.append('insert')

    def format(self,m):
        dest,code,args = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        read = m.memory.read
        require(code==0x440e47 and m.memory.bytes_at(code,8)==b'\xc0\1/\xc0\1/\xc0\0','path template')
        parts = []
        for i in (0,16):
            ptr = read(args+i,8)
            require(read(args+i+8,8)==0x5616320,'str formatter')
            parts.append(m.memory.bytes_at(read(ptr,8),read(ptr+8,8)))
        tag = read(read(args+32,8),WIDTH[self.kind])
        require(tag==self.tag and read(args+40,8)==(0x44e99a0,0x41c9f80)[self.kind],'key formatter')
        parts.append(str(tag).encode() if not self.kind else self.label(tag))
        name = b'/'.join(parts)
        addr = self.reserve(len(name))
        self.temporary.append(addr)
        m.memory.put_bytes(addr,name)
        m.memory.put_bytes(dest,struct.pack('<3Q',len(name),addr,len(name)))
        m.regs[x.RAX] = dest
        self.flow.append('format')

    def label(self,tag):
        table = 0x7c6438
        pc = table+struct.unpack('<i',self.read_code(table+4*tag,4))[0]
        raw = self.read_code(pc,21)
        require(raw[:3]==b'\x48\x8d\x35' and raw[7]==0xba and raw[12:17]==b'\x48\x89\xc7\xff\x25','step name')
        addr = pc+7+struct.unpack_from('<i',raw,3)[0]
        slot = pc+21+struct.unpack_from('<i',raw,17)[0]
        require(slot==0x64df720,'formatter slot')
        return bytes(self.read_code(addr,struct.unpack_from('<I',raw,8)[0]))

    def clock(self,m):
        self.flow.append('utc')
        super().clock(m)

    def observe(self,m):
        require(m.regs[x.RSI]==1 and m.regs[x.RDX]==0x64bca88,'sample args')
        require(m.regs[x.RDI]==NODE,'observer pointer')
        self.value = m.xmm[0]&x.MASK[8]
        self.flow.append('record')

    def gate(self,m):
        require(m.regs[x.RDI]==STATE+32,'gate state')
        self.gate_time = m.memory.bytes_at(m.regs[x.RSI],12)
        self.flow.append('gate')
        m.regs[x.RAX] = 0

    def sample(self,kind,tag,aws,start,end,next_start,repeat=False):
        self.cursor,self.live,self.released = CONFIG,{},[]
        self.temporary,self.tick,self.flow = [],0,[]
        self.kind,self.tag = kind,tag
        self.times = [(s&x.MASK[8],ns) for s,ns in (end,next_start)]
        m = self.memory
        m.reset(0x5000)
        m.write(CONFIG+0x48,1,aws)
        m.write(CONFIG+0x50,4,0)
        m.put_bytes(STATE,EMPTY+struct.pack('<d',15.)+bytes(16))
        m.put_bytes(START,struct.pack('<qI',*start))
        if repeat:
            m.put_bytes(STATE,struct.pack('<4Q',1<<63,NODE,0,1))
            m.write(NODE+(0x1a82,0x1a2a)[kind],2,1)
            m.write(NODE+(0x1a28,0x1a2c)[kind],WIDTH[kind],tag)
        self.run((BEGIN,L1)[kind],{x.RDI:STATE,x.RSI:tag,x.RDX:START})
        if repeat:
            require(not self.times and self.tick==1 and self.gate_time==CLOCK[0],'repeat clock')
            require(self.flow==['timer','timer','record','utc','gate'],self.flow)
            require(m.bytes_at(START,12)==struct.pack('<qI',*next_start),'repeat checkpoint')
            return self.value
        require(not self.times and self.tick==3 and self.gate_time==CLOCK[2],'timing')
        require(self.flow==['timer','timer','promote','drop','format','utc','utc','insert','record','utc','gate'],self.flow)
        require(m.bytes_at(START,12)==struct.pack('<qI',*next_start),'checkpoint')
        cap,ptr,n = struct.unpack('<3Q',m.bytes_at(NODE+40,24))
        require(cap==n==self.live.pop(ptr,None) and not self.live,'name ownership')
        require(m.read(NODE,8)==1 and m.read(NODE+0x25c,2)==0,'secondary and flags')
        require(m.bytes_at(NODE+0x228,12)==CLOCK[0] and m.bytes_at(NODE+0x240,4)==CLOCK[1][:4],'creation clocks')
        return (m.bytes_at(ptr,n).decode(),m.read(NODE+0x218,8),m.read(NODE+8,8),self.value)


