"""Interpret both #115 constructor call sites with a ready configuration."""
from datetime import datetime
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.with_name('RE-012-node115-abci-latency-windows')
sys.path.insert(0, str(PREVIOUS))
from replay import x, Timing, require, signed
from cases import timestamp

PROFILE = {'fast': (0x5a6e20e,0x5a6e230,0x578), 'slow': (0x5a3466e,0x5a34690,0x2b8)}
SAMPLER, OBSERVER, SELECT = 0x51c9cb0, 0x1548bb0, 0x15474d0
CONFIG = x.HEAP_BASE
MEMCPY = 0x100000000
SP = x.STACK_TOP - 0x2000
MARKER = b'\x77'*176
CLOCK = [timestamp(datetime(2024,2,day,1,2,3),day)[1] for day in range(1,7)]


def section(machine, pc, end):
    for _ in range(2000):
        if pc == end:
            require(machine.regs[x.RSP] == SP, 'stack height')
            return
        if pc not in machine.cache:
            machine.cache[pc] = x.decode(machine.read_code,pc)
        machine.seen.add(pc)
        machine.steps += 1
        pc = machine.step(machine.cache[pc])
    raise x.Halt('step limit')


class Construct(x.Machine):
    def __init__(self, im, patches=None):
        super().__init__(im,patches)
        self.memory.statics = im.relative().copy()
        self.memory.statics[0x64df508] = MEMCPY
        self.memory.statics[0x64e0918] = CONFIG
        self.real = {SAMPLER, OBSERVER, SELECT}
        self.slots = {0x141e3a0:self.format, 0x6355830:self.allocate, 0x635de30:self.free,
                      0x1629690:self.clock, 0x1629fb0:self.utc, 0x1546700:self.daily,
                      MEMCPY:self.copy}

    def allocate(self,m):
        size = m.regs[x.RDI]
        require(0 < size < 64,'name allocation')
        m.regs[x.RAX] = self.reserve(size)

    def reserve(self,size):
        self.cursor += 0x100
        self.live[self.cursor] = size
        return self.cursor

    def free(self,m):
        ptr, size = m.regs[x.RDI], m.regs[x.RSI]
        require(self.live.pop(ptr,None) == size, 'string release')
        self.released.append(ptr)

    def copy(self,m):
        dest, src, n = (m.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        require(n <= 608, 'copy bound')
        m.memory.copy(dest,src,n)
        m.regs[x.RAX] = dest

    def clock(self,m):
        require(self.tick < 6,'unexpected clock')
        m.memory.put_bytes(m.regs[x.RDI],CLOCK[self.tick])
        self.tick += 1

    def utc(self,m):
        require(m.regs[x.RDX] == 0,'UTC offset')
        m.memory.copy(m.regs[x.RDI],m.regs[x.RSI],12)
        m.regs[x.RAX] = m.regs[x.RDI]

    def format(self,m):
        out, code, args = (m.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        read = m.memory.read
        require(read(code,1)==0xc0 and read(args+8,8)==0x5616320,'string format')
        n = read(code+1,1)
        require(0<n<64 and read(code+2+n,1)==0, 'template terminator')
        pair = read(args,8)
        require(read(pair+8,8)==9, 'prefix length')
        name = m.memory.bytes_at(read(pair,8),9)+m.memory.bytes_at(code+2,n)
        ptr = self.reserve(len(name))
        self.temporary.append(ptr)
        m.memory.put_bytes(ptr,name)
        m.memory.put_bytes(out,struct.pack('<QQQ',len(name),ptr,len(name)))
        m.regs[x.RAX] = out

    def daily(self,m):
        require(self.tick==6 and len(self.temporary)==4, 'daily order')
        require(m.regs[x.RSI]==self.temporary[-1], 'daily name')
        self.directory = m.memory.bytes_at(m.regs[x.RSI],m.regs[x.RDX]).decode()
        m.memory.put_bytes(m.regs[x.RDI],MARKER)
        m.regs[x.RAX] = m.regs[x.RDI]

    def build(self, driver, tag):
        begin, end, offset = PROFILE[driver]
        self.cursor, self.live, self.released = CONFIG,{},[]
        self.temporary, self.tick, self.directory = [],0,None
        self.memory.reset(0x1000)
        self.memory.write(CONFIG+0x48,1,tag)
        self.memory.write(CONFIG+0x50,4,0)
        self.regs = [x.POISON]*16
        self.regs[x.RSP] = SP
        section(self, begin, end)
        dest = SP+offset
        require(self.regs[x.RAX] == dest, 'result address')
        require(self.released == self.temporary[::-1], 'release order')
        raw, read = self.memory.bytes_at, self.memory.read
        require(raw(dest+0x720,176)==MARKER, 'stream offset')
        require(read(dest+0x7d0,4)==0, 'initial anchor')
        observers = []
        for i in range(3):
            p = dest + 608*i
            n,ptr,size = struct.unpack('<QQQ',raw(p+40,24))
            require(size==n==self.live.pop(ptr,None), 'owned observer name')
            require(raw(p+0x228,12)==raw(p+0x244,12)==raw(p+0x250,12)==CLOCK[2*i],
                    'first clock')
            require(raw(p+0x240,4)==CLOCK[2*i+1][:4], 'reset date')
            require(read(p+0x1f8,8)==2000 and read(p+0x238,8)==1000, 'limits')
            require(read(p+0x220,8)==x.to_bits(30.),'window seconds')
            require(read(p+0x10,8)==read(p+0x25c,1)==0,'empty pair and scaling')
            require(read(p+0x98,8)==read(p+0x148,8)==1<<63,'optional streams')
            require(read(p,8) in (0,1) and read(p+0x25d,1) in (0,1),'mode or tag')
            observers.append([raw(ptr,n).decode(),bool(read(p+0x25d,1)),read(p+0x218,8),
                              read(p+8,8) if read(p,8) else None])
        require(not self.live, 'leaked temporary')
        return self.directory,observers


class Slow(Timing):
    """Second caller's inlined begin path with the same signed conversion."""
    def step(self,row):
        if row.va == 0x5a34d69:
            require(row.op=='cvtsi2sd' and row.size==4, 'signed dword conversion')
            self.set_low(row.a[1],x.to_bits(float(signed(self.get(row.b,4),32))))
            return row.next
        return super().step(row)

    def begin(self,previous,now):
        self.events, self.pairs = [],[]
        self.base = SP+0x2b8
        self.memory.reset(0x2000)
        self.memory.put_bytes(SP+0x40,now)
        self.memory.put_bytes(SP+0xa88,previous)
        self.regs = [x.POISON]*16
        self.regs[x.RSP] = SP
        section(self,0x5a34d1c,0x5a34dcc)
        return self.events,self.memory.bytes_at(SP+0xa88,12)
