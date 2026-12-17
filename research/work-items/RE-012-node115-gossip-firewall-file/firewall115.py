"""#115 FirewallIps loader. No host file contents enter the interpreter."""
from pathlib import Path
import struct,sys
from ipaddress import IPv4Address as IP
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import staking_listed_set115 as x

JSON,RMP = 0x52581f0,0x47aa570
INITIAL_JSON,INITIAL_RMP = 0x1d743e0,0x17bf280
NIL = 1<<63
OUT,ARG,INPUT = (x.HEAP_BASE+i for i in (0,0x200,0x340000))


def words(*v):
    return struct.pack('<'+'Q'*len(v),*v)


class Invalid(Exception):
    pass


class Codec(x.SetRun):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.r,self.w = self.memory.read,self.memory.write
        self.raw,self.put = self.memory.bytes_at,self.memory.put_bytes
        m = self.machine
        self.step1,m.step = m.step,self.step
        m.step_limit = 3000000
        for pc in [0x5259050,0x525a6a0,0x525a070,0x4effb80,0x4fb4000,0x4fb3e30,0x4fb3d50,
                   0x4891b10,0x4892290,0x2e31fb0,0x1d75420,0x2e31cc0,0x2e322d0,0x1d76fd0]:
            m.real.skip.add(pc)
            m.calls[pc] = self.reject
        pc = self.memory.statics[0x64e0900]
        m.real.skip.add(pc)
        m.slots[pc] = self.reject
        for pc in [self.memory.statics[0x64df590],0x635a7a0]:
            m.real.skip.add(pc)
            m.slots[pc] = self.resize if pc==0x635a7a0 else self.h_malloc

    def reject(self,m):
        raise Invalid

    def resize(self,m):
        old,size = m.regs[x.RDI],m.regs[x.RSI]
        n = next(e[1] for e in self.log if e[0]=='malloc' and e[2]==self.ids[old])
        m.regs[x.RDI] = size
        self.h_malloc(m)
        self.put(m.regs[x.RAX],self.raw(old,min(n,size)))

    def step(self,row):
        self.last = row.va
        return self.step1(row)

    def entries(self,p):
        def pair(k,v):
            name,n = self.r(v+8,8),self.r(v+16,8)
            yes = self.r(v+24,1)
            assert yes in (0,1)
            return [str(IP(self.raw(k,4))),self.raw(name,n).decode() if n else '',bool(yes)]
        def walk(a,h):
            n = self.r(a+0x196,2)
            assert n<=11
            for i in range(n+1):
                if h:
                    yield from walk(self.r(a+0x198+i*8,8),h-1)
                if i<n:
                    yield pair(a+0x168+4*i,a+32*i)
        cap,base,head,n = [self.r(p+i,8) for i in (0,8,16,24)]
        if cap==NIL+1:
            return None
        if cap==NIL:
            rows = list(walk(base,head))
            assert n==len(rows)>64
        else:
            assert n<=64 and head==0 and n<=cap
            rows = [pair(base+40*i,base+40*i+8) for i in range(n)]
        return rows

    def parse(self,codec,b,initial=False):
        self.reset()
        self.put(INPUT,b)
        m = self.machine
        try:
            if codec=='json':
                self.put(ARG,words(INPUT,len(b),0,0,INPUT,len(b)))
                m.run(INITIAL_JSON if initial else JSON,{x.RDI:OUT,x.RSI:ARG})
            else:
                self.put(ARG,words(INPUT,len(b),INPUT,len(b),0x200201))
                m.run(INITIAL_RMP if initial else RMP,
                      {x.RDI:OUT,x.RSI:ARG,x.RDX:0x602044 if initial else 0x917197,x.RCX:11})
                if self.r(OUT,8)==1:
                    return None
        except Invalid:
            return None
        return self.entries(OUT+8 if codec=='rmp' else OUT)
