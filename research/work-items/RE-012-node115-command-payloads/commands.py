"""Read the #115 command extractor with synthetic parsed option lookup results."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import bole_rate115 as x
from byte_progress import require

COMMAND, SETTINGS, OWNED, U64 = 0x5654bf0, 0x564d390, 0x5655d60, 0x5655de0
IP, OCTETS = 0x15b1290, 0x167ccb0
ADDRESS, HEX = 0x150d640, 0x5c4dab0
VALUE, FLAG = 0x4e4ca30,0x4e4c8e0
SOURCE, NAME, PARAMS, OUT, ERROR = (x.HEAP_BASE+v for v in (0,0x40,0x100,0x200,0x300))
NIL = 1<<63
COPY, DROP = 1<<32,(1<<32)+8
BT = {0x5c4dbe9:(x.R14,x.R8),0x5c4dc55:(x.R14,x.R8),
      0x5c4dca2:(x.R11,x.R10),0x5c4dd0f:(x.R11,x.R10)}


class Commands(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.memory.statics = im.relative().copy()
        self.memory.statics[0x64df508] = COPY
        self.real = {SETTINGS, OWNED, U64, IP, OCTETS, ADDRESS, HEX, 0x5c4d920}
        self.calls = {VALUE:self.value,FLAG:self.flag,
                      0x14cbe40:self.error,0x14cbdd0:self.error,0x14ccab0:self.error}
        self.slots = {0x6355830:self.allocate, COPY:self.copy,0x1680c10:self.missing,
                      0x1680c30:self.invalid,0x141e3a0:self.format,DROP:self.drop}
        for pc,(reg,bit) in BT.items():
            raw = '4d0fa3c6' if reg==x.R14 else '4d0fa3d3'
            require(self.read_code(pc,4).hex()==raw,'bt')
            self.cache[pc] = x.Insn(pc,4,'bt',('r',reg),('r',bit))
        for pc,word in [(0x564d5ef,2),(0x564d603,3)]:
            require(self.read_code(pc,5).hex()==f'660fc4c20{word}','pinsrw')
            self.cache[pc] = x.Insn(pc,5,'pinsrw',target=word)
        pc = 0x564d60c
        require(self.read_code(pc,5).hex()=='660fd64318','movq')
        self.cache[pc] = x.Insn(pc,5,'movq',('m',x.RBX,None,1,24,None),('x',0))

    def step(self,row):
        if row.op=='pinsrw':
            shift = 16*row.target
            self.xmm[0] = (self.xmm[0]&~(0xffff<<shift)) | ((self.regs[x.RDX]&0xffff)<<shift)
            return row.next
        return super().step(row)

    def option(self,kind):
        ptr,key,n = (self.regs[r] for r in (x.RDI,x.RSI,x.RDX))
        require(ptr==PARAMS and 0<n<64,'child reference')
        name = self.memory.bytes_at(key,n).decode()
        self.probes.append([kind,name])
        return name

    def value(self,m):
        name = self.option('value')
        if name not in self.values:
            m.regs[x.RAX] = 0
            return
        data = self.values[name].encode()
        addr = SOURCE+0x1000+0x100*len(self.probes)
        require(len(data)<256,'input width')
        m.memory.put_bytes(addr,data)
        m.regs[x.RAX],m.regs[x.RDX],m.keep_rdx = addr,len(data),True

    def flag(self,m):
        m.regs[x.RAX] = int(self.option('presence') in self.flags)

    def allocate(self,m):
        n = m.regs[x.RDI]
        require(0<n<256,'allocation size')
        ptr = SOURCE+0x4000+0x100*len(self.allocations)
        self.allocations[ptr] = n
        m.regs[x.RAX] = ptr

    def copy(self,m):
        dst,src,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==self.allocations[dst],'copy length')
        m.memory.copy(dst,src,n)
        m.regs[x.RAX] = dst

    def missing(self,m):
        self.failure = ['missing',self.probes[-1][1],hex(m.regs[x.RDI])]
        raise x.Panicked()

    def invalid(self,m):
        _,n,arg,vt,loc = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8))
        require(n==43,'failure text length')
        self.failure = ['invalid',self.probes[-1][1],hex(loc)]
        if vt==0x64aaec0:
            self.failure.append(m.memory.read(arg,1))
        raise x.Panicked()

    def format(self,m):
        require(self.probes[-1][1] in ('signer','validator') and m.regs[x.RSI]==0x43b857,
                'address error formatting')
        m.regs[x.RAX] = m.regs[x.RDI]

    def error(self,m):
        m.memory.write(ERROR,8,ERROR+8)
        m.memory.write(ERROR+8,8,DROP)
        m.regs[x.RAX] = ERROR

    def drop(self,m):
        require(m.regs[x.RDI]==ERROR,'address error drop')

    def owned(self,at):
        n,ptr,length = struct.unpack('<3Q',self.memory.bytes_at(OUT+at,24))
        if n==NIL:
            return None
        if n==0:
            require(ptr==1 and length==0,'empty owned')
            return ''
        require(self.allocations.pop(ptr)==length==n,'owned triple')
        return self.memory.bytes_at(ptr,n).decode()

    def extract(self):
        read = lambda at,n=8:self.memory.read(OUT+at,n)
        raw = lambda at,n:self.memory.bytes_at(OUT+at,n)
        tag = read(0)
        if tag in (0,1):
            fields = [self.owned(0x10),'.'.join(map(str,raw(0x59,4))) if read(0x58,1) else None,
                      self.owned(0x28),self.owned(0x40),read(0x5d,1),read(0x73,1),
                      read(8) if tag else None,raw(0x5f,20).hex() if read(0x5e,1) else None]
        elif tag in (2,3):
            fields = [self.owned(8),*raw(0x20,13)]
        elif tag in (4,12,13):
            fields = [self.owned(8),self.owned(0x20)]
            if tag==13:
                fields.extend(raw(0x38,2))
        elif tag in (5,10,11):
            fields = [self.owned(8)]
        elif tag==6:
            fields = [raw(0x10,20).hex(),read(8),read(0x24,1)]
        elif tag in (7,8):
            fields = [read(8)]
        else:
            require(tag in (9,15,16),'unknown tag')
            fields = []
        require(not self.allocations,'unclaimed input strings')
        return [tag,*fields]

    def command(self,name,values=None,flags=(),child=True):
        m = self.memory
        m.reset(0x6000)
        self.probes,self.allocations,self.failure = [],{},None
        self.values,self.flags = values or {},flags
        text = name.encode() if isinstance(name,str) else name
        require(len(text)<128,'command length')
        m.put_bytes(NAME,text)
        m.put_bytes(SOURCE,struct.pack('<3Q',NAME,len(text),PARAMS if child else 0))
        try:
            ret = self.run(COMMAND,{x.RDI:OUT,x.RSI:SOURCE})
        except x.Panicked:
            require(self.failure is not None,'diagnostic')
            return self.failure
        require(ret==OUT,'return pointer')
        return self.extract()

