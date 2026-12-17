"""Evaluate node #115's auxiliary setter with marker writers and a synthetic configuration."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-abci-latency-observers'))
from construct import Construct, CONFIG, MEMCPY, x, require

SETTER, LOOKUP, RPC = 0x51cf360, 0x154aa00, 0x5b57a00
FLUSH, STATIC, TABLE, ROOT, INPUT, OUTPUT, USER = (
    CONFIG+i for i in (0x100,0x200,0x400,0x800,0x1000,0x1100,0x1d00))
NIL = 1 << 63


class Setter(Construct):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.memory.statics.update({0x64e0f88:FLUSH,0x64e0b40:STATIC})
        self.real = {LOOKUP,RPC}
        self.slots.update({0x1546000:self.hour,0x5a8e530:self.release_db,0x1680e80:self.conflict})
        self.calls = {0x57c4420:self.path,0x4e33ef0:self.open_db,0x57c5cf0:self.column,
                      0x57c58d0:self.column,0x57c6110:self.column}
        # Single-threaded fixture. Preserve the decrement and flags.
        require(self.read_code(0x51d0542,4)==bytes.fromhex('f048ff08'),'lock dec')
        self.cache[0x51d0542] = x.decode(self.read_code,0x51d0543)
        require(self.read_code(0x154aac3,13)==bytes.fromhex('666666662e0f1f840000000000'),'nop')
        self.cache[0x154aac3] = x.Insn(0x154aac3,13,'nop')

    def copy(self,m):
        dest,src,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(0<n<=0x640,'copy bound')
        m.memory.copy(dest,src,n)
        m.regs[x.RAX] = dest

    def format(self,m):
        out,template,args = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        read,raw = m.memory.read,m.memory.bytes_at
        require(read(args+8,8)==0x5616320 and read(template,1)==0xc0,'formatter')
        n = read(template+1,1)
        require(n<20 and read(template+2+n,1)==0,'suffix')
        pair = read(args,8)
        full = raw(read(pair,8),read(pair+8,8))+raw(template+2,n)
        dst = self.reserve(len(full))
        m.memory.put_bytes(dst,full)
        m.memory.put_bytes(out,struct.pack('<3Q',len(full),dst,len(full)))
        m.regs[x.RAX] = out

    def daily(self,m):
        dst,s,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(0<n<50 and not self.pending,'daily')
        self.names.append(m.memory.bytes_at(s,n).decode())
        self.pending = bytes([len(self.names)])*176
        m.memory.put_bytes(dst,self.pending)
        m.regs[x.RAX] = dst

    def hour(self,m):
        dst,src = m.regs[x.RDI],m.regs[x.RSI]
        require(self.pending==m.memory.bytes_at(src,176),'daily -> hourly')
        m.memory.put_bytes(dst,self.pending[:170]+b'\0'+self.pending[171:])
        self.pending = None
        m.regs[x.RAX] = dst

    def conflict(self,m):
        s,n,loc = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(s==0x91fd5f and n==115 and loc==0x64a3660,'panic data')
        self.error = m.memory.bytes_at(s,n>>1).decode()
        raise x.Panicked()

    def path(self,m):
        require(m.memory.read(m.regs[x.RSI],8)==NIL,'default root')
        self.root = m.regs[x.RDI]
        m.regs[x.RAX] = self.root

    def open_db(self,m):
        require(m.regs[x.RDI]==self.root and m.regs[x.RSI]==0,'database')
        m.memory.write(ROOT,8,1)
        m.regs[x.RAX] = ROOT

    def column(self,m):
        dst,tag,ptr = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(ptr==ROOT+16 and tag in (21,22,23),'column')
        self.cols.append(tag)
        m.memory.put_bytes(dst,bytes([tag])*248)
        m.regs[x.RAX] = dst

    def release_db(self,m):
        require(m.memory.read(m.regs[x.RDI],8)==ROOT and m.memory.read(ROOT,8)==0,'root release')
        self.released_db = True

    def apply(self,flags,user=None,aws=0,buckets=None,flush=False):
        self.live,self.released,self.cursor = {},[],CONFIG+0x2000
        self.cols,self.names,self.released_db = [],[],False
        self.pending,self.error = None,None
        m = self.memory
        m.reset(0x3000)
        m.write(FLUSH,1,int(flush))
        m.write(CONFIG+0x48,1,aws)
        m.write(CONFIG+0x50,4,0)
        m.write(STATIC+0x1c0,4,0)
        m.put_bytes(STATIC,struct.pack('<3Q',int(buckets is not None),TABLE if buckets else 0,0))
        if buckets:
            m.write(TABLE+0x112,2,len(buckets))
            for i,(key,value) in enumerate(sorted(buckets.items())):
                ptr = TABLE+0x180+64*i
                m.write(TABLE+0x114+i,1,key)
                m.put_bytes(TABLE+8+24*i,struct.pack('<3Q',len(value),ptr,len(value)))
                m.put_bytes(ptr,value)
        if user is None:
            m.write(INPUT,8,NIL)
        else:
            m.put_bytes(INPUT,struct.pack('<3Q',len(user),USER,len(user)))
            m.put_bytes(USER,user)
        m.put_bytes(INPUT+24,bytes(flags))
        try:
            ret = self.run(SETTER,{x.RDI:OUTPUT,x.RSI:INPUT})
        except x.Panicked:
            require(self.error and not self.names and not self.cols,'conflict before opening')
            return dict(error=self.error,flush=m.read(FLUSH,1))
        require(ret==OUTPUT and not self.pending and not self.live,'setter return')
        return self.extract()

    def extract(self):
        m = self.memory
        def stream(offset):
            base = OUTPUT+offset
            marker = m.read(base,1)
            require(1<=marker<=len(self.names),'missing marker')
            raw = m.bytes_at(base,176)
            require(raw[:170]+raw[171:]==bytes([marker])*175,'writer bytes')
            return [self.names[marker-1],raw[170]]
        result = []
        for i in range(8):
            at = 0x3b0+200*i
            if m.read(OUTPUT+at,8)!=NIL:
                mode = m.read(OUTPUT+at+176,8)
                if mode==0:
                    require(m.bytes_at(OUTPUT+at+176,24)==struct.pack('<3Q',0,8,0),'batch vec')
                result.append([i,*stream(at),mode])
        if self.cols:
            require(self.released_db and m.bytes_at(OUTPUT,0x2e8)==
                    b''.join(bytes([tag])*248 for tag in (21,22,23)),'rpc result')
            evm = stream(0x2e8)
        else:
            require(m.read(OUTPUT,8)==2,'file variant')
            evm = stream(8)
        clearing = None
        cap = m.read(OUTPUT+0x9f0,8)
        if cap!=NIL:
            ptr,n = struct.unpack('<QQ',m.bytes_at(OUTPUT+0x9f8,16))
            require(cap==n and ptr==USER,'argument moved')
            clearing = [m.bytes_at(ptr,n).hex(),*stream(0xa08)]
        groups = []
        for offset in (0xae0,0xb18):
            addr = OUTPUT+offset
            if m.read(addr,8)==NIL+1:
                groups.append(False)
            else:
                require(m.bytes_at(addr,44)==struct.pack('<4QdI',0,8,0,0,15.,0),'sampler')
                groups.append(True)
        require(m.bytes_at(OUTPUT+0x398,24)==struct.pack('<3Q',0,8,0),'empty list')
        return dict(names=self.names,writers=result,evm=evm,columns=self.cols,clearing=clearing,
                    samplers=groups,flush=m.read(FLUSH,1),bucket=m.read(OUTPUT+0xb68,1))

