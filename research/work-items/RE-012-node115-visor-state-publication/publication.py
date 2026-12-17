"""Read-only evaluation of the two #115 JSON routes with bounded synthetic memory."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import require
import bole_rate115 as x

ENTRY, FILE, LOG = 0x5a39630, 0x50de010, 0x4e3fe00
COMPACT, PRETTY = 0x51addb0, 0x51adf60
FORMATTERS = {0x4fcd720, 0x4fcd860, 0x5077210, 0x5088ed0, 0x5076270,
              0x507d670, 0x509b5b0, 0x508f390, 0x510d230, 0x520a2f0, 0x50fc010}
BOX, CONFIG = x.HEAP_BASE, x.HEAP_BASE+0x200
COPY, WAIT = 0x100001000, 0x100002000
HOME = b'/synthetic'
PATH = HOME+b'/hyperliquid_data/visor_abci_state.json'
ERROR = 0x111111110
SLOTS = {0x64e0f98:0x1546700,0x64e0fa0:0x1546000,0x64e0990:0x1629690,
         0x64e0918:0x64f06c0,0x64df6e8:0x141e3a0,0x64df6f0:0x1680500,
         0x64df480:0x6355830,0x64df4a0:0x635de30,0x64e0f80:0x1546570,
         0x64e0028:0x15020f0,0x64e09e8:0x15024a0,0x64e0938:0x5cab560,
         0x64df6a0:0x1680c30,0x64e1158:0x1628bc0,0x64e1160:0x162a760,
         0x64e0b08:0x5c54800,0x64df730:0x1680e60,0x64df520:0x1681da0}


class Stop(Exception):
    pass


class Publication(x.Machine):
    def __init__(self, im, patches=None):
        super().__init__(im,patches)
        self.memory.statics = im.relative().copy()
        self.memory.statics.update({0x64df508:COPY,0x64e11e8:WAIT,0x64e0918:CONFIG})
        self.real = FORMATTERS | {FILE,LOG,0x50e50b0,COMPACT,PRETTY,0x5942870,0x159fca0}
        self.calls = {0x5648400:self.observe,0x50a3510:self.literal,0x5963a10:self.grow,
                      0x5b2c010:self.literal,0x14c37f0:self.write,0x14cac50:self.grow}
        self.slots = {COPY:self.copy, WAIT:self.wait,0x1546700:self.daily,0x1546000:self.hourly,
                      0x1629690:self.clock,0x141e3a0:self.path,0x1680500:self.display,
                      0x6355830:self.allocate,0x635de30:self.free,0x1546570:self.rotate,
                      0x15020f0:self.prepare,0x15024a0:self.move,0x5cab560:self.component,
                      0x1680c30:self.failure,im.relative()[0x64e11f0]:self.sleep_error}
        self.read = self.memory.read
        self.raw = self.memory.bytes_at
        self.store_bytes = self.memory.put_bytes

    def args(self):
        return (self.regs[q] for q in (x.RDI,x.RSI,x.RDX,x.RCX))

    def daily(self,m):
        out,ptr,n,_ = self.args()
        require(self.raw(ptr,n)==b'visor_abci_states','daily name')
        self.events.append('daily')
        self.store_bytes(out,bytes(176))
        self.daily_ptr = out

    def hourly(self,m):
        out,initial,_,_ = self.args()
        require(initial==self.daily_ptr,'daily to hourly')
        self.events.append('hourly')
        self.stream = out
        self.memory.copy(out,initial,176)

    def observe(self,m):
        out,ptr,key,n = self.args()
        require(ptr==BOX+0x90 and self.raw(key,n)==b'get_visor_state','observation')
        if 'read' in self.events:
            self.events.append('repeat')
            raise Stop
        self.events.append('read')
        self.store_bytes(out,self.state)

    def path(self,m):
        out,fmt,args,_ = self.args()
        p,q = self.read(args,8),self.read(args+16,8)
        def string(ptr):
            return self.raw(self.read(ptr+8,8),self.read(ptr+16,8))
        def pair(ptr):
            return self.raw(self.read(ptr,8),self.read(ptr+8,8))
        length = self.read(fmt+1,1)
        require(self.read(fmt,1)==0xc0 and self.read(fmt+2+length,2)==0xc0,'format descriptor')
        sep = self.raw(fmt+2,length)
        if fmt==0x43d024:
            text=pair(p)+sep+pair(q)
        else:
            require(fmt==0x44f615 and p==CONFIG+24,'home path')
            text=string(p)+sep+string(q)
        ptr=self.reserve(len(text))
        self.store_bytes(ptr,text)
        self.store_bytes(out,struct.pack('<QQQ',len(text),ptr,len(text)))
        self.regs[x.RAX]=out

    def component(self,m):
        out,parts,_,_=self.args()
        ptr,n=self.read(parts,8),self.read(parts+8,8)
        path=self.raw(ptr,n)
        require(path==PATH,'snapshot path')
        base=path.rindex(b'/')+1
        self.store_bytes(out,struct.pack('<QQQ',9,ptr+base,n-base))

    def prepare(self,m):
        ptr,n,_,_=self.args()
        require(self.raw(ptr,n)==PATH,'prepare destination')
        self.events.append('prepare')
        self.regs[x.RAX]=ERROR if self.error=='prepare' else 0

    def move(self,m):
        data,n,path,size=self.args()
        require(self.raw(path,size)==PATH and self.regs[x.R8]==0x64b8b38,'move arguments')
        self.events.append('move')
        if self.error!='move':
            self.snapshot=self.raw(data,n)
        self.regs[x.RAX]=ERROR if self.error=='move' else 0

    def failure(self,m):
        require(self.regs[x.R8]==0x64b8b38 and self.read(self.regs[x.RDX],8)==ERROR,'unwrap')
        self.events.append('panic')
        raise Stop

    def clock(self,m):
        self.events.append('clock')
        self.store_bytes(self.regs[x.RDI],self.now)

    def rotate(self,m):
        out,stream,stamp,_=self.args()
        require(stream==self.stream and self.raw(stamp,12)==self.now,'rotation time')
        self.memory.write(out+8,8,1<<63)

    def write(self,m):
        writer,stamp,ptr,n=self.args()
        require(writer==self.stream+72 and self.raw(stamp,12)==self.now,'append time')
        self.line=self.raw(ptr,n)
        self.events.append('append')

    def wait(self,m):
        which,flags,req,rem=self.args()
        require(which==1 and flags==0 and req==rem,'relative monotonic')
        require(self.raw(self.stream+0x9c,12)==self.now,'time publication')
        self.events.append(list(struct.unpack('<QQ',self.raw(req,16))))
        if self.error=='sleep':
            self.regs[x.RAX]=22
        elif self.retries:
            self.store_bytes(rem,struct.pack('<QQ',*self.retries.pop(0)))
            self.regs[x.RAX]=4
        else:
            self.regs[x.RAX]=0

    def sleep_error(self,m):
        require(self.regs[x.R9]==0x64c3bc8 and self.read(self.regs[x.RSI],4)==22,'sleep errno')
        self.events.append('sleep panic')
        raise Stop

    def reserve(self,n):
        self.cursor+=0x500
        require(0<n<=1024 and self.cursor<BOX+0x7000,'allocation')
        self.live[self.cursor]=n
        return self.cursor

    def allocate(self,m):
        require(self.regs[x.RDI]==128,'initial capacity')
        self.regs[x.RAX]=self.reserve(128)

    def free(self,m):
        require(self.live.pop(self.regs[x.RDI],None)==self.regs[x.RSI],'free')

    def copy(self,m):
        dst,src,n,_=self.args()
        self.memory.copy(dst,src,n)
        self.regs[x.RAX]=dst

    def expand(self,vec,n):
        cap,ptr,used=struct.unpack('<QQQ',self.raw(vec,24))
        require(self.live.get(ptr)==cap and used<=cap,'vector state')
        if used+n>cap:
            newcap=max(2*cap,used+n)
            self.live[ptr]=newcap
            self.memory.write(vec,8,newcap)

    def grow(self,m):
        vec,used,n,size=self.args()
        require(size==self.regs[x.R8]==1 and used==self.read(vec+16,8),'reserve layout')
        self.expand(vec,n)

    def append(self,vec,text):
        self.expand(vec,len(text))
        used=self.read(vec+16,8)
        self.store_bytes(self.read(vec+8,8)+used,text)
        self.memory.write(vec+16,8,used+len(text))

    def literal(self,m):
        vec,ptr,n,_=self.args()
        data=self.raw(ptr,n)
        require(data==b'}' or data.replace(b'_',b'').isalpha(),'unescaped key')
        self.append(vec,data)
        self.regs[x.RAX]=0

    def display(self,m):
        adapter,_,_,args=self.args()
        require(self.read(args+8,8)==0x57a6f10,'time formatter')
        pointer=self.read(args,8)
        for _ in range(3):
            pointer=self.read(pointer,8)
        key=self.raw(pointer,12)
        require(key in self.times,'known timestamp')
        self.append(self.read(self.read(adapter,8),8),self.times[key])
        self.regs[x.RAX]=0

    def tick(self,case,error=None,retries=()):
        self.state,self.times,self.now=case
        self.error,self.retries=error,list(retries)
        self.snapshot,self.line=None,None
        self.events,self.live,self.cursor=[],{},BOX+0x500
        self.memory.reset(0x8000)
        self.memory.write(BOX,8,BOX+0x80)
        self.memory.write(CONFIG+0x50,4,0)
        self.store_bytes(CONFIG+24,struct.pack('<QQQ',len(HOME),BOX+0x100,len(HOME)))
        self.store_bytes(BOX+0x100,HOME)
        try:
            self.run(ENTRY,{x.RDI:BOX})
        except Stop:
            if error not in ('prepare','move'):
                require(not self.live,'unreleased buffer')
            return self.snapshot,self.line,self.events
        raise ValueError('unexpected normal exit')
