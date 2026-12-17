"""Follow the ready client-pair worker from 0x2a92960 to the next receive."""
from pathlib import Path
from struct import pack, unpack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/'tools'))
import bole_rate115 as x
from byte_progress import require

ADAPTER,WORKER,CONVERT,CACHE = 0x2a92960,0x5a6e1e0,0x4fad300,0x5a5d5a0
REAL = {WORKER,CONVERT,CACHE,0x5b74af0,0x4e1a100,0x4ddb720,0x57f6a30,0x57eb6a0,0x5810270}
TOP,RPC,REPLICAS,INBOX,SLOW,COUNT,MSG,RING,PAIRS,ALLOC = (
    x.HEAP_BASE+i for i in (0,0x900,0xb00,0xc00,0x1000,0x1400,0x1500,0x1600,0x2000,0x15000))
MAX,NIL,COPY,MOVE = (1<<64)-1,1<<63,1<<32,(1<<32)+8


class Rejected(Exception):
    pass


def words(*args):
    return pack('<'+'Q'*len(args),*args)


class Worker(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.r,self.w,self.data,self.put_data = self.memory.read,self.memory.write,self.memory.bytes_at,self.memory.put_bytes
        self.real = REAL
        self.memory.statics = im.relative().copy()
        self.memory.statics.update({0x64df508:COPY,0x64df568:MOVE,0x64e11e8:COPY+16})
        self.calls = {0x5ab6df0:self.receive,0x5a63100:self.relay,0x4f32560:self.discard,
                      0x3d9ce60:self.collect,0x4f122c0:self.apply,0x4f1ec10:self.state,
                      0x4e36af0:self.response_hash,0x4e36fb0:self.shuffle,0x595a6b0:self.archive,
                      0x581a2d0:self.slow,0x5c842e0:self.instant,0x5c84210:self.elapsed,
                      0x5a51670:self.drop,0x5a5a300:self.drop,0x5a3a150:self.drop,
                      0x5a50880:self.drop,0x5b4dae0:self.drop,0x2aaea40:self.drop}
        self.slots = {0x51c9cb0:self.start,0x36abb10:self.decode,0x6355830:self.alloc,
                      0x635de30:self.drop,0x5962770:self.grow,0x1629690:self.now,
                      0x162a290:self.interval,0x1547530:self.drop,0x4e09ab0:self.publish,
                      0x5a8e7c0:self.drop,0x5a8d7c0:self.drop,0x5a8b3e0:self.drop,0x51c9a70:self.timing,0x5a5d384:self.fail,
                      COPY:self.copy,MOVE:self.copy,COPY+16:self.sleep}
        for pc in (0x5a6e3a1,0x5a6e3f0,0x5a6e3fb,0x5a6e590,0x5a6e5ad,0x5a6e6a9,
                   0x5a6e791,0x5a6eb79,0x5a6f8ae,0x5a6fd8b,0x5a6fee5,0x5a6ff1e,
                   0x5a5d7d0,0x5a5d7e1):
            require(self.read_code(pc,1)==b'\xf0','lock prefix')
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('inc','dec'),'atomic')
            self.cache[pc] = x.Insn(pc,inner.size+1,'atomic',inner)
        for pc,code,reg,offset in [
            (0x5a6ef95,'f00fb04b10',x.RBX,16),(0x5a6f837,'f00fb00f',x.RDI,0),
            (0x5a6fdb6,'f0480fb196c0010000',x.RSI,0x1c0),
            (0x5a6fe47,'f0480fb18a10010000',x.RDX,0x110),
            (0x5a6ff3c,'f0410fb04e10',x.R14,16),(0x5a6ff8b,'f00fb00b',x.RBX,0),
            (0x5a6ff9f,'f0410fb04e10',x.R14,16),(0x5a5d5d2,'f00fb04d10',x.RBP,16),
            (0x5a5d87f,'f00fb00f',x.RDI,0)]:
            n = len(code)//2
            require(self.read_code(pc,n).hex()==code,'CAS')
            self.cache[pc] = x.Insn(pc,n,'cas',reg,offset)

    def step(self,row):
        self.last = row.va
        g = self.regs
        if row.op=='atomic':
            return super().step(row.a)
        if row.op=='cas':
            slot = g[row.a]+row.b
            width = 8 if row.b>=0x110 else 1
            require(self.r(slot,width)==g[x.RAX]&x.MASK[width],'single worker')
            self.w(slot,width,g[x.RDX if row.b==0x1c0 else x.RCX])
            self.zf = True
            return row.next
        if row.va==WORKER:
            require(g[x.R8]==self.initial and g[x.RDI]==TOP and g[x.RSI]==1,'adapter')
        if row.va==CONVERT:
            require(self.data(g[x.RSI],16)==self.pair,'converter pair')
            self.row['cutoff'] = g[x.RDX]
            self.mark('C')
        if row.va==CACHE:
            require(self.pair==words(g[x.RSI],g[x.RDX]) and g[x.RDI]==TOP,'cache pair')
            self.mark('K')
        if row.va==0x5a6e318:
            self.cursor = [self.r(g[x.RSP]+0x168,8),g[x.R15]]
            if self.trace:
                self.row['cursor'] = self.cursor
                self.row['cache'] = self.snapshot()
        return super().step(row)

    def mark(self,event):
        self.row['trace'] += event

    def snapshot(self):
        cap,ptr,head,n = unpack('<4Q',self.data(RPC+72,32))
        require(cap==32 and ptr==RING and head<cap and n<=32,'cache bounds')
        entries = []
        for i in range(n):
            value = ptr+((head+i)%cap)*24
            k,block,rows = unpack('<3Q',self.data(value,24))
            require(block+0x200==rows and self.r(block,8)==self.r(rows,8)==1,'retained owners')
            entries.append([k,(block-PAIRS)//0x800])
        return entries

    def copy(self,m):
        dst,src,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n<0x1200,'copy size')
        self.memory.copy(dst,src,n)
        m.regs[x.RAX] = dst

    def start(self,m):
        require(self.data(m.regs[x.RSI],m.regs[x.RDX])==b'node_fast','driver')
        self.put_data(m.regs[x.RDI],bytes(0x7e0))

    def receive(self,m):
        dst,src = m.regs[x.RDI],m.regs[x.RSI]
        require(self.r(src,8)==INBOX,'input handle')
        i = len(self.trace)
        if i==len(self.inputs):
            self.w(dst,8,0)
            return
        token = PAIRS+0x800*i
        source = self.inputs[i]
        self.row = dict(trace='')
        self.trace.append(self.row)
        self.known = {}
        first = 0
        second = token+0x200
        if source is not None:
            selector,identity,basis,flags = source
            first = token
            self.put_data(first,words(1,1,0,1,0))
            self.w(first+0x28,8,NIL+1 if selector==0 else 0)
            self.w(first+0xb8,8,NIL+1 if selector==1 else 0)
            parent = first+[0x30,0x28,0xb8][selector]
            self.put_data(parent+0x20,words(11,23,identity))
            if selector:
                self.w(first+0xb0,8,basis)
            self.put_data(first+0x120,pack('<III',self.date,600+i,1000*i)+bytes([i+1])*20)
            self.put_data(second,words(1,1,len(flags),token+0x300,len(flags)))
            for j,ok in enumerate(flags):
                owner = token+0x500+64*j
                self.put_data(token+0x300+40*j,bytes([j+17])*32+words(owner))
                self.put_data(owner,words(1,1,2,owner+40,2)+bytes([j,ok]))
        else:
            self.w(second,8,2)
        self.pair = words(first,second)
        self.put_data(dst,words(1)+self.pair)

    def fail(self,m):
        require(m.regs[x.R9]==0x64b8bc8,'mismatch site')
        self.row['mismatch'] = [self.r(m.regs[x.RDX],8),self.r(m.regs[x.RSI],8)]
        self.mark('X')
        raise Rejected()

    def relay(self,m):
        require(m.regs[x.RDI]==TOP+0x678 and self.data(m.regs[x.RSI],16)==self.pair,'relay pair')
        self.mark(str(m.regs[x.RDX]&255))

    def decode(self,m):
        out,ptr,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==2,'attachment length')
        index,ok = self.data(ptr,2)
        self.mark('+' if ok else '-')
        token = bytes([0x90+index])*56
        self.known[index] = token
        self.put_data(out,words(0x1a2 if ok else 0)+token+bytes(48))

    def discard(self,m):
        self.mark('d')

    def alloc(self,m):
        n = m.regs[x.RDI]
        require(0<n<=400,'allocation')
        m.regs[x.RAX] = self.bump
        self.bump += (n+15)&~15

    def grow(self,m):
        dst = m.regs[x.RDI]
        require(self.r(dst,8)==0,'single growth')
        self.put_data(dst,words(8,self.bump))
        self.bump += 320

    def now(self,m):
        self.put_data(m.regs[x.RDI],pack('<III',self.date,800,0))

    def interval(self,m):
        m.regs[x.RAX],m.regs[x.RDX] = 0,0
        m.keep_rdx = True

    def instant(self,m):
        m.regs[x.RAX],m.regs[x.RDX] = 1,0
        m.keep_rdx = True

    def elapsed(self,m):
        self.put_data(m.regs[x.RDI],words(0,0,0))

    def drop(self,m):
        pass

    def block(self,ptr):
        cap,addr,n,round_,parent,version,fork = unpack('<7Q',self.data(ptr,56))
        require(n<=cap<=8,'block rows')
        keys = []
        for i in range(n):
            key,owner = addr+i*40,self.r(addr+i*40+32,8)
            index = self.r(key,1)-17
            require(self.data(key,32)==bytes([index+17])*32 and
                    self.data(owner+16,56)==self.known[index] and self.r(owner,8)>0,'bundle owner')
            keys.append(index)
        date,secs,ns = unpack('<III',self.data(ptr+56,12))
        require(date==self.date and self.data(ptr+68,20)==bytes([len(self.trace)])*20,'header')
        return [round_,parent,version,fork,secs,ns,keys]

    def collect(self,m):
        require(self.r(m.regs[x.RSI]+8,8)==self.r(TOP+0x608,8),'collector slice')
        self.row['block'] = self.block(TOP+0x5f8)
        n = self.r(TOP+0x608,8)
        require(self.data(self.r(m.regs[x.RSI],8),40*n)==self.data(self.r(TOP+0x600,8),40*n) if n else True,'collector rows')
        self.mark('c')

    def apply(self,m):
        out,desc = m.regs[x.RDI],m.regs[x.RDX]
        require(self.block(self.r(desc+24,8))==self.row['block'],'apply descriptor')
        self.mark('A')
        self.height += 1
        self.put_data(out,words(0,8,0,self.height,int(self.pause))+bytes(40))

    def sleep(self,m):
        require(m.regs[x.RDI]==1 and m.regs[x.RSI]==0,'clock selector')
        secs,nanos = unpack('<2Q',self.data(m.regs[x.RDX],16))
        self.row['wait'] = [secs,nanos]
        self.mark('W')
        m.regs[x.RAX] = 0

    def state(self,m):
        self.mark('E')

    def response_hash(self,m):
        self.mark('H')
        self.put_data(m.regs[x.RDI],bytes([73])*32)

    def publish(self,m):
        src = m.regs[x.RDI]
        require(self.block(src)==self.row['block'],'replica')
        self.row['replica'] = [self.r(src+128,8),self.r(src+88,1)]
        self.mark('P')
        self.w(MSG,8,1)
        m.regs[x.RAX] = MSG

    def shuffle(self,m):
        dst,src = m.regs[x.RDI],m.regs[x.RSI]
        require(self.r(src+16,8)==0,'no replica subscribers')
        self.memory.copy(dst,src,24)

    def archive(self,m):
        require(m.regs[x.RSI]==self.height and self.block(m.regs[x.RDX])==self.row['block'],'archive')
        self.row['archive'] = self.r(m.regs[x.RDX]+88,1)
        self.mark('R')

    def timing(self,m):
        self.mark('T')

    def slow(self,m):
        require(m.regs[x.RDI]==SLOW+0x80 and self.block(m.regs[x.RSI])==self.row['block'],'slow')
        self.mark('S')

    def case(self,initial,inputs,height=0,responses=False,closed=False,head=30,pause=False):
        self.pause = pause
        self.memory.reset()
        self.initial,self.inputs,self.height = initial,inputs,height
        self.trace,self.bump = [],ALLOC
        self.date = 2024*8192+16+self.r(0x46be3b+24,1)
        self.put_data(TOP,bytes(0x780))
        self.put_data(TOP+48,words(RPC,initial))
        self.w(TOP+0x5f8,8,NIL)
        self.w(TOP+0x650,8,REPLICAS)
        self.w(TOP+0x6a0,8,TOP+0x300)
        self.w(TOP+0x6b8,1,int(responses))
        self.w(TOP+0x6c0,8,INBOX)
        self.put_data(TOP+0x6e0,words(SLOW,COUNT,0,0,5000,initial,1))
        self.put_data(SLOW+0x110,words(2))
        self.put_data(SLOW+0x1c0,words(int(closed)))
        self.w(COUNT+16,8,0)
        self.put_data(RPC,words(2,1,0,2,0,0,0,0,0,32,RING,head,0))
        self.put_data(REPLICAS,words(2,1,0,0,8,0,0))
        self.memory.statics[0x64f01d8] = 0
        try:
            self.run(ADAPTER,{x.RDI:TOP})
        except Rejected:
            pass
        total = sum('S' in row['trace'] for row in self.trace)
        require(self.r(COUNT+16,8)==total and self.r(SLOW+0x1c0,8)==2*total+int(closed),'send count')
        require(self.r(RPC+16,1)==self.r(REPLICAS+16,1)==0,'locks')
        return self.trace
