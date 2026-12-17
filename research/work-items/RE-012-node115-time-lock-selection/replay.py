"""Selected-path static data flow for the two alerter launches in node #115."""
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import bole_rate115 as x

LAUNCH, DIR, COLLECT, WORKER = 0x5a69e60,0x5a69c10,0x5961a30,0x5a35f50
PROVIDER, NUMBER, READ = 0x15623e0,0x1568570,0x1502320
CONFIG, TAG, ERROR, ARENA = [x.HEAP_BASE+i for i in (0,256,512,4096)]
BAD = 1<<63
BASE = b'/fixture/cham/hyperliquid_data/'
TARGETS = (BASE+b'visor_time_lock', BASE+b'publisher_visor_time_lock')
SWITCH = BASE+b'spawn_visor_time_lock_alerter'
REAL = {LAUNCH,DIR,COLLECT,PROVIDER,NUMBER,READ,
        0x50dad90,0x1500c10,0x5258670,0x525f900,0x150caf0,
        0x1532810,0x153c970,0x15331c0,0x1532490,0x5cab560,0x5c8e790,0x16815e0,
        0x15504d0,0x15506d0,0x14c6420,
        0x141e3a0,0x1680500,0x59dbfb0,0x5616320,0x15ebba0,0x1531e10,
        0x5aab090,0x167fa70,0x1689420,0x167e9d0,0x1686260}


def require(test,message):
    if not test:
        raise ValueError(message)


class Launch(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real = REAL
        for pc,code,a,b in [(0x52586fb,"480fa3fe",x.RSI,x.RDI),(0x525f93b,"4d0fa3c8",x.R8,x.R9)]:
            require(self.read_code(pc,4).hex()==code,"JSON whitespace")
            self.cache[pc] = x.Insn(pc,4,"bt_reg",a,b)
        require(self.read_code(0x1689495,14).hex()=="66420fc4045f0166420f7e4415e0","digit pairs")
        self.cache[0x1689495] = x.Insn(0x1689495,7,"insert_pair")
        self.cache[0x168949c] = x.Insn(0x168949c,7,"write_pairs")
        require(self.read_code(0x150cc8c,5).hex()=="440fbe57ff","reverse byte")
        self.cache[0x150cc8c] = x.Insn(0x150cc8c,5,"signed_byte")
        self.r,self.w = self.memory.read,self.memory.write
        self.raw,self.putraw = self.memory.bytes_at,self.memory.put_bytes
        self.relocated = {0x64e7420:LAUNCH,0x64b87f8:WORKER,0x64e1208:PROVIDER,
                          0x64e09d8:READ,0x64e0948:0x1500c10,0x64dfc30:0x479266,
                          0x64e0938:0x5cab560,0x64dfca8:0x16815e0,0x64e10b0:0x15504d0,
                          0x64df6e8:0x141e3a0,0x64df6f0:0x1680500,0x64df720:0x167fa70,
                          0x64e0a98:0x1689420,0x64dfa00:0x167e9d0,0x64ebfc0:0x5aab090,
                          0x64dfc28:0x1457050}
        rel = image.relative()
        self.calls = dict.fromkeys((0x1500b90,0x1502420,0x4ece1f0,0x4ece7b0,0x50dd4f0,0x50dd610,
                                    0x5259050,0x525a6a0,0x525a070,0x4effb80),self.error)
        self.calls[0x14cac50] = self.grow
        for slot,hook in {0x64df480:self.alloc,0x64df4a0:self.free,0x64e0950:self.is_file,
                          0x64e09c0:self.read,0x64e0928:self.is_dir,0x64e0940:self.mkdir,
                          0x64e09d0:self.directory,0x64e0b18:self.warn,0x64e1750:self.spawn,
                          0x63f3d68:self.append}.items():
            self.relocated[slot] = rel[slot]
            self.slots[rel[slot]] = hook
        require(all(rel[s]==a for s,a in self.relocated.items()),'RELA')
        self.memory.statics.update(self.relocated)
        require(rel[0x64e0918]==0x64f06c0,'static config')
        self.memory.statics[0x64e0918] = CONFIG
        self.memory.statics[0x64df508] = 0x64df508
        self.memory.statics[0x64df9f8] = 0x64df9f8
        self.slots.update({0x64df508:self.copy,0x64df9f8:self.bcmp,ERROR+8:self.drop})

    def args(self):
        return [self.regs[k] for k in (x.RDI,x.RSI,x.RDX,x.RCX)]

    def reserve(self,n):
        ptr = self.nextptr
        self.nextptr += (n+15)&~15
        require(n>0 and self.nextptr<x.HEAP_BASE+x.HEAP_SIZE,'allocation')
        return ptr

    def string(self,dst,data):
        p = self.reserve(len(data)) if data else 1
        if data:
            self.putraw(p,data)
        self.putraw(dst,pack('<QQQ',len(data),p,len(data)))

    def alloc(self,m):
        self.regs[x.RAX] = self.reserve(self.regs[x.RDI])

    def free(self,m):
        require(ARENA<=self.regs[x.RDI]<self.nextptr,'free')

    def copy(self,m):
        dst,src,n,_ = self.args()
        self.memory.copy(dst,src,n)
        self.regs[x.RAX] = dst

    def bcmp(self,m):
        a,b,n,_ = self.args()
        self.regs[x.RAX] = int(self.raw(a,n)!=self.raw(b,n))

    def grow(self,m):
        p,n,delta,size = self.args()
        require(self.r(p,8)==n and size==8 and delta==1,'number growth')
        dst = self.reserve(n*16)
        self.memory.copy(dst,self.r(p+8,8),n*8)
        self.putraw(p,pack('<QQ',n*2,dst))

    def append(self,m):
        buf,s,n,_ = self.args()
        count = self.r(buf+16,8)
        prefix = self.raw(self.r(buf+8,8),count) if count else b''
        self.string(buf,prefix+self.raw(s,n))
        self.regs[x.RAX] = 0

    def error(self,m):
        self.regs[x.RAX] = ERROR

    def drop(self,m):
        require(self.regs[x.RDI]==ERROR,'drop error')

    def is_file(self,m):
        p,n,_,_ = self.args()
        require(self.raw(p,n)==SWITCH,'switch path')
        self.regs[x.RAX] = int(self.contents[SWITCH] is not None)

    def is_dir(self,m):
        p,n,_,_ = self.args()
        self.which = TARGETS.index(self.raw(p,n))
        self.probes[self.which] += 1
        self.regs[x.RAX] = int(self.exists[self.which])

    def mkdir(self,m):
        d,p,n,_ = self.args()
        require(self.raw(p,n)==TARGETS[self.which] and self.r(d,4)==511 and self.r(d+4,1)==1,'mkdir')
        self.exists[self.which] = self.files[self.which]!='!'
        self.regs[x.RAX] = 0 if self.exists[self.which] else ERROR

    def read(self,m):
        dst,p,n,_ = self.args()
        text = self.contents[self.raw(p,n)]
        if text is None or text is False:
            self.putraw(dst,pack('<QQ',BAD,ERROR))
        else:
            self.string(dst,text)
        self.regs[x.RAX] = dst

    def directory(self,m):
        dst,p,n,_ = self.args()
        dirname = self.raw(p,n)
        require(dirname==TARGETS[self.which],'enumeration path')
        names = self.files[self.which]
        if names=='!':
            self.putraw(dst,pack('<QQ',1,ERROR))
        else:
            entries = set()
            for spec in names.split(','):
                if spec not in ('','-') and spec[0]!='d':
                    entries.add(dirname+b'/'+spec[1:].encode())
            if self.contents[dirname+b'/active'] is not None:
                entries.add(dirname+b'/active')
            require(len(entries)<=23,'listing extent')
            def node(values,parent=0,index=0):
                root = self.reserve(0x178 if len(values)>11 else 0x118)
                if len(values)>11:
                    mid = len(values)//2
                    self.w(root+0x118,8,node(values[:mid],root,0))
                    self.w(root+0x120,8,node(values[mid+1:],root,1))
                    values = [values[mid]]
                self.w(root,8,parent)
                self.w(root+0x110,2,index)
                self.w(root+0x112,2,len(values))
                for i,value in enumerate(values):
                    self.string(root+8+24*i,value)
                return root
            root = node(sorted(entries)) if entries else 0
            self.putraw(dst,pack('<QQQQ',0,root,int(len(entries)>11),len(entries)))
        self.regs[x.RAX] = dst

    def warn(self,m):
        _,fmt,args,loc = self.args()
        require(fmt==0x44bfcb and self.r(args+8,8)==0x582a220 and self.r(args+24,8)==0x582a0a0,'warning')
        target = self.r(self.r(self.r(args+16,8),8),1)
        require(target==self.which,'warning target')
        event,text = {0x64b8780:('D',0x43bee5),0x64b88c0:('L',0x433d23),0x64b88d8:('A',0x437f91)}[loc]
        require(self.r(self.r(args,8),8)==text,'warning body')
        self.trace.append(f'{event}{target}')

    def spawn(self,m):
        p,n,task,desc = self.args()
        require(desc==0x64b87e0 and self.r(task+16,1)==self.chain,'task')
        target = self.r(task+17,1)
        require(target==self.which and self.probes[target]==2,'target and directory checks')
        last,active = self.r(task,8),self.r(task+8,8)
        self.trace.append(f'{target}/{self.raw(p,n).decode()}/{self.indices[target]}/{last}/{active}')

    def step(self,row):
        if row.op=="bt_reg":
            self.cf = bool((self.regs[row.a]>>(self.regs[row.b]&63))&1)
            return row.next
        if row.op=="insert_pair":
            word = self.r(self.regs[x.RDI]+self.regs[x.R11]*2,2)
            self.xmm[0] = (self.xmm[0]&~0xffff0000)|(word<<16)
            return row.next
        if row.op=="write_pairs":
            self.w(self.regs[x.RBP]+self.regs[x.R10]-32,4,self.xmm[0])
            return row.next
        if row.op=="signed_byte":
            byte = self.r(self.regs[x.RDI]-1,1)
            self.regs[x.R10] = ((byte^128)-128)&0xffffffff
            return row.next
        if row.va==0x5a6a0ab:
            v = self.regs[x.RSP]+0x40
            p,n = self.r(v+8,8),self.r(v+16,8)
            self.indices[self.which] = [self.r(p+8*i,8) for i in range(n)]
        return super().step(row)

    def evaluate(self,row):
        self.memory.reset()
        self.nextptr = ARENA
        self.string(CONFIG+24,b'/fixture/cham')
        self.w(CONFIG+80,4,0)
        self.w(ERROR,8,ERROR+8)
        self.w(ERROR+8,8,ERROR+8)
        chain,tag,switch,left,a,right,b = row
        self.chain = int(chain)
        self.w(TAG,1,int(tag))
        self.files = [left,right]
        self.exists = [s not in ('-','!') for s in self.files]
        self.contents = {}
        for path,value in zip((SWITCH,*(t+b'/active' for t in TARGETS)),(switch,a,b)):
            raw = None if value=='-' else bytes.fromhex(value)
            if raw is not None:
                try:
                    raw.decode()
                except UnicodeError:
                    raw = False
            self.contents[path] = raw
        self.probes = [0,0]
        self.indices = [[],[]]
        self.trace = []
        self.run(LAUNCH,{x.RDI:self.chain,x.RSI:TAG})
        return ''.join(str(int(e)) for e in self.exists)+'\t'+'|'.join(self.trace)
