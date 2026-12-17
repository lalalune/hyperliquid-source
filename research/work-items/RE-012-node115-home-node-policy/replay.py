"""Evaluate the #115 launch, signer and periodic check paths on synthetic state."""
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/'tools'))
import bole_rate115 as x

START, POLL, GATE = 0x5a6cfb0, 0x5a6d200, 0x4faca70
CHAIN, MAIN, DISABLED = 0x46f3fc0, 0x3ced0f0, 0x3c3f5a0
WRITER = x.HEAP_BASE+0x1400
SETS = {0x64fdb30:0x46e83c0, 0x64fdb50:0x46e7ff0, 0x64fdb70:0x46e87c0}
REAL = {0x3d08df0,0x4f32560,0x1680500,0x167fa70,0x167e9d0,0x1686260,0x1686ad0,0x16885f0,
        0x5616320,0x15b0bf0,0x15b8aa0,0x4301af0,0x150d0c0,0x5bb78a0,0x5bb77d0,0x5bb7fe0,0x5bb92e0,
        START,POLL,GATE,CHAIN,MAIN,DISABLED,*SETS.values(),0x37090e0,0x34bd400,
        0x4f16fb0,0x4fc3dc0,0x451d7f0,0x3dbb170,0x37c5980,0x4554cb0,0x436ebb0,
        0x3595c90,0x4f28340,0x4fc8640,0x5138730,0x5a2f550,0x5a2f760}
OWNER,REQUEST,STATE,ARENA,CONTEXT,TIMER = [x.HEAP_BASE+i for i in (0,0x1000,0x2000,0x4000,0x1100,0x1200)]
# Skip timing/lock accounting and destruction of the temporary membership set.
SKIP = {0x4fc3df5:0x4fc3ec7,0x4fc4178:0x4fc4350,0x4fc867e:0x4fc8739,0x4fc875d:0x4fc8a98}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


class Diagnostic(Exception):
    pass


class Home(x.Machine):
    def __init__(self, im, patches=None):
        super().__init__(im, patches)
        self.real = REAL
        self.r, self.w = self.memory.read, self.memory.write
        self.raw, self.putraw = self.memory.bytes_at, self.memory.put_bytes
        for pc,skip in SKIP.items():
            self.cache[pc] = x.Insn(pc,0,'jmp',target=skip)
        for pc,code,op in [(0x5a6d03c,'f049ff0e','dec_owner'),(0x5a2f9af,'f048ff08','dec_timer'),
                           (0x4facadf,'4d0fbedb','sx')]:
            require(self.read_code(pc,4).hex()==code,op)
            self.cache[pc] = x.Insn(pc,4,op)
        require(self.read_code(0x4fc4028,6).hex()=="660f13442448","movlpd")
        self.cache[0x4fc4028] = x.Insn(0x4fc4028,6,"movsd",("m",x.RSP,None,1,0x48,None),("x",0),8)
        require(self.read_code(0x4facb81,6).hex()=="660fd6442450","movq")
        self.cache[0x4facb81] = x.Insn(0x4facb81,6,"movq",("m",x.RSP,None,1,0x50,None),("x",0),8)
        self.calls = {0x5a4bab0:self.drop_request,
                      0x15d6730:self.spawn,0x5a52490:self.release}
        rel = im.relative()
        self.relocated = {**SETS,0x64e5be8:CHAIN,0x64e4f48:DISABLED,0x64b8ae0:POLL,
                          0x64ea6c8:0x4301af0,0x64e14e8:0x15b0bf0,0x649f968:0x91995c,
                          0x64df6f0:0x1680500,0x64e1068:0x16885f0,0x64df720:0x167fa70,0x64dfa00:0x167e9d0,
                          0x64e0ac0:0x1686ad0,0x64ec1a8:0x5bb7fe0,0x64e0b78:0x5bb78a0,0x64e0ae0:0x150d0c0,
                          0x64e13a0:0x5cf2150,0x64e0858:0x5cf2d30}
        for slot,hook in {0x64df480:self.alloc,0x64df4a0:self.free,
                          0x64df770:self.missing,0x64df6b8:self.diagnostic,
                          0x64e13a0:self.arm,0x64e0858:self.timer}.items():
            self.relocated[slot] = rel[slot]
            self.slots[rel[slot]] = hook
        require(all(rel[s]==a for s,a in self.relocated.items()),'relocations')
        self.memory.statics.update(self.relocated)
        for slot,hook in [(0x64dfb50,self.compare),(0x64df508,self.copy),(0x64df568,self.copy)]:
            self.memory.statics[slot] = slot
            self.slots[slot] = hook
        self.memory.statics[0x64f03d8] = 0
        self.slots.update({WRITER+1:self.write,WRITER+2:self.character})
        self.nextptr = ARENA
        self.keys = {}
        # Materialize the three ready lazy values via their initializer bodies.
        for slot,entry in SETS.items():
            self.run(entry,{x.RDI:REQUEST})
            root = self.r(REQUEST,8)
            require((self.r(REQUEST+8,8),self.r(REQUEST+16,8),self.r(root+0xe6,2))==(0,4,4),'key set')
            self.keys[slot] = [self.raw(root+8+20*i,20) for i in range(4)]
            self.memory.statics.update({slot:root,slot+8:4<<64,slot+24:0})
        self.ready = bytes(self.memory.heap[:self.nextptr-x.HEAP_BASE])

    def args(self):
        return [self.regs[k] for k in (x.RDI,x.RSI,x.RDX,x.RCX)]

    def step(self,row):
        if row.op=='sx':
            n = self.regs[x.R11]&255
            self.regs[x.R11] = ((n^128)-128)&x.MASK[8]
            return row.next
        if row.op in ('dec_owner','dec_timer'):
            p = self.regs[x.R14 if row.op=='dec_owner' else x.RAX]
            require(self.r(p,8)==2,'retained handle')
            self.w(p,8,1)
            self.zf = False
            return row.next
        if row.va in (0x4fc3dc0,0x4fc8640):
            closure = self.regs[x.RDI]
            main = row.va==0x4fc3dc0
            op = self.r(closure+(16 if main else 24),8)
            require(self.r(closure,8)==OWNER+16 and self.raw(self.r(op+8,8),self.r(op+16,8))==
                    (b'is_main_signer' if main else b'node_disabler'),'operation')
            self.reads += 1
        if row.va in (MAIN,DISABLED):
            self.lookups.append(self.raw(self.regs[x.RDX],20))
        return super().step(row)

    def reserve(self,n):
        ptr = self.nextptr
        self.nextptr += (n+15)&~15
        require(self.nextptr<=x.HEAP_BASE+x.HEAP_SIZE,'arena')
        return ptr

    def alloc(self,m):
        self.regs[x.RAX] = self.reserve(self.regs[x.RDI])

    def free(self,m):
        require(ARENA<=self.regs[x.RDI]<self.nextptr,'free')

    def compare(self,m):
        a,b,n,_ = self.args()
        require(n==20,'key size')
        lhs,rhs = self.raw(a,n),self.raw(b,n)
        self.regs[x.RAX] = ((lhs>rhs)-(lhs<rhs))&x.MASK[8]

    def copy(self,m):
        d,s,n,_ = self.args()
        self.memory.copy(d,s,n)
        self.regs[x.RAX] = d

    def drop_request(self,m):
        require(self.regs[x.RDI]==REQUEST and self.r(OWNER,8)==1,'main release')

    def spawn(self,m):
        name,n,flag,p = self.args()
        require(self.raw(name,n)==b'node_disabler' and flag==1 and self.regs[x.R8]==0x64b8ac8,'launch')
        require(self.raw(REQUEST,120)==self.raw(p,120) and self.r(p+120,8)==OWNER,'capture')
        require(self.r(p+0x11c,1)==0,'initial state')
        self.task = p

    def missing(self,m):
        name,n,loc,_ = self.args()
        require(loc==0x64b8ab0,'home IP location')
        raise Diagnostic(self.raw(name,n).decode())


    def write(self,m):
        ptr,p,n,_ = self.args()
        require(ptr==WRITER and n<=96,'writer')
        self.rendered.extend(self.raw(p,n))
        self.regs[x.RAX] = 0

    def character(self,m):
        require(self.regs[x.RDI]==WRITER,'char writer')
        self.rendered.append(self.regs[x.RSI])
        self.regs[x.RAX] = 0

    def diagnostic(self,m):
        fmt,args,loc,_ = self.args()
        if loc==0x6493830:
            require(args==27,'Local diagnostic')
        else:
            require(fmt==0x432e72 and self.r(args,8)==0x649f968 and self.r(args+8,8)==0x5616320,'label')
            data,display = self.r(args+16,8),self.r(args+24,8)
            require((loc,display) in ((0x649f978,0x15b0bf0),(0x649f990,0x4301af0)),'display location')
            # Preserve the arguments outside the synthetic stack before
            # evaluating the formatter separately with an infallible writer.
            self.putraw(WRITER+128,self.raw(data,4 if loc==0x649f978 else 20))
            self.putraw(WRITER+64,self.raw(args,16)+pack('<QQ',WRITER+128,display))
            args = WRITER+64
        self.putraw(WRITER+24,pack('<QQ',WRITER+1,WRITER+2))
        self.rendered = bytearray()
        code = self.run(0x1680500,{x.RDI:WRITER,x.RSI:WRITER,x.RDX:fmt,x.RCX:args})
        require(code&255==0,'format result')
        raise Diagnostic(self.rendered.decode())
    def arm(self,m):
        dst,s,ns,loc = self.args()
        require((s,ns,loc)==(10,0,0x64b81a8),'sleep duration')
        self.putraw(dst,pack('<QQ',0,TIMER)+bytes(96))
        self.w(TIMER,8,2)
        self.events += 's'

    def timer(self,m):
        p,cx,_,_ = self.args()
        require(p==self.task+0x98 and cx==CONTEXT,'poll context')
        event,self.script = self.script[0],self.script[1:]
        self.events += event
        if event=='u':
            self.tree(STATE+0x1c20,[self.raw(self.task+0x118,4)],4)
        self.regs[x.RAX] = int(event=='p')

    def release(self,m):
        require(self.regs[x.RDI]==self.task+0xa8 and self.r(TIMER,8)==1,'timer release')

    def tree(self,header,items,width):
        # Native B-tree node shapes. A one-key root for 12..23 rows.
        count,edges = {4:(0x36,0x38),20:(0xe6,0xe8),88:(0x4ae,0x4b0)}[width]
        def node(rows,parent=0,index=0):
            inner = len(rows)>11
            n = self.reserve(edges+(96 if inner else 0))
            self.w(n,8,parent)
            self.w(n+count-2,2,index)
            if inner:
                mid = len(rows)//2
                self.w(n+edges,8,node(rows[:mid],n,0))
                self.w(n+edges+8,8,node(rows[mid+1:],n,1))
                rows = [rows[mid]]
            self.w(n+count,2,len(rows))
            for i,row in enumerate(rows):
                if width==88:
                    self.putraw(n+0x3d0+20*i,row[:20])
                    self.putraw(n+8+88*i+0x3c,row[20:])
                else:
                    self.putraw(n+8+width*i,row)
            return n
        require(len(items)<=23,'tree size')
        root = node(sorted(items)) if items else 0
        self.putraw(header,pack('<QQQ',root,int(len(items)>11),len(items)))

    def evaluate(self,fields):
        chain,tag,identity,word,storage,rows,disabled,ips,self.script = fields
        self.memory.reset()
        self.putraw(x.HEAP_BASE,self.ready)
        self.nextptr = x.HEAP_BASE+len(self.ready)
        self.lookups = []
        self.events = ''
        self.reads = 0
        self.task = None
        self.w(OWNER,8,2)
        self.w(OWNER+0x160,1,0)  # untraced
        self.w(OWNER+0x138,4,10**9)
        self.w(OWNER+0xb10,8,STATE)
        self.w(STATE+0x170a,1,int(chain))
        self.putraw(REQUEST,bytes([int(tag)])+bytes.fromhex(identity)+bytes(range(99)))
        self.tree(STATE+0x1c20,[IPv4Address(a).packed for a in ips.split(',') if a],4)
        self.tree(STATE+0x1c08,[bytes.fromhex(k) for k in disabled.split(',') if k],20)
        table = sorted(bytes.fromhex(r) for r in rows.split(',') if r)
        at = STATE+0x19c8
        if storage=='T':
            self.w(at,8,1<<63)
            self.tree(at+8,table,88)
        else:
            cap,head = len(table)+2,int(storage)
            require(0<=head<cap,'ring head')
            ptr = self.reserve(cap*112)
            self.putraw(at,pack('<QQQQ',cap,ptr,head,len(table)))
            for i,row in enumerate(table):
                n = ptr+(head+i)%cap*112
                self.putraw(n,row[:20])
                self.putraw(n+24+0x3c,row[20:])
        try:
            self.run(START,{x.RDI:REQUEST,x.RSI:OWNER,x.RDX:int(word,16)})
            result = 'skip'
            if self.task is not None:
                while self.script:
                    value = self.run(POLL,{x.RDI:self.task,x.RSI:CONTEXT})
                    require(value&255==1 and self.r(self.task+0x11c,1)==3,'resume state')
                result = 'pending'
        except Diagnostic as d:
            result = str(d)
        return f'{self.reads}\t{self.events}\t{result}'
