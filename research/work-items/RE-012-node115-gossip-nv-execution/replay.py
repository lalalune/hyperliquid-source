"""Interpret the node #115 NV execution worker on preallocated histories."""
from pathlib import Path
import sys
from struct import pack, unpack

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/'tools'))
import bole_rate115 as x
from byte_progress import require

BUILD, POLL, FORWARD = 0x5a81ed0, 0x5a820d0, 0x5a82670
JAILED, STAKES = 0x5acfd40,0x5ad0110
READ = (0x595c3a0,0x595e5c0)
REAL = {*READ,0x4dce7b0,0x4dce480,0x57f2b50,0x57f35c0,POLL,JAILED,STAKES,0x4dc3980,0x4dc6230,0x57f5db0,0x57fb600,0x57ef2d0,0x57eec30,
        0x580e4f0,0x580f210,0x4de4110,0x4de3f20}
TASK, ARC, RX, COUNTER, CTX, TLS, J, S, VJ, VS = (x.HEAP_BASE+i for i in
    (0,0x100,0x200,0x400,0x500,0x600,0x1000,0x2000,0x4000,0x5000))
MAX, NIL, MOVE, COPY = (1<<64)-1,1<<63,1<<32,(1<<32)+8
CAP = 80


def words(*args):
    return pack('<'+'Q'*len(args),*args)


def item(kind,round_,value):
    # Token handles represent nonempty immutable sets / maps. The nested map
    # and validator keys use different handles so a cross-copy cannot pass.
    if kind=='J':
        return words(round_,value,0,1)
    return words(round_,1,value,0,1,value+0x10000,0,1)


class Worker(x.Machine):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.real = REAL
        self.r,self.w = self.memory.read,self.memory.write
        self.raw,self.put_bytes = self.memory.bytes_at,self.memory.put_bytes
        self.memory.statics = im.relative().copy()
        self.memory.statics.update({0x64df508:COPY,0x64df568:MOVE})
        self.slots = {0x6355830:self.allocate,0x15d6ef0:self.submit,MOVE:self.copy,COPY:self.copy,0x5ce91b0:self.register,0x150b310:lambda m:None}
        self.calls = {0x5818c00:self.take,0x5a52040:self.drop_row,0x5a3a8d0:self.drop_rx,
                      0x521b4d0:self.clone_set,0x582e850:self.clone_map,
                      0x51dc470:self.drop_set,0x5b24e80:self.drop_stake}
        for pc in (0x5a81f0d,0x5a822d0,0x5a822fa,0x5a8235e,0x5a824da,0x595c435,0x595e652):
            require(self.read_code(pc,1)==b'\xf0','lock')
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('sub','dec','inc'),'atomic op')
            self.cache[pc] = x.Insn(pc,inner.size+1,'atomic',inner)
        for pc,code,op in [(0x5a821cd,'644c8b3c2500000000','tls'),
                           (0x5a823c1,'f00fb04b10','acquire'),(0x5a82408,'f0410fb00f','release')]:
            size = len(code)//2
            require(self.read_code(pc,size).hex()==code,op)
            self.cache[pc] = x.Insn(pc,size,op)
        # FS points to synthetic, initialized runtime TLS with cooperation disabled.
        for pc in (0x5a821d9,0x5a82211,0x5a82216,0x5a82232):
            require(self.read_code(pc,1)==b'\x64','fs')
            inner = x.decode(self.read_code,pc+1)
            require(inner.op in ('movzx','mov'),'thread-local')
            self.cache[pc] = x.Insn(pc,inner.size+1,'local',inner)

    def step(self,row):
        if row.op=='atomic':
            return super().step(row.a)
        if row.op=='tls':
            self.regs[x.R15] = TLS+0x1130
            return row.next
        if row.op=='local':
            saved = self.regs[x.RCX]
            require(saved==((-0x1130)&MAX),'tls base')
            self.regs[x.RCX] = TLS
            super().step(row.a)
            self.regs[x.RCX] = saved
            return row.next
        if row.op in ('acquire','release'):
            entering = row.op=='acquire'
            addr = self.regs[x.RBX]+16 if entering else self.regs[x.R15]
            expected,value = self.regs[x.RAX]&255,self.regs[x.RCX]&255
            require(addr==ARC+16 and self.r(addr,1)==expected==int(not entering)
                    and value==int(entering),'uncontended lock')
            self.w(addr,1,value)
            self.zf = True
            self.trace += '[' if entering else ']'
            return row.next
        if row.va in (JAILED,STAKES):
            kind = 'J' if row.va==JAILED else 'S'
            require(self.r(ARC+16,1)==1 and self.regs[x.RDI]==ARC+(64 if kind=='J' else 24),'guard')
            self.trace += kind
        if row.va==0x5a82400:
            self.trace += '='
        return super().step(row)

    def copy(self,m):
        dst,src,n = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n<=CAP*64 or n==0x2d80,'copy span')
        self.memory.copy(dst,src,n)
        m.regs[x.RAX] = dst

    def register(self,m):
        require(m.regs[x.RDI]==RX+0x100 and m.regs[x.RSI]==CTX+8,'receiver waker')
        self.trace += 'w'

    def take(self,m):
        dst,q,r = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(q==RX+0x1a0 and r==RX+0x80 and self.r(ARC+16,1)==0,'channel')
        if self.pause:
            self.pause -= 1
            self.w(dst,8,NIL+1)
            self.trace += 'p'
        elif not self.rows:
            self.w(dst,8,NIL)
            self.trace += 'e'
        else:
            jailed,stakes,round_ = self.rows.pop(0)
            self.put_bytes(VJ,b''.join(item('J',*a) for a in jailed))
            self.put_bytes(VS,b''.join(item('S',*a) for a in stakes))
            self.payload = words(len(jailed),VJ,len(jailed),len(stakes),VS,len(stakes))+bytes(96)+words(round_)+bytes(24)
            require(len(self.payload)==176,'input')
            self.put_bytes(dst,self.payload)
            self.trace += 'r'
        m.regs[x.RAX] = dst

    def clone_set(self,m):
        dst,key,level = (m.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(level==0 and 0<key<0x20000,'set')
        self.put_bytes(dst,words(key,level,1))
        self.clones.append(key)
        m.regs[x.RAX] = dst

    def clone_map(self,m):
        dst,src = m.regs[x.RDI],m.regs[x.RSI]
        require(self.r(src,8)==self.r(src+24,8)==1,'nested map')
        self.memory.copy(dst,src,32)
        self.clones.append(self.r(src+8,8))
        m.regs[x.RAX] = dst

    def drop_set(self,m):
        self.w(m.regs[x.RDI],8,0)

    def drop_stake(self,m):
        pass

    def drop_row(self,m):
        require(self.r(ARC+16,1)==0 and self.raw(m.regs[x.RDI],176)==self.payload,'row release')
        self.trace += 'd'
        self.snapshots.append(self.snapshot())

    def drop_rx(self,m):
        require(m.regs[x.RDI]==TASK and self.r(ARC+16,1)==0,'receiver release')
        self.trace += 'x'

    def read_history(self,kind,addr,store,stride):
        cap,ptr,head,n = unpack('<4Q',self.raw(addr,32))
        require(cap==CAP and ptr==store and head<cap and n<=cap,'ring')
        result = []
        for i in range(n):
            slot = ptr+((i+head)%cap)*stride
            k,v = self.r(slot,8),self.r(slot+(8 if kind=='J' else 16),8)
            require(self.raw(slot,stride)==item(kind,k,v),'row integrity')
            result.append([k,v])
        return result

    def snapshot(self):
        require(self.r(ARC+0x38,8)==5 and self.r(ARC+0x60,8)==3 and self.r(ARC+0x80,8)==7,'bases')
        return [self.read_history('J',ARC+64,J,32),self.read_history('S',ARC+24,S,64),self.r(ARC+0x78,8)]

    def case(self,init,rows,head=0,pause=0):
        self.memory.reset()
        self.trace,self.snapshots,self.clones = '',[],[]
        self.rows,self.pause = list(rows),pause
        self.put_bytes(TASK,words(RX,COUNTER,0,0,ARC)+bytes(56))
        self.put_bytes(ARC,words(2,1,0))
        self.put_bytes(CTX,words(CTX+8))
        self.put_bytes(TLS,bytes(72)+b'\x01')
        self.put_bytes(RX+0x1b8,words(0,2*len(rows)))
        self.w(COUNTER+16,8,len(rows))
        for kind,addr,ptr,stride,base,source in [('J',ARC+64,J,32,3,init[0]),('S',ARC+24,S,64,5,init[1])]:
            self.put_bytes(addr,words(CAP,ptr,head,len(source),base))
            for i,pair in enumerate(source):
                self.put_bytes(ptr+((head+i)%CAP)*stride,item(kind,*pair))
        self.put_bytes(ARC+0x78,words(init[2],7))
        for poll in range(2+pause//2):
            ret = self.run(POLL,{x.RDI:TASK,x.RSI:CTX})
            if not ret&255:
                break
            require(self.r(TASK+0x58,1)==3 and self.r(ARC+16,1)==0,'suspension')
            self.trace += '|'
        require(not ret&255 and self.r(TASK+0x58,1)==1 and self.r(ARC,8)==1,'completion')
        require(self.r(COUNTER+16,8)==self.r(RX+0x1c0,8)==0,'drained')
        return dict(trace=self.trace,steps=self.snapshots,end=self.snapshot(),clones=self.clones)


    def query(self,round_):
        out = CTX+32
        values = []
        for i,entry in enumerate(READ):
            ret = self.run(entry,{x.RDI:out,x.RSI:ARC+24,x.RDX:round_})
            tag,word = self.r(out,1),self.r(out+8,8)
            require(ret==out and tag in (0x28,0x2e),'lookup tag')
            if tag==0x28:
                require(word==round_,'missing round')
                break
            values.append(self.r(word+i*8,8))
        return [round_,values,self.r(ARC+0x80,8)]

    def allocate(self,m):
        size = m.regs[x.RDI]
        require(size in (96,0x2d80),'task size')
        m.regs[x.RAX] = x.HEAP_BASE+(0x9000 if size==96 else 0xa000)

    def submit(self,m):
        name,n,ptr,vt = (m.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX))
        require(n==31,'name length')
        entry = self.image.relative()[vt+24]
        if entry==POLL:
            require(self.raw(ptr,32)==self.raw(CTX,32) and self.r(ptr+32,8)==ARC,'apply capture')
            require(self.r(ptr+0x58,1)==0 and self.r(ARC,8)==2,'apply init')
        else:
            require(entry==FORWARD and self.r(ptr+0xf0,8)==ARC,'forward capture')
            require(self.r(ptr+0x118,8)==J and self.r(ptr+0x120,8)==S,'forward handles')
            require(self.r(ptr+0x1a4,1)==self.named and self.r(ptr+0x1a5,1)==0,'forward init')
        self.submissions.append([self.raw(name,n).decode() if name else None,hex(entry)])

    def launch(self,named):
        self.memory.reset()
        self.named,self.submissions = named,[]
        self.w(ARC,8,1)
        self.w(RX+0xf0,8,ARC)
        self.put_bytes(CTX,bytes(range(32)))
        self.run(BUILD,{x.RDI:RX,x.RSI:named,x.RDX:J,x.RCX:CTX,x.R8:S})
        return self.submissions


TREE = {0x51d9aa0,0x51d9e00,0x51ed5b0,0x51f2460,0x4c84c40,0x4c877b0,
        0x4d337f0,0x4d370d0,0x4d26fc0,0x4d18a00}


class Convert(Exception):
    """The provider is about to collect the remaining 31 keys into a ring."""


class Promote(Exception):
    """Initial ring to tree conversion at the next vacant entry."""


class Trees(Worker):
    def __init__(self,im):
        super().__init__(im)
        self.real = REAL|TREE

    def step(self,row):
        if row.va in (0x4dc3b16,0x4dc6364):
            require(row.target==(0x51545d0 if self.kind=='J' else 0x516aa80),'promotion')
            raise Promote()
        if row.va in (0x4de4249,0x4de4058):
            require(row.target==(0x5b841f0 if self.kind=='J' else 0x5ba10e0),'collection')
            raise Convert()
        if row.va in (0x51d9aa0,0x51d9e00):
            self.evictions += 1
        return super().step(row)

    def insert(self,kind,key):
        self.memory.reset()
        self.kind,self.trace,self.clones,self.evictions = kind,'',[],0
        entry,addr,edge,stride = (JAILED,ARC+64,0x170,24) if kind=='J' else (STAKES,ARC+24,0x2d0,56)
        root = x.HEAP_BASE+0x10000
        self.w(ARC+16,1,1)
        self.put_bytes(addr,words(NIL,root,1,32))
        def node(ptr,parent,idx,keys):
            self.w(ptr,8,parent)
            self.w(ptr+edge-8,2,idx)
            self.w(ptr+edge-6,2,len(keys))
            for i,k in enumerate(keys):
                self.w(ptr+8+8*i,8,k)
                self.put_bytes(ptr+96+stride*i,item(kind,k,k+1)[8:])
        node(root,0,0,[20,36,50])
        for i,(lo,hi) in enumerate([(0,20),(22,36),(38,50),(52,64)]):
            ptr = root+0x400*(i+1)
            self.w(root+edge+8*i,8,ptr)
            node(ptr,root,i,range(lo,hi,2))
        self.put_bytes(VJ,item(kind,key,900))
        try:
            self.run(entry,{x.RDI:addr,x.RSI:VJ,x.RDX:1})
        except Convert:
            pass
        else:
            raise ValueError('missing tree conversion')
        def entries(ptr):
            for i in range(self.r(ptr+edge-6,2)):
                k = self.r(ptr+8+8*i,8)
                value = self.raw(ptr+96+stride*i,stride)
                token = int.from_bytes(value[:8] if kind=='J' else value[8:16],'little')
                require(value==item(kind,k,token)[8:],'tree row')
                yield [k,token]
        keys = []
        for i,separator in enumerate([*entries(root),None]):
            child = self.r(root+edge+i*8,8)
            keys.extend(entries(child))
            if separator:
                keys.append(separator)
        return self.clones,self.evictions,keys

