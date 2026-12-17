"""Observe the #115 execution publisher at its two handoffs, with synthetic storage."""
from pathlib import Path
import sys, struct

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[2]/'tools'))
import staking_listed_set115 as x

(CTX,REF,STATE,Q,CNT,SEG,RANK,OLD,OUT,J,S,LEAVES,CONFIG) = (
    x.HEAP_BASE+i for i in (0,0x800,0x1000,0x6000,0x6200,0x6400,0x8000,0x8100,
                            0x8200,0x10000,0x16000,0x20000,0x40000))
SEND,PROJECT,SWAP,DROP,POP = 0x4dfe6d0,0x4dff980,0x4f22400,0x5a52040,0x5818c00
NIL = 1<<63


def words(*args):
    return struct.pack('<'+'Q'*len(args),*args)


class Sent(Exception):
    pass


class Publisher(x.SetRun):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        self.r,self.w = self.memory.read,self.memory.write
        self.raw,self.put = self.memory.bytes_at,self.memory.put_bytes
        m = self.machine
        self.step1,m.step = m.step,self.step
        for pc,hook in [(0x5c84210,self.elapsed),(DROP,self.drop),(0x5c842e0,self.start_clock)]:
            m.real.skip.add(pc)
            m.calls[pc] = hook
        m.real.skip.add(PROJECT)
        m.slots[PROJECT] = self.project
        m.real.skip.add(0x635a7a0)
        m.slots[0x635a7a0] = self.resize
        pc = 0x581aec3
        assert m.read_code(pc,6)==bytes.fromhex('f0480fc15f08')
        m.cache[pc] = x.Insn(pc,6,'reserve')
        for pc in (0x4fbc5c7,0x4fbc670,0x4fbc913,0x4fbc98c):
            assert m.read_code(pc,4).hex()=="f00fb00b"
            m.cache[pc] = x.Insn(pc,4,"cmpxchg",("m",x.RBX,None,1,0,False),("r",x.RCX),1)

    def step(self,row):
        self.last = row.va
        if row.va==0x4dff75d:
            raise Sent
        if row.va==SWAP:
            self.swap(m=self.machine)
        if row.va==0x5ab1c84:
            assert self.machine.regs[x.RAX]==OLD
            assert self.r(RANK+16,1)==0 and self.r(RANK+24,8)==self.new
        if row.op=='reserve':
            m = self.machine
            assert m.regs[x.RDI]==Q+0x80
            old = self.r(Q+0x88,8)
            self.w(Q+0x88,8,m.add_sub(old,m.regs[x.RBX],0,8,False))
            m.regs[x.RBX] = old
            return row.next
        return self.step1(row)

    def resize(self,m):
        old,size = m.regs[x.RDI],m.regs[x.RSI]
        n = next(e[1] for e in self.log if e[0]=='malloc' and e[2]==self.ids[old])
        assert 0<n<size
        m.regs[x.RDI] = size
        self.h_malloc(m)
        self.put(m.regs[x.RAX],self.raw(old,n))

    def start_clock(self,m):
        m.regs[x.RAX],m.regs[x.RDX],m.keep_rdx = 1,0,True

    def elapsed(self,m):
        self.put(m.regs[x.RDI],words(1,0,0))

    def project(self,m):
        assert m.regs[x.RSI]==self.flag and m.regs[x.RCX]==STATE+0x18f8
        p = m.regs[x.RDX]
        token = self.r(p,8)
        self.projected.append(token)
        self.put(m.regs[x.RDI],words(1,token,0,1,token+0x10000,0,1))

    def saved(self):
        return [self.r(CTX+i,8) for i in (0x2d0,0x2d8)]

    def swap(self,m):
        assert m.regs[x.RDI]==RANK+32 and m.regs[x.RCX]==0x649cd28
        assert self.r(CNT+16,8)==0 and self.schedule is None
        args = m.regs[x.RSI]
        assert self.r(args,8)==RANK+16
        new = self.r(args+8,8)
        assert self.raw(new,16)==words(1,1)
        a,n = self.r(new+24,8),self.r(new+32,8)
        order = [self.r(a+5*i+1,4) if self.r(a+5*i,1)==1 else None for i in range(n)]
        self.schedule = [self.saved(),order,self.r(new+40,8)]
        self.new = new

    def message(self,a):
        assert self.schedule is not None and self.r(CNT+16,8)==1
        assert self.r(a+48,8)==NIL+1
        jailed,stakes = [],[]
        p = self.r(a+8,8)
        for i in range(self.r(a+16,8)):
            b = p+i*32
            leaf,n = self.r(b+8,8),self.r(b+24,8)
            assert n<=11
            if n:
                assert leaf>=x.HEAP_BASE+0x60000
                assert self.r(b+16,8)==0 and self.r(leaf+0xe6,2)==n
            keys = [self.raw(leaf+8+20*j,20).hex() for j in range(n)]
            jailed.append([self.r(b,8),keys])
        p = self.r(a+32,8)
        for i in range(self.r(a+40,8)):
            b = p+i*64
            token = self.r(b+16,8)
            assert self.raw(b+8,56)==words(1,token,0,1,token+0x10000,0,1)
            stakes.append([self.r(b,8),token])
        assert self.projected==[v for _,v in stakes]
        return [jailed,stakes,self.r(a+144,8)]

    def drop(self,m):
        assert self.failed is None
        self.failed = self.message(m.regs[x.RDI])

    def row(self,jail,i,entry):
        k,v = entry
        if not jail:
            return words(k,v or 0,2,3,4,5,0 if v is None else 19,0,0,0)
        if not v:
            return words(k,0,0,0)
        leaf = LEAVES+256*i
        assert 0<len(v)<=11 and v==sorted(set(v))
        self.put(leaf,words(0)+b''.join(bytes.fromhex(t) for t in v))
        self.w(leaf+0xe6,2,len(v))
        return words(k,leaf,0,len(v))

    def history(self,jail,entries,layout,initial=False):
        addr,base,stride = (STATE+0x1a48,J,32) if jail else (STATE+0x1940,S,80)
        rows = [self.row(jail,i,entry) for i,entry in enumerate(entries)]
        if initial:
            addr = INIT+(40 if jail else 0)
            if not jail:
                stride = 64
                rows = [row[:64] for row in rows]
        n = len(rows)
        if layout is not None:
            cap,head = layout
            assert n<=cap and (not n or head<cap*2)
            self.put(addr,words(cap,base,head,n))
            self.put(base,b'\x7f'*stride*cap)
            for i,row in enumerate(rows):
                self.put(base+stride*((head+i)%cap),row)
            return
        assert n<=23 and entries==sorted(entries)
        def node(p,items,parent=0,index=0):
            end = 8+stride*11
            self.put(p,words(parent))
            self.w(p+end,2,index)
            self.w(p+end+2,2,len(items))
            for i,row in enumerate(items):
                self.put(p+8+8*i,row[:8])
                self.put(p+96+(stride-8)*i,row[8:])
            return p+end+8
        if n<=11:
            node(base,rows)
        else:
            mid = n//2
            child = node(base,rows[mid:mid+1])
            self.put(child,words(base+1024,base+2048))
            node(base+1024,rows[:mid],base)
            node(base+2048,rows[mid+1:],base,1)
        self.put(addr,words(NIL,base if n else 0,int(n>11),n))

    def start(self,cutoffs):
        self.reset()
        self.top = x.HEAP_BASE+0x60000
        self.put(REF,words(STATE))
        self.put(STATE,bytes(0x4500))
        self.put(STATE+0x19c8,words(4,8,0,0))
        self.w(CTX+0x260,1,1)
        self.put(CTX+0x2a0,words(Q,CNT))
        self.put(CTX+0x2c8,words(RANK,*cutoffs))

    def publish(self,inputs):
        jailed,stakes,execution,order,interval,closed,jl,sl,self.flag = inputs
        self.history(True,jailed,jl)
        self.history(False,stakes,sl)
        self.w(STATE+0x30,8,execution)
        self.w(STATE+0x170a,1,self.flag)
        n = len(order or [])
        self.put(STATE+0x4450,words(NIL if order is None else n,CONFIG,n,interval))
        for i,ip in enumerate(order or []):
            self.put(CONFIG+i*80,b'\x7f'*80)
            slot = CONFIG+i*80+69
            self.w(slot,1,int(ip is not None))
            if ip is not None:
                self.w(slot+1,4,ip)
        self.put(Q,words(2,1)+bytes(0x1f0))
        self.put(Q+0x80,words(SEG,0))
        self.put(Q+0x1a0,words(SEG,SEG,0,0,int(closed),1))
        self.put(SEG+0x1600,bytes(32))
        self.put(CNT,words(2,1,0))
        self.put(RANK,words(1,1,0,OLD)+bytes(0x30))
        self.w(RANK+16+0x2d8,1,0)
        self.put(OLD,words(2,1))
        self.schedule,self.failed,self.projected = None,None,[]
        m = self.machine
        try:
            m.run(SEND,{x.RDI:CTX,x.RSI:REF})
        except Sent:
            pass
        else:
            raise AssertionError('send end')
        assert self.r(OLD,8)==1 and self.saved()==self.schedule[0]
        self.read_schedule(RANK,self.new)
        permit,count = self.r(Q+0x1c0,8),self.r(CNT+16,8)
        m.run(POP,{x.RDI:OUT,x.RSI:Q+0x1a0,x.RDX:Q+0x80})
        if self.failed is None:
            assert (permit,count)==(2,1) and self.r(Q+0x1b0,8)==1
            out = self.message(OUT)
        else:
            assert permit==1 and self.r(OUT,8)==NIL+1
            out = self.failed
        return [self.schedule,out,permit,count]

    def read_schedule(self,cell,new):
        m = self.machine
        m.run(0x4f24140,{x.RDI:cell+32,x.RSI:cell+16,x.RCX:0,x.R8:0x64b8648})
        assert m.regs[x.RAX]==new and self.r(new,8)==2 and self.r(cell+16,1)==0


INIT,RESULT = x.HEAP_BASE+0x9000,x.HEAP_BASE+0xa000
FRAME = x.STACK_TOP-0x3000


class Startup(Publisher):
    def __init__(self,im,patches=None):
        super().__init__(im,patches)
        m = self.machine
        for slot,hook in [(0x64df590,self.aligned),(0x64e1020,self.timer)]:
            dest = self.memory.statics[slot]
            m.real.skip.add(dest)
            m.slots[dest] = hook
        for pc,hook in [(0x2502780,self.cell),(0x2cbfd10,self.initial)]:
            m.real.skip.add(pc)
            m.calls[pc] = hook

    def aligned(self,m):
        assert m.regs[x.RDI]==512 and m.regs[x.RSI]==7
        self.top = (self.top+127)&-128
        self.h_malloc(m)

    def timer(self,m):
        self.put(m.regs[x.RDI],bytes(0x260))

    def initial(self,m):
        assert m.regs[x.RSI]==FRAME+0xe70
        self.put(m.regs[x.RDI],self.raw(INIT,144))

    def cell(self,m):
        assert m.regs[x.RCX]==0x12
        self.original = m.regs[x.RSI]
        self.put(m.regs[x.RDI],words(0,self.original)+bytes(0x2d0))

    def step(self,row):
        m = self.machine
        if row.va==0x2cc187c:
            m.regs[x.RSP] = FRAME
        if row.va==0x2cc24b2:
            # Exclude setup of the forwarding task. Rejoin at the copy.
            return 0x2cc2864
        if row.va==0x2cc2988:
            raise Sent
        return super().step(row)

    def seed(self,j,s,jl,sl,order,interval):
        self.start([MAX,MAX])
        self.put(INIT,words(*([MAX]*18)))
        self.history(True,[(k,[]) for k in j],jl,True)
        self.history(False,[(k,7) for k in s],sl,True)
        n = len(order or [])
        self.put(STATE+0x38e0,words(NIL if order is None else n,CONFIG,n,interval))
        for i,ip in enumerate(order or []):
            slot = CONFIG+i*80+69
            self.w(slot,1,int(ip is not None))
            if ip is not None:
                self.w(slot+1,4,ip)
        self.put(FRAME,words(STATE))
        self.put(FRAME+0x98,words(RESULT))
        self.w(STATE+24,8,NIL)
        m = self.machine
        try:
            m.run(0x2cc187c,{x.R15:STATE})
        except Sent:
            pass
        else:
            raise AssertionError('unexpected path')
        assert self.r(RESULT+0x260,1)==1
        q,cnt = self.r(RESULT+0x2a0,8),self.r(RESULT+0x2a8,8)
        assert self.raw(FRAME+0x1620,16)==words(q,cnt)
        assert self.raw(q+0x1c0,16)==words(0,1)
        assert self.r(q+128,8)==self.r(q+0x1a0,8) and self.r(cnt+16,8)==0
        cell = self.r(RESULT+0x2c8,8)
        assert cell==self.r(RESULT+0x3b0,8) and self.r(cell,8)==2
        self.read_schedule(cell,self.original)
        assert self.r(self.original+32,8)==n and self.r(self.original+40,8)==interval
        p = self.r(self.original+24,8)
        slots = [self.r(p+i*5+1,4) if self.r(p+i*5,1)==1 else None for i in range(n)]
        return [[self.r(RESULT+0x2d0,8),self.r(RESULT+0x2d8,8)],slots,interval]


MAX = (1<<64)-1
