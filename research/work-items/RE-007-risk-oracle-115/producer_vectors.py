"""Interpret the collector and its width lookup from authenticated #115 bytes."""
from dataclasses import dataclass
import math
import hashlib
import sys
import struct
from vectors import (Run, ClampMachine, RAX, RSI, RDI, RDX, RCX, R8, MAX,
                     HEAP_BASE, load_image, to_bits, bits, liststr, need, opt, Panicked, HERE)

BUILD, WIDTH = 0x23795C0, 0x447FAC0
UPSTREAM = (BUILD, WIDTH, 0x1D65920, 0x35BD660, 0x45547E0, 0x4551D60,
            0x3C43150, 0x4556C50)
SIGNED = 1 << 63

@dataclass(frozen=True)
class Asset:
    mark: int = 100
    amount: int | None = 1
    isolated: int = 0
    ordinary: float | None = None
    special: float | None = None
    skip: bool = False

    def text(self):
        return (self.mark, opt(self.amount), self.isolated,
                '-' if self.ordinary is None else bits(self.ordinary),
                '-' if self.special is None else bits(self.special), int(self.skip))

@dataclass(frozen=True)
class Batch:
    name: str
    entries: tuple = (Asset(),)
    factor: float = 1.
    lev: int | None = 8
    dex: int = 0
    selector: bool = True
    short: bool = False
    bad_table: bool = False
    start: int = 0
    end: int | None = None
    table_id: int = 50
    @property
    def stop(self):
        return len(self.entries) if self.end is None else self.end

    def input(self,tree):
        return [self.name, 'tree' if tree else 'ring', bits(self.factor), opt(self.lev),
                self.dex, int(self.selector), int(self.short), int(self.bad_table),
                self.start, self.stop, liststr(a.text() for a in self.entries)]

def batches():
    yield Batch("empty", ())
    yield Batch("skip-all",(Asset(skip=True),Asset(skip=True)),bad_table=True,short=True)
    yield Batch("skip-first",(Asset(skip=True),Asset(amount=-77)))
    yield Batch("skip-last",(Asset(amount=-17),Asset(skip=True)),short=True)
    yield Batch("short",short=True)
    yield Batch("short-later",(Asset(),Asset()),short=True)
    yield Batch("lookup-before-mark",bad_table=True,short=True)
    yield Batch("missing-table",bad_table=True)
    yield Batch("missing-meta",(),end=1)
    yield Batch("missing-later",(Asset(),),end=2)
    yield Batch("key-mul",dex=MAX//10000+1)
    yield Batch("key-add",dex=MAX//10000,start=MAX%10000+1,end=MAX%10000+2)
    for i,amount in enumerate([None,0,1,-1,2,-2,SIGNED-1,-SIGNED]):
        for mark in [0,1,2,SIGNED-1,SIGNED,MAX]:
            a=Asset(mark,amount)
            yield Batch(f"product-{i}-{mark}",(a,Asset(),a))
    for lev in [None,0,1,4,5,6,7,50,255]:
        yield Batch(f"lev-{opt(lev)}",lev=lev)
    for key in range(50):
        yield Batch(f"builtin-{key}",bad_table=True,table_id=key)
    for mode in [0,1,2]:
        for gate in [False,True]:
            for ordinary,special in [(None,None),(.125,None),(None,.375),(.125,.375)]:
                yield Batch(f"width-{mode}-{int(gate)}-{opt(ordinary)}-{opt(special)}",
                            (Asset(isolated=mode,ordinary=ordinary,special=special),),
                            selector=gate)
    for i,v in enumerate([-.5,-0.,math.inf,-math.inf,math.nan,sys.float_info.max]):
        yield Batch(f"override-{i}",(Asset(ordinary=v),Asset(isolated=1,special=v)),
                    factor=1.5,bad_table=True)
    for factor in [1.,1.5]:
        yield Batch(f"grow-{factor}",(Asset(23,None),Asset(40,-3,1,.625,.35),
                    Asset(48,1,skip=True),Asset(2,-SIGNED),Asset(73,12,2),
                    Asset(22,8,0,.04),Asset(70,2,skip=True),Asset(0,417)),
                    dex=3,factor=factor)

class UpstreamMachine(ClampMachine):
    def step_vector(self,row,op):
        if row.va==WIDTH+0x393:
            need(self.read_code(row.va,4)==bytes.fromhex('f20f2ac8') and op=='cvtsi2sd','leverage source')
            raw=self.regs[RAX]&0xffffffff
            self.set_low(1,to_bits(float(raw - (1<<32) if raw>>31 else raw)))
            return
        return super().step_vector(row,op)

class Producer(Run):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.m=m=UpstreamMachine(image,patches)
        self.mem=m.memory
        m.memory.statics.update({k:v for k,v in self.rel.items() if 0x64df000<=k<0x64f0000})
        m.real=frozenset(UPSTREAM)
        m.slots.update({0x6355830:self.malloc,0x1680C10:self.missing,0x1680CBF:self.bounds,
                        0x1681DC0:self.mul,0x1681DA0:self.add,0x141E264:self.oom})
        m.calls[0x231e050] = self.reserve

    def malloc(self,m):
        need(m.regs[RDI]==128,"initial allocation")
        m.regs[RAX]=0 if self.fail else self.alloc(128)
        self.hooks['malloc']+=1

    def reserve(self,m):
        base,n,extra,align,size=[m.regs[v] for v in (RDI,RSI,RDX,RCX,R8)]
        cap,p=self.get(base,'QQ')
        need((n,extra,align,size)==(cap,1,8,32),"collector reserve")
        q=self.alloc(2*cap*size)
        self.mem.copy(q,p,n*size)
        self.put(base,'QQ',2*cap,q)
        self.hooks['reserve']+=1

    def stop(self,kind):
        self.hooks[kind]+=1
        raise Panicked(kind)

    def missing(self,m):
        path,line,col=self.image.location(m.regs[RDI],self.rel)
        need(path=="l1/src/perp_meta.rs","resolver panic path")
        need((line,col) in ((163,38),(247,72)),"resolver Location")
        self.stop('meta' if line==163 else 'table')

    def bounds(self,m):
        need(self.image.location(m.regs[RDX],self.rel)==
             ("l1/src/clearinghouse/oracle/oracle.rs",433,18),"bounds Location")
        need(m.regs[RDI]>=m.regs[RSI],"bounds arguments")
        self.stop('bounds')

    def key_error(self,m,kind):
        need(self.image.location(m.regs[RDI],self.rel)==
             ("l1/src/asset/pdi.rs",32,14),"key Location")
        self.stop(kind)

    def mul(self,m):
        self.key_error(m,'mul')

    def add(self,m):
        self.key_error(m,'add')

    def oom(self,m):
        need(self.fail and (m.regs[RDI],m.regs[RSI])==(8,128),"allocation error arguments")
        self.stop('oom')
    def collect(self,case,tree,fail=False):
        self.mem.reset()
        self.fail=fail
        self.next=HEAP_BASE+4096
        state,out,it,factor=[self.alloc(n) for n in [0x4e0,24,48,8]]
        n=len(case.entries)
        rows=self.alloc(96*n)
        assets=self.alloc(32*n)
        self.put(state,'QQQ',n,assets,n)
        self.put(state+0x50,'Q',case.dex)
        self.put(state+0x148,'QQQ',n,rows,n-int(case.short))
        self.put(factor,'d',case.factor)
        self.put(it,'QQQQQQ',state,case.start,case.stop,state+0x4c8,state,factor)
        skip,amount,ordinary,special=[],[],[],[]
        for i,a in enumerate(case.entries):
            key=struct.pack('<Q',(case.dex*10000+i)&MAX)
            self.put(rows+i*96+32,'Q',a.mark)
            self.put(assets+32*i+24,'IB',case.table_id,a.isolated)
            if a.skip:
                skip.append((key,b''))
            if a.amount is not None:
                amount.append((key,struct.pack('<q',a.amount)))
            if a.ordinary is not None:
                ordinary.append((key,struct.pack('<d',a.ordinary)))
            if a.special is not None:
                special.append((key,struct.pack('<d',a.special)))
        self.table(state+0xf0,amount,8,8,tree)
        self.table(state+0x318,ordinary,8,8,tree)
        self.table(state+0x338,special,8,8,tree)
        self.table(state+0x378,[],8,8,case.selector)
        self.table(state+0x4c0,skip,8,0,True)
        tiers=self.alloc(32)
        t=[] if case.lev is None else [(struct.pack('<Q',i),struct.pack('<24xB7x',lev))
                                      for i,lev in [(0,case.lev),(5000,17)]]
        if tree:
            # With u64 keys and larger 8-aligned values, Rust places the
            # value array before the parent pointer in this specialization.
            leaf=self.alloc(456) if t else 0
            self.put(tiers,'QQQQ',SIGNED,leaf,0,len(t))
            if leaf:
                self.put(leaf+450,'H',len(t))
                for i,(k,v) in enumerate(t):
                    self.mem.put_bytes(leaf+32*i,v)
                    self.mem.put_bytes(leaf+360+8*i,k)
        else:
            self.table(tiers,t,8,32)
        table=bytes(24)+self.mem.bytes_at(tiers,32)+bytes(8)
        if tree:
            leaf=self.alloc(760) if not case.bad_table else 0
            self.put(state+0x30,'QQQQ',SIGNED,leaf,0,int(bool(leaf)))
            if leaf:
                self.put(leaf+0x2f6,'H',1)
                self.put(leaf+0x2c8,'I',50)
                self.mem.put_bytes(leaf,table)
        else:
            params=[] if case.bad_table else [(struct.pack('<Q',50),table)]
            self.table(state+0x30,params,8,64)
        if case.table_id<50:
            # Interpret the actual resolver with the post-Once layout from
            # RE-007-risk-tier-115. The initial function pointer is replaced
            # by slot zero when the lazy initializer completes.
            base=0x64fb8f0
            need(self.rel[base]==0x38dfb50,'initializer address')
            self.mem.statics[0x64fd8f0]=0
            idx=case.table_id
            pointer=8
            if idx:
                pointer=self.alloc(40)
                self.put(pointer,'Q24xB7x',0,idx)
            for off,word in enumerate([int(bool(idx)),pointer,0,int(bool(idx))]):
                self.mem.statics[base+32*idx+8*off]=word
        before=self.mem.bytes_at(state,0x4e0)
        try:
            self.m.run(BUILD,{RDI:out,RSI:it})
        except Panicked as err:
            return [str(err),'-','-']
        need(before==self.mem.bytes_at(state,0x4e0),"read-only state")
        cap,p,count=self.get(out,'QQQ')
        need(count<=cap and count<=n,"collector length")
        results=[]
        for i in range(count):
            key,tag,v,band=self.get(p+32*i,'QQqQ')
            need(tag in (0,1),"collector option")
            results.append((key,v if tag else '-','%016x'%band))
        return ['ok',cap,liststr(results)]

def upstream(image,write):
    p=Producer(image)
    lines=['case form factor levy dex selector short bad_table start end rows status capacity output table_id'.replace(' ','\t')]
    for case in batches():
        out=p.collect(case,False)
        for tree in (False,True):
            if tree:
                need(p.collect(case,True)==out,case.name)
            lines.append('\t'.join(map(str,case.input(tree)+out+[case.table_id])))
    for tree in [False,True]:
        need(p.collect(Batch('allocation'),tree,True)[0]=='oom',"allocation failure")
    print(len(lines)-1,"producer cases and two OOM controls",dict(sorted(p.hooks.items())))
    for a in UPSTREAM:
        _,e=image.exact_fde(a)
        print(hex(a),hex(e),sum(a<=v<e for v in p.m.seen),"PCs")
    path=HERE/'producer.tsv'
    data=('\n'.join(lines)+'\n').encode()
    if write:
        path.write_bytes(data)
    need(data==path.read_bytes(),path.name)
    print(path.name,hashlib.sha256(data).hexdigest())

if __name__=='__main__':
    upstream(load_image(),'--write' in sys.argv)
