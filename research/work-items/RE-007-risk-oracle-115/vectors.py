"""RE-007 #3916 offline interpretation, including L1Map, round and chrono."""
from dataclasses import dataclass, replace
from pathlib import Path
from collections import Counter
import hashlib
import math
import struct
import sys
sys.path.insert(0,"tools")
from x86_115 import (HEAP_BASE, Machine, Panicked, Halt, load_image, to_bits,
                     RAX, RDI, RSI, RDX, RCX, R8, R9, SHA256)
HERE = Path(__file__).resolve().parent
START, END = 0x38BA5D0, 0x38BB164
LIVE = (START, 0x3905A40, 0x45547E0, 0x63EFE40, 0x3CC68E0, 0x3CE7650,
        0x3CC83C0, 0x3F15C10, 0x162A290, 0x45511C0, 0x455BFA0, 0x35BDE50,
        0x4548AA0, 0x457B890)
DAY = 0xf6401a  # 1970-01-01
INITIAL, BEFORE = (DAY, 10, 0), (DAY, 12, 345)
CUTOFF = 10_000_000_000_000
MAX = (1 << 64) - 1

def need(cond, text):
    if not cond:
        raise ValueError(text)

def opt(n):
    return '-' if n is None else str(n)

def bits(v):
    return '%016x' % to_bits(v)

def liststr(values):
    return ';'.join(','.join(map(str, row)) for row in values) or '-'

@dataclass(frozen=True)
class Row:
    key: int = 0
    mark: int = 155
    external: int = 100
    margin: float = .1
    value: int | None = None
    cap: int | None = None
    excluded: bool = False
    enable: int | None = None  # 0/1/sentinel 2, missing entry if None
    limit: float | None = 10.
    decimals: int = 6

    def text(self):
        return (self.key, self.mark, self.external, bits(self.margin), opt(self.value),
                opt(self.cap), int(self.excluded), opt(self.enable),
                '-' if self.limit is None else bits(self.limit), self.decimals)

@dataclass(frozen=True)
class Case:
    name: str
    rows: tuple = (Row(),)
    mode: int = 0
    default: bool = True
    now: tuple = (DAY, 21, 1)
    absent: bool = False
    short: bool = False
    wrong_dex: bool = False
    grow: bool = False
    no_first: bool = False
    poison: int = 0xA5A5A5A5A5A5A5A5

    @property
    def length(self):
        if self.absent or not self.rows:
            return 0
        return 1 + max(r.key % 10000 for r in self.rows)

    @property
    def dex(self):
        return (self.rows[0].key // 10000 if self.rows else 0) ^ self.wrong_dex

    def input(self, tree):
        return [self.name, 'tree' if tree else 'ring', self.mode, int(self.default),
                *self.now, self.length, self.dex, 0 if self.short else self.length,
                int(self.grow), int(self.no_first), self.poison,
                liststr(r.text() for r in self.rows)]

def cases():
    yield Case("empty", ())
    yield Case("new", (Row(limit=None),))
    yield Case("no-first", no_first=True)
    yield Case("absent", absent=True)
    yield Case("absent-excluded", (Row(excluded=True),), absent=True)
    yield Case("excluded", (Row(excluded=True),))
    yield Case("excluded-miss", (Row(excluded=True, limit=None),))
    yield Case("stale", grow=True)
    for t, n in [(9, 1), (10, 0), (19, 999999999), (20, 0), (20, 1)]:
        yield Case(f"time-{t}-{n}", now=(DAY,t,n))
    yield Case("next-day", now=(DAY+16, 0, 1))
    yield Case("nan-threshold", (Row(limit=math.nan),))
    for key in [124,125,126,134,135,136,10125,10135]:
        for mode in (1,2):
            yield Case(f"mode-{mode}-{key}", (Row(key=key),), mode=mode)
    for setting in [None,0,1,2]:
        for default in [False,True]:
            row = Row(enable=setting)
            name = f"setting-{opt(setting)}-{int(default)}"
            yield Case(name,(row,),default=default)
            yield Case(name+"-short",(row,),default=default,now=(DAY,15,0))
    for amount in [-(1<<63),-1,0,CUTOFF-1,CUTOFF,CUTOFF+1,(1<<63)-1]:
        yield Case(f"amount-{amount}",(Row(value=amount),))
    yield Case("absent-low",poison=0)
    yield Case("absent-high",poison=CUTOFF+1)
    for m in [0,1,89,90,91,99,110,111,MAX]:
        yield Case(f"mark-{m}", (Row(mark=m),))
    for cap in [0,1,99,154,155,156,MAX]:
        yield Case(f"cap-{cap}",(Row(cap=cap),))
    for ext, margin in [(0,0.),(1,.5),(5,.5),(5,-.5),(3,1.5),
                        (MAX,.1),(MAX,0.),(MAX,1.),(1<<63,0.),(1<<53|1,0.),
                        (100,2.),(100,-1.),(100,math.inf),(100,-math.inf),
                        (100,math.nan),(100,sys.float_info.max)]:
        for mark in [0,MAX]:
            yield Case(f"band-{ext}-{margin}-{mark}",(Row(mark=mark,external=ext,margin=margin),))
    for k in [9999,10000,99899999,99900000,MAX]:
        yield Case(f"display-{k}",(Row(key=k),))
    for d in range(8):
        yield Case(f"decimals-{d}", (Row(decimals=d,cap=142),))
    yield Case("short-meta",short=True)
    yield Case("wrong-dex",wrong_dex=True)
    yield Case("quiet-bad-meta",(Row(decimals=7),),now=(DAY,18,0),short=True)
    yield Case("disabled-bad-meta",(Row(decimals=7),),default=False,wrong_dex=True)
    yield Case("suppressed-bad-meta",(Row(key=125,decimals=7),),mode=2)
    yield Case("unchanged-bad-meta",(Row(mark=101),),wrong_dex=True)
    for i, values in enumerate([(None,0),(0,None),(0,0),(None,None)]):
        yield Case(f"multi-{i}",tuple(Row(key=k,value=v) for k,v in enumerate(values)),grow=True)
    yield Case("post-report-panic",(Row(),Row(key=1,decimals=7)))
    yield Case("mixed",(Row(mark=99), Row(key=1,cap=42), Row(key=2,limit=None),
                        Row(key=3,excluded=True), Row(key=5,value=0,decimals=1),
                        Row(key=7,limit=None), Row(key=9,enable=0)),grow=True)

class ClampMachine(Machine):
    # tools/x86_115.py stops on the 32-bit source form. Only extend the
    # verified cvtsi2sd xmm1, esi at +0x768 for the signed remainder.
    def step_vector(self,row,op):
        if row.va==START+0x768:
            need(self.read_code(row.va,4)==bytes.fromhex('f20f2ace') and op=='cvtsi2sd','i32 source')
            raw = self.regs[RSI] & 0xffffffff
            self.set_low(1,to_bits(float(raw - (1<<32) if raw>>31 else raw)))
            return
        return super().step_vector(row,op)

class Run:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = ClampMachine(image, patches)
        self.rel = rel = image.relative()
        m.memory.statics.update({k:v for k,v in rel.items() if 0x64df000<=k<0x64f0000})
        m.real = frozenset(LIVE)
        # Synthetic address for the unresolved memmove import.
        m.memory.statics[0x64df568] = 0x710000000
        m.slots.update({0x710000000:self.move, 0x635DE30:self.free,
                        0x141E3A0:self.fmt, 0x4524E40:self.alert, 0x5C8B150:self.grow,
                        0x1680C10:self.panic, 0x1681E40:self.panic})
        self.mem = m.memory
        self.hooks = Counter()

    def put(self, addr, fmt, *items):
        self.mem.put_bytes(addr,struct.pack('<'+fmt,*items))

    def get(self, addr, fmt):
        return struct.unpack('<'+fmt,self.mem.bytes_at(addr,struct.calcsize('<'+fmt)))

    def alloc(self, n):
        addr = self.next
        self.next += (max(1,n)+15)&~15
        self.mem.put_bytes(addr,bytes(n))
        return addr

    def move(self,m):
        dst,src,n = [m.regs[r] for r in (RDI,RSI,RDX)]
        self.mem.copy(dst,src,n)
        m.regs[RAX] = dst
        self.hooks['memmove'] += 1

    def free(self,m):
        need(self.release == (m.regs[RDI],m.regs[RSI],m.regs[RDX]),"input allocation")
        self.release = None
        self.hooks['free'] += 1

    def grow(self,m):
        need(m.regs[RDI] == self.log,"grow receiver")
        cap,ptr,n = self.get(self.log,'QQQ')
        need(cap==n,"grow length")
        size = max(4,cap*2)
        new = self.alloc(24*size)
        self.mem.copy(new,ptr,n*24)
        self.put(self.log,'QQ',size,new)
        self.hooks['grow'] += 1

    def fmt(self,m):
        out,template,args = [m.regs[r] for r in (RDI,RSI,RDX)]
        need(template==0x43f2dc,"template")
        a = [self.get(args+16*i,'QQ') for i in range(5)]
        need([r[1] for r in a]==[0x46f3b70,0x44e5c20,0x44e5c20,0x44e5c20,0x39158e0],"formatters")
        tag,cap = self.get(a[4][0],'QQ')
        need(tag in (0,1),"cap tag")
        self.messages.append((self.get(a[0][0],'I')[0],
            *('%016x'%self.get(p,'Q')[0] for p,_ in a[1:4]),'%016x'%cap if tag else '-'))
        token = len(self.messages)
        self.put(out,'QQQ',64,0x10000+token*64,token)
        self.hooks['format'] += 1

    def alert(self,m):
        need(m.regs[RDI]==8 and m.regs[RSI]==0x646e410 and self.release is None,"alert order/code")
        self.alerts += 1
        self.hooks['alert'] += 1

    def panic(self,m):
        path,line,col = self.image.location(m.regs[RDI],self.rel)
        need(path=="l1/src/perp_meta.rs" and (line,col) in [(163,38),(287,28)],"panic Location")
        self.hooks[f'panic{line}']+=1
        raise Panicked(str(line))

    def table(self,base,pairs,key_width,value_width,tree=False):
        n = len(pairs)
        if tree:
            need(n<=11,"single leaf")
            leaf = 0
            if n:
                size = 16 + 11*(key_width+value_width)
                leaf = self.alloc(size)
                self.put(leaf+size-6,'H',n)
                for i,(k,v) in enumerate(pairs):
                    self.mem.put_bytes(leaf+(0 if key_width==16 else 8)+i*key_width,k)
                    self.mem.put_bytes(leaf+8+11*key_width+i*value_width,v)
            self.put(base,'QQQQ',1<<63,leaf,0,n)
            return leaf, size if n else 0
        cap = max(12,n+1)
        head = cap-1
        stride = key_width+value_width
        p = self.alloc(stride*cap)
        self.put(base,'QQQQ',cap,p,head,n)
        for i,(k,v) in enumerate(pairs):
            self.mem.put_bytes(p+stride*((head+i)%cap),k+v)
        return p, stride*cap

    def run(self, case, tree):
        self.mem.reset()
        self.next = HEAP_BASE+4096
        self.messages = []
        self.alerts = 0
        obj,meta,now,batch,self.log = [self.alloc(n) for n in [432,96,12,32,24]]
        rows = self.alloc(96*case.length)
        assets = self.alloc(32*case.length)
        self.put(obj,'QQQ',case.length,rows,case.length)
        self.put(obj+138,'B',case.default)
        self.put(meta,'QQQ',case.length,assets,0 if case.short else case.length)
        self.put(meta+80,'Q',case.dex)
        self.put(now,'III',*case.now)
        self.put(self.log,'QQQ',0 if case.grow else 12,self.alloc(288),0)
        ins,exc,caps,settings,timers = [],[],[],[],[]
        for r in case.rows:
            k = struct.pack('<Q',r.key)
            tag = struct.pack('<BB6xQ',1,1,r.key)
            value = case.poison if r.value is None else r.value&MAX
            ins.append((k,struct.pack('<QQd',int(r.value is not None),value,r.margin)))
            if r.excluded:
                exc.append((k,bytes(8)))
            if r.cap is not None:
                caps.append((k,struct.pack('<Q',r.cap)))
            if r.enable is not None:
                settings.append((tag,struct.pack('<33xB6x',r.enable)))
            if r.limit is not None:
                first = (0,0,0) if case.no_first else INITIAL
                timers.append((tag,struct.pack('<d6I',r.limit,*first,*BEFORE)))
            i = r.key%10000
            if i<case.length:
                self.put(assets+32*i+29,'B',r.decimals)
                self.put(rows+96*i+32,'QQIII',r.mark,42,*BEFORE)
                self.put(rows+96*i+64,'Q',r.external)
        self.table(obj+88,settings,16,40,tree)
        self.table(obj+304,exc,8,8,tree)
        self.table(obj+336,caps,8,8,tree)
        self.table(obj+368,timers,16,32)
        ptr,size = self.table(batch,ins,8,24,tree)
        self.release = (ptr,size,0) if ptr else None
        before = bytearray(self.mem.bytes_at(rows,case.length*96))
        status = 'ok'
        try:
            self.m.run(START,{RDI:obj,RSI:case.mode,RDX:now,RCX:meta,R8:batch,R9:self.log})
            need(self.release is None,"input not released")
        except Panicked as p:
            status=str(p)
        results = []
        def stamp(t):
            return {(0,0,0):'-',INITIAL:'first',BEFORE:'old',case.now:'now'}[t]
        for r in case.rows:
            i = r.key%10000
            if i<case.length:
                px,_,d,s,n = self.get(rows+96*i+32,'QQIII')
                results.append((i,px,stamp((d,s,n))))
                struct.pack_into('<Q',before,96*i+32,px)
                struct.pack_into('<III',before,96*i+48,d,s,n)
        need(before == self.mem.bytes_at(rows,case.length*96),"write outside mark/stamp")
        cap,p,head,n = self.get(obj+368,'QQQQ')
        clocks=[]
        for i in range(n):
            pos = p + ((head+i)%cap)*48
            kind,slot,k,t,d,s,ns,d2,s2,ns2=self.get(pos,'BB6xQQ6I')
            need((kind,slot)==(1,1),"timer key")
            clocks.append((k,'%016x'%t,stamp((d,s,ns)),stamp((d2,s2,ns2))))
        _,p,n=self.get(self.log,'QQQ')
        need(n==len(self.messages) and all(self.get(p+24*i,'QQQ')==(64,0x10000+(i+1)*64,i+1)
            for i in range(n)),"Vec push")
        return [status, liststr(results), liststr(clocks), liststr(self.messages), self.alerts]

def main():
    image=load_image()
    print("RE-007 #3916 static interpretation Linux node #115",SHA256)
    need(image.exact_fde(START)==(START,END),"FDE")
    emu=Run(image)
    lines=['case form mode default day sec ns len dex meta_len grow no_first poison rows result marks timers messages alerts'.replace(' ','\t')]
    for case in cases():
        out=emu.run(case,False)
        for tree in (False,True):
            if tree:
                need(out==emu.run(case,True),case.name)
            lines.append('\t'.join(map(str,case.input(tree)+out)))
    print(len(lines)-1,"cases",dict(sorted(emu.hooks.items())))
    for a in LIVE:
        _,e=image.exact_fde(a)
        print(hex(a),hex(e),sum(a<=v<e for v in emu.m.seen),"PCs")
    path = HERE/'vectors.tsv'
    data = ('\n'.join(lines)+'\n').encode()
    if '--write' in sys.argv:
        path.write_bytes(data)
    need(data==path.read_bytes(),path.name)
    print(path.name,hashlib.sha256(data).hexdigest())

if __name__=='__main__':
    main()
