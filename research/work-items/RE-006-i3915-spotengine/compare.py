"""RE-006 #3915. Offline comparison of the reconstructed spot order insertions.
Adapted from the MIT replay in RE-006-i3915-perploop."""
from pathlib import Path
import argparse
import collections
import hashlib
import capstone
import json
import os
import struct
import subprocess
import sys
import tempfile


if not __debug__:
    raise SystemExit('disabled Python assertions')
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-010-node115-spot-whole-call'))
import spot_replay as spot
import extra
class Panic(Exception): pass
from spot_replay import r,x,require
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENGINES=[0x5905cf0,0x590da50]
PLACEMENTS=[0x58fe4d0,0x58fabd0]
CALLERS=[{0x58feaec:0x58fe4d0},{0x58fb1ec:0x58fabd0}]
NONE=1<<63
LENGTH=15921
BASE=0x8000000
SAME={
    'alloc':0x6355830,'free':0x635de30,'alloc_failure':0x141e264,
    'drop_core':0x5957f70,'drop_sweep':0x594b7c0,
    'drop_step':0x594aac0,'clone_builder_rows':0x5b45a00,
    'drop_fill':0x5b13310,'drop_participant':0x50eed70,
    'grow_removals':0x59624d0,'grow_cancels':0x5962770,'grow_fills':0x5963260,
    'grow_deferred':0x5962380,'grow_events':0x5962310,
    'quote_flag':0x3c11a70,'pair_status':0x3c0f670,'minimum':0x5b01050,
    'top_prices':0x50eb430,'display_prices':0x50e9d40,
    'level_tree_next':0x5138500,'trigger_tree_next':0x513dd30,
    'tick_size':0x5a01310,'price_allowed':0x3c0fe80,
    'level_iter':0x4da39a0,'level_next':0x4e199f0,
    'ledger_lookup':0x4716cc0,'pair_totals':0x46de680,'initialise_once':0x5c87d50,
    'shared_group':0x421a520,'fee_request':0x3c11de0,'spendable':0x3c0dc30,
    'spent_token':0x3c479c0,'add_hold':0x3bf4b00,'user_lookup':0x4ef4480,
    'apply_fill':0x3c0c8b0,'resize':0x5192240,
    'insert_user':0x51d3200,'deferred_entry':0x4dcc420,'deferred_get':0x4da66e0,
    'release_prior':0x58e6f10,'removal_set':0x5345a40,'drop_removal_set':0x5242320,
    'reserve':0x3c0de20,'link_rest':0x5911b30,'record_oid':0x4eeed90,
    'record_client':0x434ddd0,'user_entry':0x4dc18a0,'user_get':0x4da7880,
    'record_slot':0x51d1b00,'push_reduce':0x57f2830,
    'describe':0x58eb380,'find_oid':0x4ef4010,'drop_user_set':0x5242510,
    'log_overflow':0x4524e40,'missing':0x1680c10,'bounds':0x1680cbf,
    'assertion':0x1680e60,'_Unwind_Resume':0x63f0a50,'panic_in_cleanup':0x1680cab,
    'memcpy':0x64df508,
}
PAIRED={
    'participant':(0x50bd800,0x50be510),
    'release_links':(0x58f6920,0x58f64d0),'finish_maker':(0x58e1f40,0x58e1400),
    'cancel':(0x58e06e0,0x58e0b40),'capacity_check':(0x5495210,0x5495680),
    'increment_open':(0x5919660,0x5919540),'filter_reduce':(0x5b96cd0,0x5b70590),
}
DATA={
    'NO_HEAD':0x64b6570,'BAD_SLOT':0x64b6588,'BAD_INDEX':0x649e918,
    'NO_PARENT':0x64a3718,'BAD_ASSET':0x6476678,'BAD_NOTIONAL':0x64b65a0,
    'ZERO_SIZE':0x64b65b8,'ZERO_SIZE_TEXT':0x937ff2,'SIZE_SUB':0x64b64f8,
    'SIZE_ADD':0x64b64b0,'REST_SUB':0x64b0af8,
    'DEFAULT_BALANCE':0x64fd958,'DEFAULT_BALANCE_ONCE':0x64fd9a8,
    'BALANCE_VTABLE':0x6476b20,'BALANCE_SITE':0x6476b48,
    'DEFAULT_ORDER':0x64f01c0,'DEFAULT_ORDER_ONCE':0x64f01d8,
    'ORDER_VTABLE':0x63fe250,'ORDER_SITE':0x63fe278,
}
def helpers(wide):
    return {**SAME, **{name:pair[wide] for name,pair in PAIRED.items()}}

def digest(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output(args,cwd=ROOT,text=True)

class Rebuild:
    def __init__(self,image,directory,wide,personality,source=HERE/'engine.rs'):
        self.wide=wide
        obj=directory/'engine.o'
        elf=directory/'engine.elf'
        flags=['rustc','+1.95.0','--edition=2021','--crate-type=lib','-C','opt-level=3',
               '-C','panic=unwind','-C','codegen-units=1','--emit=obj']
        if wide:
            flags+=['--cfg','wide']
        src=os.path.relpath(source,ROOT)
        run(flags+['-o',obj,src])
        lookup={**helpers(wide),**DATA,'rust_eh_personality':personality}
        required=[line.split()[-1] for line in run(['nm','-u',obj]).splitlines()]
        symbols={sym:lookup['panic_in_cleanup' if sym.endswith('panic_in_cleanup') else sym]
                 for sym in required}
        run(['ld','--no-relax','-Ttext',hex(BASE),'-e','spot_insert',
             *[f'--defsym={sym}={va:#x}' for sym,va in symbols.items()],'-o',elf,obj])
        elf.chmod(0o600)
        with obj.open('rb') as f:
            et=ELFFile(f)
            tab=et.get_section_by_name('.symtab')
            sym,=tab.get_symbol_by_name('spot_insert')
            text=et.get_section(sym['st_shndx'])
            self.raw=text.data()
            require(sym['st_size']==len(self.raw) and sym['st_value']==0,'whole source section')
            rs=et.get_section_by_name('.rela'+text.name)
            require(et.get_section(rs['sh_info']).name==text.name,'RELA owner')
            rows=[]
            for row in rs.iter_relocations():
                referent=tab.get_symbol(row['r_info_sym'])
                name=referent.name or et.get_section(referent['st_shndx']).name
                rows.append([row['r_offset'],row['r_info_type'],row['r_addend'],name])
        with elf.open('rb') as f:
            exe=ELFFile(f)
            sym=exe.get_section_by_name('.symtab').get_symbol_by_name('spot_insert')[0]
            self.start=sym['st_value']
            self.stop=self.start+sym['st_size']
            self.regions=[(s['p_vaddr'],s['p_vaddr']+s['p_filesz'],s.data())
                          for s in exe.iter_segments() if s['p_type']=='PT_LOAD']
            require(self.start==BASE and self.stop>self.start,'standalone entry')
            require(all(low>=0x7000000 and high<0x9000000 for low,high,_ in self.regions),'mapping')
            self.body=self.read(self.start,sym['st_size'])
            self.code=self.body+b'\0'*16
            self.meta={'entry':hex(self.start),'bytes':len(self.body),'body':digest(self.body),
                       'object':digest(obj.read_bytes()),'linked':digest(elf.read_bytes()),
                       'raw':digest(self.raw),'relocations':rows,'bindings':symbols}
    def read(self,va,n):
        for low,high,data in self.regions:
            if low<=va and va+n<=high: return data[va-low:va-low+n]
        raise x.Halt(f'unmapped source data {va:#x}')

def run_kind(source,wide):
    class Engine(spot.Spot):
        SHIFT=0xb70 if wide else 0
        ENTRY=PLACEMENTS[wide]
        CANCEL_ENTRY=PAIRED['cancel'][wide]
        def __init__(self,image,patches=None):
            super().__init__(image,patches)
            self.visited=collections.Counter()
            self.stack=[]
            self.records=[]
            self.calls_seen=collections.Counter()
            self.orders=[]
            self.extras=[]
            self.changes=[]
            self.params=[]
            self.gap=None
            self.last=None
            self.trace=[]
            self.direct={va:name for name,va in helpers(wide).items()}
            self.source=source
            self.entry=ENGINES[wide]
            self.start=source.start if source else self.entry
            self.stop=source.stop if source else self.start+LENGTH
            self.abi=[]
            self.edges=set()
            self.calls[SAME['memcpy']]=self.copy
            read=self.memory.bytes_at
            def overlay(va,n):
                if self.gap is not None:
                    lo,hi=self.gap
                    if va<hi and va+n>lo:
                        raise x.Halt(f'unexpected gap read at {self.last:#x} offset {va-lo:#x}')
                if self.source and 0x7000000<=va<0x9000000:
                    return self.source.read(va,n)
                return read(va,n)
            self.memory.bytes_at=overlay
        def build(self,users,funds):
            self.gap=None
            self.pending={}
            self.params.clear()
            self.changes.clear()
            super().build(users,funds)
            if wide:
                lo=self.S+0x7c0
                self.memory.put_bytes(lo,b'\xa5'*0xb70)
                self.gap=(lo,lo+0xb70)
        def group_ids(self,at):
            rows=[]
            for a in self.ring_rows(at,48):
                n=self.q(a+40)
                require(n<=self.q(a+24),"deferred order length")
                rows.append((self.name(self.b(a,20)), [self.q(self.q(a+32)+8*i) for i in range(n)]))
            return rows
        def alloc(self,c):
            super().alloc(c)
            self.changes.append(("alloc",c.regs[x.RAX],c.regs[x.RDI]))
        def free(self,c):
            self.changes.append(("free",c.regs[x.RDI],c.regs[x.RSI]))
            super().free(c)
        def realloc(self,c):
            src,n=c.regs[x.RDI],c.regs[x.RSI]
            super().realloc(c)
            self.changes.append(("realloc",src,n,c.regs[x.RAX]))
        def arguments(self,name):
            di,si,dx,cx,r8,r9=(self.regs[k] for k in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            def who(p):
                return self.name(self.b(p,20))
            if name=='fee_request':
                return (self.q(dx+8),self.q(dx+16),who(dx+32),self.b(dx+52,3).hex(),
                        self.builder(self.q(dx)) if self.q(dx) else None)
            if name=='participant':
                return (dx&1,who(self.q(si)),who(self.q(si)+20),
                        self.q(self.q(si+16)),self.q(self.q(si+24)+0xf0),
                        self.q(self.q(si+40)),self.q(self.q(si+48)),self.q(self.q(si+64)))
            if name=='apply_fill':
                return (si&255,self.payload(dx))
            if name=='add_hold':
                return (who(si),dx,cx)
            if name=='spent_token':
                return (dx,cx&255,r8,r9)
            if name=='spendable':
                return (who(si),dx,cx&255,r8)
            if name=='resize':
                return (self.q(di+0xf0),self.q(di+0xe0),si,dx)
            if name=='link_rest':
                return (self.q(si+0xf0),who(si+0xf8),self.q(si+0xb0),
                        self.q(si+0xe0),self.q(si+0xe8),self.u(si+0xd2,1),
                        self.u(si+0xdc,4) if self.u(si+0xd8,4) else None,self.builder(si+0x78))
            if name=='reserve':
                return (dx,self.q(cx),self.q(cx+8),self.q(cx+16),who(cx+24),self.b(cx+44,2).hex())
            if name=='price_allowed':
                return (si&255,dx,cx&255,r8,self.b(r9,12).hex())
            if name in ('cancel','finish_maker'):
                return (who(si),dx,r9&255) if name=='cancel' else (who(dx),si,r9&255)
            if name in ('release_prior','release_links'):
                return (who(si),dx)
            if name=='record_client':
                return (who(si),dx,self.b(cx,16).hex())
            if name=='minimum':
                return (self.q(dx),self.q(dx+8),self.q(dx+16),self.q(dx+24),self.q(dx+32),
                        who(dx+40),self.b(dx+60,2).hex())
            return None
        def adjust(self,req):
            for key,vals in self.pending.items():
                if key=='preset':
                    self.words(req+0xb8,1,vals[0])
                elif key=='twap':
                    self.words(req+0x48,9,vals[0])
                elif key in ('builder','children'):
                    n=vals[0]
                    offset,stride=(0x58,32) if key=='builder' else (0x30,8)
                    size=n*stride
                    at=self.new(size,bytes((j*7+1)&255 for j in range(size))) if size else 8
                    if size:self.live[at]=size
                    self.words(req+offset,n,at,n)
                    if key=='builder':
                        self.words(req+0x70,vals[1])
                        self.memory.put_bytes(req+0x78,bytes([7])*20)
                    else:
                        self.words(at,*range(997,997+n))
                else:
                    raise ValueError('unknown request change')
            self.pending.clear()
        def transact(self,op):
            k,*v=op.split()
            if k=='place':
                name,side,px,lots,tif,cloid,*rest=v
                ro,pri=map(int,rest or [0,0])
                self.place(r.USERS[name],int(side),int(px),int(lots),int(tif),ro,
                           bytes.fromhex(cloid) if cloid!='-' else None,pri)
                return self.state()+self.balances()
            if k=='clock':
                self.clock(*map(int,v))
            elif k=='cap':
                user=r.USERS[v[0]]
                a=next(a for a in self.index_rows(self.S+self.field(0x968),0x60) if self.b(a+0x48,20)==user)
                self.words(a+0x28,int(v[1]))
            elif k=='fund':
                user=r.USERS[v[0]]
                a=next(a for a in self.index_rows(self.S+0x3f0,0x70) if self.b(a+0x58,20)==user)
                self.words(self.q(a+8)+32*int(v[1])+8,*map(int,v[2:]))
            elif k=='flag':
                self.memory.write(self.S+self.field(int(v[0],0)),1,int(v[1]))
            elif k=='fees':
                self.words(self.S+0x248,x.to_bits(1.5))
                rates=(.0015,-.0003 if v else .0003,.125,.2)
                self.words(self.F+0x78,*map(x.to_bits,rates))
            elif k=='halt':
                self.words(self.q(self.S+0x380)+8,1)
            elif k=='band':
                rows=self.zero(32)
                self.words(rows,0,0,1,0)
                self.words(self.S+0x378,2,rows,0,2)
            elif k=='conversion':
                self.words(self.S+0x80,1,1)
                self.ring(self.S+0x318)
            elif k=='disabled':
                node=self.zero(0x68)
                self.words(node+8,1)
                self.memory.write(node+0x62,2,1)
                self.words(self.S+0x290,node,0,1)
            elif k=='next':
                self.words(self.S+0x38,int(v[0]))
            elif k=='maker_reduce':
                self.memory.write(self.q(self.B+0x88)+0xc0,1,1)
            elif k=='damage':
                level=self.level_rows(self.B+0xa8)[0][1]
                slot=self.q(self.B+0x88)
                what=v[0]
                if what=='head': self.words(level,0)
                if what=='slot': self.words(level+8,7)
                if what=='vacant':self.words(slot,2)
                if what=='lots':self.words(slot+0xe0,int(v[1]))
            elif k in ('preset','twap','builder','children'):
                self.pending[k]=list(map(int,v))
            else:
                raise ValueError(f'unknown case instruction {k}')
            return []
        def summary(self,out):
            tag=self.q(out)
            if tag==NONE:
                reason=self.q(out+8)
                if reason==NONE+6:return ('postonly',self.b(out+16,16).hex())
                if reason<NONE:return ('minimum',self.b(self.q(out+16),self.q(out+24)).hex(),self.q(out+32))
                return ('error',reason-NONE)
            require(tag<NONE,'engine reply')
            details=[self.payload(self.q(out+8)+0x288*i) for i in range(self.q(out+16))]
            cloid=self.b(out+0x41,16).hex() if self.u(out+0x40,1) else '-'
            return ('ok',tag,details,self.group_ids(out+24),self.q(out+0x38),cloid,self.u(out+0x51,1))
        def builder(self,at):
            cap=self.q(at)
            if cap==NONE: return None
            n=self.q(at+16)
            require(n<=cap and n<=64,'builder rows')
            return (self.q(at+24),self.name(self.b(at+32,20)),self.b(self.q(at+8),32*n).hex())
        def payload(self,at,event=False):
            sides=[]
            for p in (at,at+0x128):
                fee=p+0x38
                which=self.q(fee)
                require(which in (0,1,2),'settlement tag')
                costs=None if which==2 else (
                    (self.q(fee+8),self.name(self.b(fee+16,20))) if which else None,
                    self.builder(fee+0x28),
                    tuple(self.q(fee+j) for j in range(0x60,0x88,8)))
                client=self.b(p+0x115,16).hex() if self.u(p+0x114,1) else None
                sides.append((self.q(p),self.q(p+8),self.q(p+16),
                              self.q(p+0x20) if self.q(p+0x18) else None,
                              self.q(p+0x30) if self.q(p+0x28) else None,
                              costs,self.builder(p+0xc0),self.q(p+0xf8),self.name(self.b(p+0x100,20)),client))
            pair=self.q(at+(0x250 if event else 0x258))
            price=self.q(at+(0x258 if event else 0x250))
            return (sides,price,pair,self.q(at+0x260),self.q(at+0x268),self.q(at+0x270),
                    self.b(at+0x278,12).hex(),self.u(at+0x284,1))
        def description_row(self,d,depth=0):
            require(depth<8,'child depth')
            texts=tuple(self.b(self.q(d+k+8),self.q(d+k+16)).hex() for k in (0,24,72))
            n=self.q(d+0x40)
            require(n<128,'child count')
            nested=[self.description_row(self.q(d+0x38)+168*i,depth+1) for i in range(n)]
            return (texts,nested,tuple(self.q(d+k) for k in range(0x60,0x90,8)),
                    self.b(d+0x90,5).hex(),self.b(d+0x95,16).hex() if self.u(d+0x94,1) else None,
                    self.u(d+0xa5,1))
        def events(self,ev):
            ptr,n=self.q(ev+8),self.q(ev+16)
            require(n<=self.q(ev) and n<4096,'journal length')
            out=[]
            tags=[]
            for a in (ptr+0x2c8*i for i in range(n)):
                tag=self.q(a)
                tags.append(tag)
                if tag==2:
                    change=self.q(a+8)
                    require(change<4,'change kind')
                    out.append((change,self.q(a+16) if change in (1,2) else None,
                                self.q(a+24) if change!=3 else None,self.b(a+32,45).hex()))
                elif tag==3:
                    code=self.q(a+8)
                    if code==NONE+2:
                        out.append('end')
                        continue
                    closed=code==NONE
                    d=a+16 if closed else a+8
                    tail=self.u(d+0x100,1)
                    out.append((closed,self.description_row(d),self.builder(d+0xa8),
                                self.b(d+0xe0,12).hex(),self.name(self.b(d+0xec,20)),tail,
                                self.u(d+0x121,1) if not closed and not tail else None))
                elif tag in (6,8):
                    extra=(self.u(a+0x290,1),self.u(a+0x2b1,1),self.u(a+0x2b2,1)) if tag==6 else (
                           self.q(a+0x290),self.b(a+0x298,4).hex())
                    out.append((self.payload(a+8,True),extra))
                elif tag==10:
                    out.append((self.q(a+40),self.group_ids(a+8)))
                else:
                    raise x.Halt(f'unexpected journal tag {tag}')
            return out,tags
        def place(self,*args,**kwargs):
            out,ev=super().place(*args,**kwargs)
            rows,tags=self.events(ev)
            self.extras.append((self.summary(out),tags,rows))
            return out,ev
        def read_code(self,va,n):
            if self.source and self.start<=va<self.stop:
                i=va-self.start
                return self.source.code[i:i+n]
            return super().read_code(va,n)
        def step(self,row):
            pc=row.va
            self.last=pc
            if self.start<=pc<self.stop:
                self.visited[pc]+=1
                if row.op in ('call','calli'):
                    target=row.target if row.op=='call' else self.get(row.a,8)
                    name=self.direct.get(target)
                    if name is None: raise x.Halt(f'unmapped call {pc:#x} -> {target:#x}')
                    self.trace.append(name)
                    arg=self.arguments(name)
                    if arg is not None:self.params.append((name,arg))
                    if name in ('assertion','missing','bounds','alloc_failure'):
                        arg=x.RDX if name in ('assertion','bounds') else x.RDI
                        raise Panic(name,self.regs[arg])
            new=super().step(row)
            if new==self.entry:
                require(pc in CALLERS[wide],f'unexpected insert caller {pc:#x}')
                self.calls_seen[pc]+=1
                req=self.regs[x.RDX]
                self.adjust(req)
                self.orders.append((hex(pc),self.q(req),self.q(req+8) if self.q(req) else '-',
                                    self.q(req+0x90),self.q(req+0x98),self.u(req+0xa0,1),
                                    self.u(req+0xb2,1),self.q(req+0xb8),self.u(req+0xdc,1),
                                    self.regs[x.RCX]&0xffffffff,
                                    self.regs[x.R8]&0xffffffff if self.regs[x.RCX]&0xffffffff else '-'))
                self.stack.append((self.regs[x.RDI],self.q(self.regs[x.RSP]+8)))
                self.abi.append((self.regs[x.RDI],self.regs[x.RDX],self.q(self.regs[x.RSP]+8)))
                return self.start
            if self.start<=pc<self.stop and row.op=='ret':
                out,ev=self.stack.pop()
                payload=self.summary(out)
                events,tags=self.events(ev)
                self.records.append((payload,tags,events))
            if self.start<=pc<self.stop and row.op in ('jcc','jmpi'):
                self.edges.add((pc,new))
            return new
    return Engine

class Reset:
    """Restore the pre-build memory image. Preserve only the decode cache
    within one immutable source/target pairing. Separate memory per pairing."""
    def __init__(self,w):
        self.w=w
        self.initial=bytes(w.memory.heap)
        self.top=w.top
        self.xmm=list(w.xmm)

    def __call__(self,image,patches=None):
        w=self.w
        require(image is w.image and not patches,'prebuilt world')
        w.memory.heap[:]=self.initial
        w.memory.stack[:]=w.memory.fresh[0]
        w.memory.data[:]=w.memory.first
        w.memory.touched.clear()
        w.xmm[:]=self.xmm
        w.cf=w.zf=w.sf=w.of=w.pf=False
        w.unsupported_flags.clear()
        w.top=self.top
        w.steps=0
        for state in (w.logs,w.live,w.stubbed,w.real.hit,w.seen,w.trace,w.abi,w.edges,w.visited,w.stack,w.records,w.calls_seen,w.orders,w.extras):
            state.clear()
        return w

# The jump sites are offset from the first body only. The second copy
# must contain the same conditional instruction at each selected offset.
BRANCHES=[
    ('halt',0x59060d0),('ioc',0x59062d1),('alo',0x59062e8),('priority_switch',0x5906357),
    ('priority_switch',0x590636d),('reduce_only',0x5906395),('tick',0x59063a9),
    ('tick',0x59064d2),('disabled_pair',0x59065d4),('minimum_notional',0x59066b1),
    ('preset_rest',0x59066cb),('maker_full',0x5906a31),('band_cross',0x5906a81),
    ('self_trade',0x5906b62),('protected_both',0x5906ba1),('maker_reduce',0x5906bb8),
    ('partial_quote',0x5906e70),('empty_quote',0x5906e96),('overflow_9224',0x5907157),
    ('maker_full',0x590753b),('time_priority',0x5907851),('rest_both_sides',0x5907e26),
    ('cap',0x5907e88),('band_rest',0x5907f74),('short_quote',0x5907ffe),
    ('suppress_closed',0x590876a),
]
RUST_EDITS=[
    ('maker_full','best >= self.limit','best > self.limit'),
    ('maker_partial','lots.min(maker.q(0xe0))','lots.min(maker.q(0xe0)).saturating_sub(1)'),
    ('priority_switch','NONE + 25','NONE + 26'),
    ('saturating_id','next.saturating_add(1)','next.wrapping_add(1)'),
    ('fees','p.put(53, taker as u8)','p.put(53, (!taker) as u8)'),
    ('self_trade','result.cancel_maker(maker, 9)','result.cancel_maker(maker, 10)'),
    ('partial_base','quantity = can_spend;','quantity = can_spend.saturating_sub(1);'),
    ('preset_rest','rested && !ctx.prior','rested'),
    ('suppress_closed','backup.d(0x48) == 9','backup.d(0x48) == 8'),
    ('overflow_9224','n<=NONE-2','n< u64::MAX'),
]
TARGET_UNWIND={0x5947070,0x5948db0,0x594bee0,0x5953470}


def read(image,a,n):
    p=image.offset(a)
    require(image.offset(a+n-1)==p+n-1,'mapped byte range')
    return image.blob[p:p+n]


def encoded(v):
    return json.dumps(v,sort_keys=True,separators=(',',':')).encode()


def inspect_target(image,wide,relative):
    base=ENGINES[wide]
    require(image.exact_fde(base)==(base,base+LENGTH),'target extent')
    raw=read(image,base,LENGTH)
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    decoded=list(cs.disasm_lite(raw,base))
    require(len(decoded)==2874 and decoded[-1][0]+decoded[-1][1]==base+LENGTH,'decoding')
    jumps=[a for a,l,m,s in decoded if m.startswith('j') and m!='jmp']
    require(len(jumps)==215,'conditional jumps')
    calls=[]
    registers=[]
    sites=set()
    for a,n,m,s in decoded:
        if m!='call':continue
        if s.startswith('0x'):
            address=int(s,16)
            slot=None
        elif s.startswith('qword ptr [rip'):
            slot=a+n+struct.unpack('<i',read(image,a+n-4,4))[0]
            address=relative.get(slot,slot)
        else:
            registers.append((hex(a),s))
            continue
        calls.append((hex(a),hex(slot) if slot else None,hex(address)))
        sites.add(address)
    require(len(calls)+len(registers)==189,'call count')
    dictionary=set(helpers(wide).values())
    require(sites==dictionary|TARGET_UNWIND,'helper drift '+str(sites^dictionary^TARGET_UNWIND))
    for location in sites-{SAME['memcpy'],SAME['_Unwind_Resume']}:
        image.exact_fde(location)
    for call,wrapper in CALLERS[wide].items():
        start,end=image.exact_fde(wrapper)
        require(start<=call<end-4 and read(image,call,1)==b'\xe8' and
                call+5+struct.unpack('<i',read(image,call+1,4))[0]==base,'placement edge')
    return dict(start=hex(base),end=hex(base+LENGTH),length=LENGTH,sha256=digest(raw),
                decoded=len(decoded),conditional=[hex(a) for a in jumps],
                calls=calls,registers=registers,
                callers={hex(k):hex(v) for k,v in CALLERS[wide].items()})


def projection(w,state):
    # Compare all heap allocation and sized free operations, including
    # those issued inside cleanup helpers. Direct compiler memcpy and
    # inlined core frees may differ as calls.
    return dict(state=state,engine=list(w.records),wrapper=list(w.extras),
                input=[row[1:] for row in w.orders],
                arguments=list(w.params),allocations=list(w.changes),live=sorted(w.live.items()),
                overflow=list(w.logs),trace=[k for k in w.trace if k not in ('memcpy','drop_core','free')])


def execute(reset,image,case):
    name,users,funds,ops=case
    c=reset(image)
    c.build([r.USERS[k] for k in users],[funds.get(k,(spot.FUNDS,spot.FUNDS)) for k in users])
    states=[]
    for pos,op in enumerate(ops):
        try:
            state=c.transact(op)
        except Panic as p:
            require(pos+1==len(ops) and name in extra.PANICS and p.args[1]==DATA[extra.PANICS[name]],
                    f'wrong endpoint {p}')
            states.append((op,('panic',p.args)))
            break
        states.append((op,state))
    else:
        require(name not in extra.PANICS,'missing panic endpoint')
    require(len(c.abi)==sum(op.startswith('place ') for op in ops),'wrapper bypass')
    require(len(c.records)==len(c.abi)-int(name in extra.PANICS),'reply count')
    require(not c.pending,'request edit was not consumed')
    return projection(c,states)


def controls(image,wide,reference,test,expected,cases,tmp,personality):
    """Reinterpret corrupted target branches and recompile changed source."""
    def detect(name,reset):
        try:
            observed=execute(reset,image,cases[name])
        except (x.Halt,AssertionError,IndexError,KeyError,StopIteration,OverflowError) as exc:
            return type(exc).__name__
        changed=[k for k,v in expected[name].items() if observed[k]!=v]
        require(changed,'blind corruption control on '+name)
        return changed
    target=[]
    for name,first in BRANCHES:
        at=ENGINES[wide]+first-ENGINES[0]
        xw=reference.w
        op=read(image,at,2)
        offset=int(op[0]==15)
        require((0x80 if offset else 0x70)<=op[offset]<(0x90 if offset else 0x80),'not a Jcc')
        xw.cache.pop(at,None)
        xw.patches={at+offset:op[offset]^1}
        try:
            caught=detect(name,reference)
            require(at in xw.seen,'unvisited negative control')
            target.append((hex(at),name,op.hex(),caught))
        finally:
            xw.patches.clear()
            xw.cache.pop(at,None)
    source=[]
    original=(HERE/'engine.rs').read_text(encoding="utf-8")
    for name,before,after in RUST_EDITS:
        require(original.count(before)==1,'source edit drift '+before)
        variant=tmp/'changed.rs'
        variant.write_text(original.replace(before,after), encoding="utf-8")
        negative=Rebuild(image,tmp,wide,personality,variant)
        xw=test.w
        xw.source=negative
        xw.stop=negative.stop
        xw.cache={a:v for a,v in xw.cache.items() if a<BASE}
        caught=detect(name,test)
        source.append((name,before,after,negative.meta['body'],caught))
    return dict(target=target,source=source)
def validation(data):
    # These summarize the outer wrapper without projecting absent storage.
    fills=0
    counts=collections.Counter()
    replies=collections.Counter()
    kinds=collections.Counter()
    for reply,tags,rows in data['wrapper']:
        counts.update(tags)
        status=reply[0]
        replies[status if status!='error' else str(reply[1])]+=1
        n=len(reply[2]) if status=='ok' else 0
        fills+=n
        require(tags.count(6)==n and tags.count(8)==2*n,'fill event counts')
        for kind,item in zip(tags,rows):
            if kind==2:kinds[item[0]]+=1
    return dict(fills=fills,events=dict(counts),replies=dict(replies),changes=dict(kinds))


def metric(world):
    return dict(steps=world.steps,hits=sum(world.visited.values()),branches=len(world.edges),
                called=dict(sorted(collections.Counter(world.trace).items())))


def get_coverage(w):
    return dict(visits=set(w.visited),edges=set(w.edges),helpers=set(w.trace))


def sweep(image,wide,source,personality,directory,reference,cases):
    original=Reset(run_kind(None,wide)(image))
    candidate=Reset(run_kind(source,wide)(image))
    tests={}
    raw={}
    checked={}
    totals=collections.Counter()
    def counters():
        return dict(visits=set(),edges=set(),helpers=set())
    coverage=[counters(),counters()]
    for name,case in cases.items():
        actual=execute(original,image,case)
        replacement=execute(candidate,image,case)
        a=original.w
        b=candidate.w
        mismatch=[key for key in actual if actual[key]!=replacement[key]]
        require(not mismatch,name+' mismatch '+str(mismatch))
        require(a.abi==b.abi and a.calls_seen==b.calls_seen,name+' entry ABI')
        require(not any(ENGINES[wide]<=p<ENGINES[wide]+LENGTH for p in b.seen),name+' bypass')
        require(source.start in b.seen and ENGINES[wide] in a.seen,name+' comparison')
        require(source.start not in a.seen,name+' target contamination')
        if wide:
            for w in (a,b):
                lo=w.S+0x7c0-x.HEAP_BASE
                require(w.memory.heap[lo:lo+0xb70]==bytes([0xa5])*0xb70,'exchange gap write')
        for w,c in zip((a,b),coverage):
            for k,v in get_coverage(w).items():c[k]|=v
        if reference is not None:
            require(actual==reference[name],name+' exchange layouts differ')
        raw[name]=actual
        stats=validation(actual)
        tests[name]=dict(calls=len(a.abi),result=digest(encoded(actual)),target=metric(a),source=metric(b),**stats)
        checked[name]=dict(target=a.trace.copy(),source=b.trace.copy())
        totals.update(dict(calls=len(a.abi),operations=len(case[3]),
                           fills=stats['fills'],events=sum(stats['events'].values()),
                           allocations=len(a.changes),arguments=len(a.params),
                           target_steps=a.steps,source_steps=b.steps))
    print('pairs',len(raw),'calls',totals['calls'],'operations',totals['operations'],
          'fills',totals['fills'],'events',totals['events'],'allocator operations',totals['allocations'],
          'argument records',totals['arguments'])
    print('steps',totals['target_steps'],'target,',totals['source_steps'],'source')
    details=[]
    for info in coverage:
        details.append(dict(instructions=sorted(info['visits']),edges=sorted(info['edges']),
                            roles=sorted(info['helpers'])))
    print('reached',len(details[0]['instructions']),'target instructions,',
          len(details[0]['edges']),'target branch edges,',len(details[0]['roles']),'direct helper roles')
    neg=controls(image,wide,original,candidate,raw,cases,directory,personality)
    print('controls',len(neg['target']),'inverted target branches,',len(neg['source']),'Rust changes detected')
    return raw,checked,dict(totals=dict(totals),cases=tests,coverage=details,controls=neg)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    image=x.load_image(expected=TARGET)
    cies,fdes=x.eh_frame_records(image.blob,image.sections)
    relative=image.relative()
    cases={case[0]:case for case in [*spot.scenarios(),*extra.cases()]}
    require(len(cases)==86,'scenario set')
    print('RE-006 #3915 spot matching engine, Linux node #115',TARGET)
    print('python',sys.version.split()[0], 'capstone',capstone.__version__)
    print(run(['rustc','+1.95.0','-vV']).rstrip())
    print(run(['ld','--version']).splitlines()[0])
    report=dict(target=TARGET,sources={p.name:digest(p.read_bytes()) for p in
                (HERE/'engine.rs',HERE/'extra.py',HERE/'compare.py',Path(spot.__file__),Path(r.__file__),Path(x.__file__))},
                helper_sets=dict(common=SAME,paired=PAIRED,data=DATA),runs=[])
    oracle=None
    traces=[]
    outputs={}
    with tempfile.TemporaryDirectory(dir=os.environ.get('WORK',ROOT/'work')) as tmp:
        for wide,variant in enumerate(('compact','wide')):
            first=inspect_target(image,wide,relative)
            fde,=[f for f in fdes if f['start']==ENGINES[wide]]
            cie=cies[fde['cie']]
            personality=relative[cie['personality_slot']]
            raw=read(image,ENGINES[wide],LENGTH)
            path=Path(tmp)/variant
            path.mkdir()
            other=path/'repeat'
            other.mkdir()
            src=Rebuild(image,path,wide,personality)
            repeat=Rebuild(image,other,wide,personality)
            require(src.meta==repeat.meta and src.body==repeat.body,'clean reproduction')
            require(src.body!=raw and len(src.body)!=LENGTH,'revisit full-window comparison')
            print(variant,hex(ENGINES[wide]),'FDE',LENGTH,'vs rustc',len(src.body),
                  'bytes twice, unequal, no byte claim')
            raw_equal=sum(u==v for u,v in zip(src.body,raw))
            same=sum(u==v for u,v in zip(src.raw,raw))
            print('same offsets before linking',same,'after separate placement',raw_equal)
            outputs[variant+'.bin']=src.body
            outputs[variant+'.o.bin']=src.raw
            expected,trace,record=sweep(image,wide,src,personality,path,oracle,cases)
            traces.append(trace)
            if oracle is None:oracle=expected
            report['runs'].append(dict(layout=variant,binary=first,compiler=src.meta,frame=fde,
                                      raw_equal=same,linked_equal=raw_equal,**record))
    observations=encoded(dict(inputs=cases,results=oracle,helper_calls=traces))
    report['raw_sha256']=digest(observations)
    outputs['report.json']=(json.dumps(report,sort_keys=True,indent=1)+'\n').encode()
    for name,body in outputs.items():
        file=HERE/name
        if args.write:file.write_bytes(body)
        require(file.read_bytes()==body,name+' changed')
    trace_file=HERE/'observations.json'
    if args.write:trace_file.write_bytes(observations)
    require(trace_file.read_bytes()==observations,'trace drift')
    print('both layouts agree, output SHA-256',report['raw_sha256'])


if __name__=='__main__':
    main()
