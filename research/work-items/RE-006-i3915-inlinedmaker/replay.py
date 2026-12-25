"""RE-006. Step + side construction on Linux node #115. Static interpretation."""
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from itertools import product
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x
from foundation_lsda_call_site import decode_lsda
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# entry, side constructor, priority, error drop, second-leg cleanup,
# pair cleanup, optional pair cleanup, shift for exchange fields from +0x7c0
PATHS = [
    (0x23f5460, 0x22efec0, 0x2bc0050, 0x2308120, 0x22faca0, 0x23007c0, 0x242c8e0, 0),
    (0x5911dd0, 0x50bdcd0, 0x57ccb40, 0x50f0280, 0x50ee900, 0x5b118c0, 0x594a010, 0),
    (0x5912740, 0x50be0f0, 0x57ccf00, 0x50f0280, 0x50ee900, 0x5b118c0, 0x594a010, 0xb70),
]
H = 1 << 63
MAX = 2*H-1
WORLD, MAKER, TAKER, OUT, HOUSES, SOURCE, CLONE = [
    x.HEAP_BASE + i for i in (0, 0x2000, 0x2400, 0x2800, 0x3000, 0x6000, 0x8000)]
SPECIAL = [bytes.fromhex(u) for u in ('010461c14e146ac35fe42271bdc1134ee31c703a',
                                       '31ca8395cf837de08b24da3f660e77761dfb974b')]
MEMCPY = 0x64df508
EXCEPTION = 0xdcba0001


@dataclass(frozen=True)
class Fixture:
    asset:int=10001
    side:int=0
    user:int=0
    lots:int=10
    left:int=12
    reduce:int=0
    pos:int=3
    other:int=-4
    price:int=700
    mcap:int=500
    tcap:int=500
    wide:int=500
    margin:int=3
    maker:int=1
    taker:int=2
    tags:int=15
    mode:int=1
    quote:int=0
    bid:int=42
    once:int=0
    fault:str='-'

    def line(self):
        return ' '.join(map(str,vars(self).values()))


def cases():
    yield Fixture()
    for user in range(1,7):
        yield Fixture(user=user)
    for a in (0,1,9999,10000,19999,20000,MAX):
        yield Fixture(asset=a)
    yield Fixture(asset=20000,left=0)
    for s in range(2):
        yield Fixture(side=s,lots=0,left=10,reduce=1,pos=-8 if s else 8)
        for lots,left in ((0,0),(0,10),(10,0),(10,10),(10,9),(10,11)):
            yield Fixture(side=s,lots=lots,left=left)
        for pos,once in product((-H,-11,-10,-9,-1,0,1,9,10,11,H-1),(0,1)):
            yield Fixture(side=s,reduce=1,pos=pos,once=once)
        for left in (8,9,10,11):
            yield Fixture(side=s,reduce=1,pos=9*(-1 if s else 1),left=left)
        for maker,taker,margin in product((-1,0,1,3),(-1,0,2,4),range(4)):
            yield Fixture(side=s, maker=maker, taker=taker, margin=margin)
        for tags,quote in product(range(16),(0,0x6d,0xb6,0x10a)):
            yield Fixture(side=s,tags=tags,quote=quote,bid=(0,1,42,2**32-1)[tags%4],mode=tags%2)
        for mcap,tcap,wide in product((0,7,10,11),(0,4,7,9,10),(0,6,7,9,10)):
            if wide<tcap:
                continue
            yield Fixture(side=s,mcap=mcap,tcap=tcap,wide=wide)
        for margin in range(4):
            for wide in (5,10):
                yield Fixture(side=s,margin=margin,reduce=1,pos=(-9 if s else 9),
                              mcap=7,tcap=5,wide=wide)
        for price,lots in ((0,MAX),(1,H-2),(1,H-1),(1,H),(1,MAX),(2,H),(MAX,2),
                           (H//2-1,2),(H//2,2),(1<<32,1<<32)):
            for maker,taker in ((-1,-1),(0,0),(0,1),(2,0),(1,2)):
                yield Fixture(side=s,price=price,lots=lots,left=lots,mcap=MAX,tcap=MAX,
                              wide=MAX,maker=maker,taker=taker)
        for fault in ('p1','p2','p3','f0','c0','f1','c1','q','v','once'):
            yield Fixture(side=s,reduce=1,pos=0 if fault=='once' else (-9 if s else 9),
                          once=1,fault=fault,tcap=6)
        for fault in ('p1','p2','q','v'):
            yield Fixture(side=s,fault=fault,tcap=6,wide=6)


def put(m,a,*values):
    for i,n in enumerate(values):
        m.write(a+8*i,8,n)


def lsda(image):
    s=image.named['.gcc_except_table']
    blob=image.blob[s['offset']:s['offset']+s['size']]
    starts={r[0] for r in PATHS}
    rows=[f for f in eh_frame_records(image.blob,image.sections)[1] if f['start'] in starts]
    assert len(rows)==3
    return {f['start']:decode_lsda(blob,f['lsda'],s['address']) for f in rows}


class Inject(Exception):
    pass


class Resume(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,img,path,lsdas,patches=None):
        super().__init__(img,patches)
        self.path=path
        (self.entry,self.leg,self.charge,self.err,self.one,self.pair,
         self.release,self.shift)=PATHS[path]
        self.end=img.exact_fde(self.entry)[1]
        self.sites=lsdas[self.entry]['call_sites']
        self.memory.statics.update({slot:img.relative()[slot] for slot in (
            0x64e4e80,0x64e5ae8,0x64e5b18,0x64e5b20,0x64e4f70,0x64df498,
            0x64df480,0x64df4a0,0x64df4c0,0x64df6a0,0x64df830,0x64df9f0)})
        self.memory.statics[MEMCPY]=MEMCPY
        self.real={self.leg,self.err,self.one,self.pair,self.release,
                   0x44e0810,0x421a520,0x4486790}
        self.calls={self.charge:self.quote,0x469b990:self.validate,0x63f0a50:self.resume}
        self.slots={0x44895f0:self.position,0x4487fa0:self.fee,0x447fe90:self.limits,
                    0x6355830:self.allocate,0x635de30:self.free,MEMCPY:self.copy,
                    0x5c87d50:self.once,0x1680c30:self.missing,0x1680c10:self.invalid}
        self.pads=Counter()
        self.edges=Counter()
        self.called=Counter()
        self.destructors=Counter()
        self.copies=Counter()
        self.rows=Counter()

    def setup(self,f):
        self.f=f
        self.events=[]
        self.builders={}
        self.owned={}
        self.returned=False
        self.pos_count=0
        self.nsides=0
        self.next_leg=0
        self.hit=set()
        self.outer=None
        self.unwinding=False
        self.exception=None
        self.num_allocs=0
        m=self.memory
        m.reset(0xb000)
        m.statics[0x64f01d8]=f.once
        put(m,WORLD+0x7c0+self.shift,2,HOUSES,2)
        m.write(WORLD+0xb9a+self.shift,1,f.mode)
        m.put_bytes(WORLD+0x60,struct.pack('<III',0x55667788,0xfedcba9,0x01020304))
        self.h=HOUSES+(f.asset//10_000)*0x510
        if f.asset<20000:
            n=f.asset%10_000
            # Only the addressed oracle row is read. Keep the synthetic table
            # within the interpreter heap, including local index 9999.
            put(m,self.h+0x150,x.HEAP_BASE+0x10000,n+1)
            put(m,x.HEAP_BASE+0x10000+96*n+32,1234567)
        u=bytes([37])*20
        v=bytes([52])*20
        if f.user==1:v=u
        elif f.user==2:u,v=SPECIAL
        elif f.user==3:v=SPECIAL[0]
        elif f.user==4:v=u[:19]+bytes([u[19]^1])
        elif f.user==5:v=bytes([u[0]^1])+u[1:]
        elif f.user==6:u=SPECIAL[1]
        self.users=[u,v]
        self.by_side=[u,v] if f.side else [v,u]
        m.put_bytes(MAKER+0xf8,u)
        m.put_bytes(TAKER+0x60,v)
        m.write(MAKER+0xc0,1,f.reduce)
        m.write(MAKER+0xd2,1,1-f.side)
        m.write(TAKER+0x74,1,f.side)
        put(m,MAKER+0xe0,f.lots,0,0x123400000099)
        put(m,TAKER+0x50,f.price,0x789a00000077)
        put(m,TAKER,int(bool(f.tags&4)),0x234567890abcdef0)
        m.put_bytes(MAKER+0xc1,bytes([f.tags&1])+b'Q'*16)
        m.put_bytes(TAKER+0x75,bytes([(f.tags>>1)&1])+b'b'*16)
        put(m,TAKER+0x48,(f.bid<<32)|int(bool(f.tags&8)))
        for i,(ptr,count) in enumerate(((MAKER+0x78,f.maker),(TAKER+0x10,f.taker))):
            if count==-1:
                put(m,ptr,H)
                continue
            src=SOURCE+i*0x400
            put(m,ptr,count+3,src,count,101+i)
            m.put_bytes(ptr+32,bytes([171+i])*20)
            for j in range(count):
                put(m,src+j*32,i+3,j+5,(i+1)*0x1234567890abcd,MAX-j)
            self.builders[i]=ptr
        self.before=m.bytes_at(WORLD,0x2800),m.bytes_at(HOUSES,0x4000)

    def fault(self,name):
        if self.f.fault==name:
            raise Inject(name)

    def position(self,c):
        r,m=self.regs,self.memory
        i=self.users.index(m.bytes_at(r[x.RSI],20))
        assert r[x.RDI]==self.h
        self.events.append(f'p{i}.{r[x.RDX]}')
        self.pos_count+=1
        self.fault(f'p{self.pos_count}')
        r[x.RAX]=(self.f.pos,self.f.other)[i]&MAX

    def fee(self,c):
        r,m=self.regs,self.memory
        a=r[x.RSI]
        i=self.users.index(m.bytes_at(a+24,20))
        assert r[x.RDI]==self.h and m.read(a+16,8)==WORLD+self.shift+0x7d8
        assert m.read(a,8)==self.builders.get(i,0)
        fee=m.read(m.read(a,8)+24,8) if i in self.builders else '-'
        self.events.append(f'f{i}.{m.read(a+8,8)}.{m.read(a+44,1)}.{m.read(a+45,1)}.{m.read(a+46,1)}.{fee}')
        self.fault(f'f{i}')
        self.xmm_result=x.to_bits((0.03125,-0.0625)[i])

    def limits(self,c):
        r,m=self.regs,self.memory
        i=self.users.index(m.bytes_at(r[x.RDX],20))
        assert r[x.RDI]==self.h and r[x.R9]==0x4553c0 and m.read(r[x.R9],16)==0
        assert m.read(r[x.RSP],8)==0
        self.events.append(f'c{i}.{r[x.RSI]}.{r[x.RCX]}.{r[x.R8]}.{self.xmm[0]&MAX}')
        self.fault(f'c{i}')
        self.keep_rdx=True
        r[x.RAX]=(self.f.mcap,self.f.tcap)[i]
        r[x.RDX]=self.f.wide

    def quote(self,c):
        r,m=self.regs,self.memory
        assert r[x.R9]==WORLD
        self.events.append(f'q{r[x.RSI]}.{r[x.RDX]}.{r[x.RCX]}.{r[x.R8]}')
        self.fault('q')
        m.write(r[x.RDI],2,self.f.quote or 0x1a2)
        put(m,r[x.RDI]+8,0x123456789abcdef0)

    def once(self,c):
        r,m=self.regs,self.memory
        assert (r[x.RDI],r[x.RSI],m.read(m.read(r[x.RDX],8),8),r[x.RCX],r[x.R8])==(
            0x64f01d8,1,0x64f01c0,0x63fe250,0x63fe278)
        self.events.append('once')
        self.fault('once')

    def validate(self,c):
        r,m=self.regs,self.memory
        ctx=r[x.RDI]
        users,house,asset,lots,px,oracle,fill=[m.read(ctx+8*k,8) for k in range(7)]
        assert house==self.h and m.bytes_at(users,40)==b''.join(self.by_side)
        assert m.read(fill,8)==self.fill_ptr
        assert tuple(m.read(k,8) for k in (asset,lots,px,oracle))==(
            self.f.asset,m.read(self.fill_ptr+0x250,8),self.f.price,1234567)
        assert r[x.RSI]==self.nsides
        r[x.RAX]=(self.f.margin>>self.nsides)&1
        self.nsides+=1

    def allocate(self,c):
        r=self.regs
        n=r[x.RDI]
        assert n in (32,64,96,128)
        dst=CLONE+0x800*self.num_allocs
        self.num_allocs+=1
        self.events.append(f'a{n}')
        self.owned[dst]=(None,n)
        r[x.RAX]=dst

    def copy(self,c):
        r,m=self.regs,self.memory
        dst,src,n=(r[k] for k in (x.RDI,x.RSI,x.RDX))
        self.copies[n]+=1
        if dst in self.owned:
            role=int(self.f.side==self.next_leg-1)
            assert self.owned[dst]==(None,n) and src==SOURCE+role*0x400
            assert n==(self.f.maker,self.f.taker)[role]*32
            self.owned[dst]=(101+(src-SOURCE)//0x400,n)
        else:
            assert n in (0x88,0x120,0x238,0x240,0x26e,0x2a8)
            if dst==OUT:assert n==0x2a8
        m.copy(dst,src,n)
        r[x.RAX]=dst

    def free(self,c):
        r=self.regs
        ptr,n,flags=(r[k] for k in (x.RDI,x.RSI,x.RDX))
        assert ptr in self.owned, (hex(ptr),n,flags)
        fee,size=self.owned.pop(ptr)
        assert n==size and not flags and fee is not None
        self.events.append(('r' if self.returned else 'd')+f'{fee}.{n}')

    def resume(self,c):
        assert self.unwinding and self.regs[x.RDI]==EXCEPTION
        raise Resume

    def missing(self,c):
        r,m=self.regs,self.memory
        assert self.f.asset>=20000 and (r[x.RDI],r[x.RSI],m.read(r[x.RDX],2),r[x.RCX],r[x.R8])==(
            0x7d3212,43,0x156,0x648c5f8,0x648b990)
        raise Inject('missing')

    def invalid(self,c):
        assert self.regs[x.RDI] == (0x642f8e8 if self.path==0 else 0x64b65a0)
        assert self.f.price*self.quantity>=H-1
        raise Inject('notional')

    def project(self,base):
        m=self.memory
        def opt(a):
            tag=m.read(a,8)
            assert tag in (0,1)
            return str(m.read(a+8,8)) if tag else '-'
        def leg(a):
            assert m.read(a,8)==1 and m.read(a+0x30,8)==2
            b='-'
            cap=m.read(a+0xb8,8)
            if cap!=H:
                ptr,length,fee=[m.read(a+off,8) for off in (0xc0,0xc8,0xd0)]
                assert cap==length
                if length:
                    assert self.owned.get(ptr)==(fee,length*32)
                    rows=m.bytes_at(ptr,length*32).hex()
                else:
                    assert ptr==8
                    rows=''
                b=f'{fee}:{m.bytes_at(a+0xd8,20).hex()}:{cap}:{length}:{rows}'
            tag=m.read(a+0x10c,1)
            assert tag in (0,1)
            client=m.bytes_at(a+0x10d,16).hex() if tag else '-'
            parts=[m.bytes_at(a+0xf8,20).hex(),(m.read(a+8,8)^H)-H,
                   m.read(a+0xf0,8),opt(a+0x10),client,opt(a+0x20),b]
            return '.'.join(map(str,parts))
        return '/'.join(map(str,[leg(base),leg(base+0x120)]+
             [m.read(base+j,8) for j in range(0x240,0x268,8)]+
             [m.read(base+j,4) for j in range(0x268,0x274,4)]+[m.read(base+0x274,1)]))

    def landing(self,site):
        for item in self.sites:
            if (site-self.entry-item['start_offset']) in range(item['byte_length']):
                pad=int(item['landing_pad'],16)
                if pad:return self.entry+pad
        raise AssertionError(('missing LSDA pad',hex(site)))

    def step(self,row):
        r,m=self.regs,self.memory
        in_step=self.entry<=row.va<self.end
        if row.op in ('call','calli') and in_step:
            self.outer=(row.va,r.copy())
        if row.va==0x421a520:
            self.events.append('s'+m.bytes_at(r[x.RDI],20).hex())
        if row.va in (self.err,self.one,self.pair,self.release,0x44e0810):
            self.destructors[row.va]+=1
            if row.va==0x44e0810:assert m.read(r[x.RDI],2)==0x156
            if row.va==self.err:assert self.f.quote and m.read(r[x.RDI],2)==self.f.quote
        if row.va==self.leg:
            assert self.next_leg in (0,1) and r[x.RDX]==self.next_leg
            self.next_leg+=1
            ctx=r[x.RSI]
            args=[m.read(ctx+8*j,8) for j in range(12)]
            assert m.bytes_at(args[0],40)==b''.join(self.by_side)
            assert (args[1],args[3],args[7],args[11])==(self.h,MAKER,WORLD,TAKER+0x10)
            for j,addr,n in ((4,0x48,8),(5,0x50,8),(8,0x58,8),(9,0,16),(10,0x75,17)):
                assert m.bytes_at(args[j],n)==m.bytes_at(TAKER+addr,n)
            assert m.read(args[2],8)==self.f.asset
            self.quantity=m.read(args[6],8)
            assert self.quantity==min(self.f.lots,self.f.left,self.f.mcap,
                                      self.f.tcap,abs(self.f.pos) if self.f.reduce else MAX)
            assert self.quantity>0
        in_body=in_step or self.leg<=row.va<self.image.fde_ends[self.leg]
        if in_body:
            self.rows[row.va]+=1
            self.hit.add(row.va)
            if row.op in ('call','calli'):self.called[row.va]+=1
        try:
            if row.va==0x4486790:
                self.fill_ptr=r[x.RSI]
                assert r[x.RDI]==self.h
                self.events.append('v'+self.project(self.fill_ptr))
                self.fault('v')
            next_va=super().step(row)
        except Inject as failure:
            site,saved=self.outer
            self.exception=str(failure)
            # Emulate unwinding to this frame only. Restore nonvolatile
            # registers from its call, supply the exception in RAX, and
            # select the landing instruction from the actual LSDA.
            assert not self.unwinding
            self.unwinding=True
            for k in (*x.CALLEE_SAVED,x.RSP):r[k]=saved[k]
            for k in (*x.VOLATILE,x.RDX):r[k]=x.POISON
            r[x.RAX]=EXCEPTION
            next_va=self.landing(site)
            self.pads[site,next_va]+=1
        if in_body and row.op=='jcc':
            self.edges[row.va,next_va]+=1
        return next_va

    def trial(self,f):
        self.setup(f)
        m=self.memory
        try:
            self.run(self.entry,{x.RDI:OUT,x.RSI:f.asset,x.RDX:MAKER,x.RCX:WORLD,
                                 x.R8:TAKER,x.R9:f.left})
        except Resume:
            if f.fault!='-':assert self.exception==f.fault
            else:assert self.exception in ('notional','missing')
            answer='panic'
        else:
            assert f.fault=='-' and not self.unwinding
            reason=m.read(OUT+0x2a0,1)
            reject=m.read(OUT+0x278,8)-H
            left=m.read(OUT+0x298,8)
            fill='-' if m.read(OUT,8)==2 else self.project(OUT)
            answer=f'{reason}:{reject}:{left}:{fill}'
            self.returned=True
            self.run(self.release,{x.RDI:OUT})
        assert self.before==(m.bytes_at(WORLD,0x2800),m.bytes_at(HOUSES,0x4000))
        assert not self.owned
        return answer+' '+','.join(self.events)


def compare(img,lsdas,fixtures,rust):
    inputs=''.join(f.line()+'\n' for f in fixtures)
    expected=subprocess.run([rust],input=inputs,capture_output=True,text=True,check=True).stdout.splitlines()
    assert len(expected)==len(fixtures)
    for idx,path in enumerate(PATHS):
        replay=Replay(img,idx,lsdas)
        for j,(f,expected_line) in enumerate(zip(fixtures,expected)):
            try:
                got=replay.trial(f)
                assert got==expected_line,(got,expected_line)
            except Exception:
                print(idx,j,f,hex(max(replay.rows,default=0)),[hex(k) for k in list(replay.cache)[-7:]])
                raise
        print(hex(path[0]),len(fixtures),replay.steps,len(replay.rows),replay.copies,
              [(hex(s),hex(d),n) for (s,d),n in sorted(replay.pads.items())])


if __name__=='__main__':
    image=x.load_image(expected=SHA)
    compare(image,lsda(image),list(cases()),sys.argv[1])
