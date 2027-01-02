"""Interpret the count FDE and both iterator and search pairs inside submission."""
from pathlib import Path
from struct import pack_into,unpack_from
import runpy,sys,io,contextlib
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as capture:
    store=runpy.run_path(str(here.parent/'i3928-profile-store/check.py'))
lines=capture.getvalue().splitlines()
print(*lines[:7],sep='\n')
from check import dump,sha256,source,base,image,x,tree
path=source.parent/'profiles/vote/store/count.rs'
print(path,sha256(path.read_bytes()).hexdigest())
helpers=[(0x4352850,0x4352bc9),(0x37ca060,0x37ca274),(0x37c7030,0x37c7251),
         (0x4552770,0x455293b),(0x35bd570,0x35bd653)]
for a,b in helpers:
    dump(a,b)
key=store['prior']['key']


class Count(store['Store']):
    def select(self,pc):
        if pc==0x368c01e:
            self.real.update(a for a,b in helpers)
            n=unpack_from('<Q',self.arena,56)[0]
            if n:
                self.memory.put_bytes(base+8192,self.arena[4400:4464]*n)
            for _ in range(400000):
                pc=self.advance(pc)
                if pc==0x368c023:
                    self.error+='N'+str(self.regs[x.RAX])
                    return pc
            raise AssertionError('count instruction limit')
        return super().select(pc)

    def advance(self,pc):
        if pc in (0x45527b2,0x455284f,0x4552876,0x45528df,0x455290a,0x35bd5c1):
            row=x.decode(self.read_code,pc)
            if not (row.op=='calli' and self.get(row.a,8)==0x64dfb50):
                raise AssertionError()
            if not (self.regs[x.RDX]==32):
                raise AssertionError()
            a,b=[self.memory.bytes_at(self.regs[i],32) for i in (x.RDI,x.RSI)]
            self.regs[x.RAX]=next((u-v for u,v in zip(a,b) if u!=v),0)&0xffffffff
            return row.next
        return super().advance(pc)


def fixture(outer,inner,kind,k,flags,n=0):
    data=bytearray(store['prior']['build'](0,0,100,2))
    def put(off,*args):
        pack_into('<'+'Q'*len(args),data,107+off,*args)
    def length(at,size):
        pack_into('<H',data,107+at,size)
    def keys(at,values):
        for i,value in enumerate(values):
            data[107+at+i*32:107+at+(i+1)*32]=key(value)
    put(56,n)
    if outer:
        put(24,tree,base+3600,0,3)
        put(3608,70,80,90)
        length(3600+0x21a,3)
        rows=[3696,3736,3776]
    else:
        put(24,4,base+3600,3,3)
        rows=[3752,3608,3656]
        for i,r in enumerate(rows):
            put(r-8,70+10*i)
    for i,r in enumerate(rows):
        if n:
            put(r,n,base+8192,0,n)
        elif inner:
            put(r,tree,base+4400,0,3)
            length(4400+0x2ca,3)
        else:
            put(r,4,base+4400,3,3)
        put(r+32,(flags>>i)&1)
    for i in range(4):
        pair=4400+64*i
        if i==1:
            put(pair,tree,0,12,0)
        elif i==2:
            put(pair,0,8,0,0)
        elif kind<4:
            put(pair,4,base+5200,kind,3)
            for j,v in enumerate([10,k,230]):
                keys(5200+32*((kind+j)%4),[v])
        else:
            put(pair,tree,base+5200,int(kind==5),3)
            if kind==4:
                length(5200+0x16a,3)
                keys(5200,[10,k,230])
            else:
                length(5200+0x16a,1)
                keys(5200,[k])
                put(5200+0x170,base+5700,base+6200)
                for addr,value in [(5700,min(k-1,100)),(6200,max(k+1,100))]:
                    length(addr+0x16a,1)
                    keys(addr,[value])
        put(pair+32,1,base+6900,0,1)
        keys(6900,[100])
    return data


cases=[fixture(o,i,t,k,f) for o in range(2) for i in range(2) for t in range(6)
       for k in [99,100,101] for f in range(8)]
cases.extend(fixture(0,0,0,100,1,n) for n in (2199,2200,2201))
# One separator with one row in each child, including parent links.
def branched(outer,flags):
    data=fixture(outer,not outer,0,100,flags)
    def put(off,*args):
        pack_into('<'+'Q'*len(args),data,107+off,*args)
    def copy(dst,src,n):
        data[107+dst:107+dst+n]=data[107+src:107+src+n]
    root,edge=(3600,0x220) if outer else (4400,0x2d0)
    put(root+edge,base+5500,base+6300)
    for i,node in enumerate((5500,6300)):
        put(node+(0 if outer else 704),base+root)
        pack_into('<HH',data,107+node+edge-8,i,1)
        if outer:
            put(node+8,70+20*i)
            copy(node+96,root+96+i*80,40)
        else:
            copy(node,root+i*128,64)
    pack_into('<H',data,107+root+edge-6,1)
    if outer:
        put(40,1)
        put(root+8,80)
        copy(root+96,root+136,40)
    else:
        for row in [3752,3608,3656]:
            put(row+16,1)
        copy(root,root+64,64)
    return data


cases.extend(branched(o,f) for o in (False,True) for f in range(8))
m=Count(image)
expected=[m.compare(c) for c in cases]
actual=store['probe'](cases,"""Member => {
    let n=u64::from_le_bytes(arena[56..64].try_into().unwrap()) as usize;
    let mut buf=arena.to_vec();
    for _ in 0..n {buf.extend_from_slice(&arena[4400..4464]);}
    let view=|addr:u64| buf.get(addr.checked_sub(0x600000000)? as usize..);
    let header=&buf[24..56];
    print!("N{}",store::pending_votes(header,key,view).unwrap());
    if store::allows_member(header,91,key,view).unwrap(){
        print!("A");
        Some((&mut pending,&mut pair))
    } else {None}
}""")
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(a,e) in enumerate(zip(actual,expected)):
    if not (a==e):
        raise AssertionError((i,a,e))
    print(i,e)
for addr,v in [(0x435294e,0x45),(0x4352abf,0x95),(0x4352b5c,0)]:
    m=Count(image,{addr:v})
    for i,c in enumerate(cases[:576]):
        t=m.compare(c)
        if t!=expected[i]:
            print('detected',hex(addr),v,i,t)
            break
    else:
        raise AssertionError(hex(addr))
print('matched',len(actual),'accepted',sum(t.endswith('/1') for t in actual))
