"""Static #115 caller comparison. Reuse the previous membership fixtures."""
import contextlib, io, runpy, sys
from pathlib import Path
from struct import pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
old=here.parent/'i3928-profile-membership'
with contextlib.redirect_stdout(io.StringIO()) as capture:
    prior=runpy.run_path(str(old/'check.py'))
lines=capture.getvalue().splitlines()
if not (lines[5:]==(old/'offline.log').read_text().splitlines()[5:]):
    raise AssertionError()
print(*lines[:5],lines[-1],sep='\n')
from check import Vote, x, image, base, dump, sha256, source, tree
Member=prior['Member']
path=source.parent/'profiles/vote/store.rs'
print(path,sha256(path.read_bytes()).hexdigest())
dump(0x368b9d0,0x368c5ab)
dump(0x45596d0,0x4559807)
registry=prior['registry']
i=registry.index('{"id":"node115-foundation-map-search-45596d0"')
row=prior['json'].JSONDecoder().raw_decode(registry[i:])[0]
s=row['source']
blob=Path(s['path']).read_bytes()
if s['encoding']=='hex':
    blob=bytes.fromhex(blob.decode())
body=blob[s['offset']:s['offset']+311]
if not (body==image.blob[image.offset(0x45596d0):image.offset(0x4559807)]):
    raise AssertionError()
print(row['id'],311,sha256(body).hexdigest())


class Store(Member):
    def select(self,pc):
        m,r=self.memory,self.regs
        if pc==0x3f0e920:
            r[x.RDI]=base
            m.put_bytes(base+24,self.arena[24:64])
        if pc==0x368bca7:
            self.real.add(0x45596d0)
            return pc
        if pc==0x368c01e:
            if not (r[x.RSI]==0x6468b38):
                raise AssertionError()
            if not (m.bytes_at(m.read(r[x.RDI]+72,8),32)==prior['key'](100)):
                raise AssertionError()
            self.error+='C'
            r[x.RAX]=m.read(base+56,8)
            return pc+5
        if pc==0x368c02f:
            self.error+='A'
            return Vote.select(self,0x368bb78)
        return super().select(pc)


def build(head,index,inner,count):
    data=bytearray(prior['build'](0,0,100,2))
    def put(off,*args):
        pack_into('<'+'Q'*len(args),data,107+off,*args)
    put(56,count)
    def child(off):
        if inner==0:
            put(off,0,8,0,0)
        elif inner==1:
            put(off,4,base+6700,3,2)
        else:
            put(off,tree,0 if inner==2 else base+6500,int(inner>=5),0)
            pack_into('<H',data,107+6500+0x2ca,int(inner==4))
            put(6500+0x2d0,base+7300)
            pack_into('<H',data,107+7300+0x2ca,int(inner==6))
    if head<8:
        put(24,8,base+3600,head,7)
        for i in range(8):
            off=3600+48*((i+head)%8)
            put(off,91+i-index if index!=8 else max(91,87+i))
            if i==(8-head if head>=4 else 4) and index==8 or i==index:
                child(off+8)
    else:
        put(24,tree,base+3600 if head==8 else 0,1,13)
        for off,keys in [(3600,[6]),(4300,range(6)),(5000,range(7,13))]:
            pack_into('<H',data,107+off+0x21a,len(keys))
            for i,k in enumerate(keys):
                put(off+8+8*i,91+k-index)
                if k==index:
                    child(off+96+40*i)
        put(3600+0x220,base+4300,base+5000)
    return data


def probe(cases,gate):
    with TemporaryDirectory() as tmp:
        args=[]
        for name,path,edition in [('node115_validator_epoch_ring',prior['epoch'],'2024'),
                                  ('node115_staking_projection',source,'2021')]:
            lib=tmp+'/lib'+name+'.rlib'
            check_output(['rustc','--edition='+edition,'-O','--crate-name='+name,
                          '--crate-type=rlib',path,'-o',lib])
            args+=['--extern',name+'='+lib]
        driver=(old/'probe.rs').read_text()
        target='Member => Some((&mut pending, &mut pair)),'
        if not (driver.count(target)==1):
            raise AssertionError()
        src=Path(tmp)/'probe.rs'
        src.write_text(driver.replace(target,gate))
        exe=tmp+'/probe'
        check_output(['rustc','--edition=2024','-O',src,*args,'-o',exe])
        return check_output([exe],input=b''.join(cases)).decode().splitlines()


if __name__=='__main__':
    cases=[build(h,i,j,c) for h in range(10) for i in range(-1,14 if h>=8 else 9)
           for j in range(7) for c in (2199,2200,2**64-1)]
    machine=Store(image)
    expected=[machine.compare(c) for c in cases]
    actual=probe(cases,"""Member => {
        if store::allows_entry(&arena[24..56],91,view,||{
            print!("C");
            Ok(u64::from_le_bytes(arena[56..64].try_into().unwrap()))
        }).unwrap() {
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
    for addr,v in [(0x368c025,0x96),(0x368be3c,0x84),(0x368bef5,0x84)]:
        m=Store(image,{addr:v})
        for i,c in enumerate(cases):
            t=m.compare(c)
            if t!=expected[i]:
                print('detected',hex(addr),v,i,t)
                break
        else:
            raise AssertionError(hex(addr))
    print('matched',len(actual),'counts',sum('C' in t for t in actual),
          'accepted',sum(t.endswith('/1') for t in actual))
