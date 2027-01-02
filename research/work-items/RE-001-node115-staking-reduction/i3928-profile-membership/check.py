"""Replay active membership in the vote caller. Static analysis only."""
from pathlib import Path
from struct import pack,pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
import sys,json
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-vote'))
from check import Vote,fixture,tree,history,x,base,image,dump,sha256,source
epoch=Path('src/node115-validator-epoch-ring/src/lib.rs')
for path in (epoch,epoch.with_name('membership.rs')):
    print(path,sha256(path.read_bytes()).hexdigest())
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'],text=True).splitlines():
    if line.startswith('00000000064dfb50'):
        print(line)
registry=Path('research/byte-windows.json').read_text()
for start,end in [(0x4551810,0x455192b),(0x4559a60,0x4559c27)]:
    dump(start,end)
    i=registry.index('{"id":"node115-foundation-map-search-'+format(start,'x')+'"')
    row=json.JSONDecoder().raw_decode(registry[i:])[0]
    s=row['source']
    blob=Path(s['path']).read_bytes()
    if s['encoding']=='hex':
        blob=bytes.fromhex(blob.decode())
    body=blob[s['offset']:s['offset']+end-start]
    if not (body==image.blob[image.offset(start):image.offset(end)]):
        raise AssertionError()
    print(row['id'],len(body),sha256(body).hexdigest())


class Member(Vote):
    def compare(self,case):
        self.arena=case[107:]
        self.error=''
        result=self.run(case[:107])
        return self.error+result

    def select(self,pc):
        m,r=self.memory,self.regs
        if pc==0x368b9d0:
            m.put_bytes(history,self.arena[256:288])
            m.put_bytes(base+1200,self.arena[1200:])
            self.real.update([0x4551810,0x4559a60])
        if pc==0x368babc:
            self.error+=f'E{m.read(r[x.RDI],2)}'
            return pc+5
        if pc==0x368bca7:
            return super().select(0x368bb78)
        return pc

    def advance(self,pc):
        if pc in (0x368bdb6,0x4559aa2,0x4559b3e,0x4559b68,0x4559bcb,0x4559bf6):
            ins=x.decode(self.read_code,pc)
            if not (ins.op=='calli' and self.get(ins.a,8)==0x64dfb50):
                raise AssertionError()
            n=self.regs[x.RDX]
            if not (n==32):
                raise AssertionError()
            a,b=[self.memory.bytes_at(self.regs[i],n) for i in (x.RDI,x.RSI)]
            self.regs[x.RAX]=next((u-v for u,v in zip(a,b) if u!=v),0)&0xffffffff
            return ins.next
        return super().advance(pc)


def key(n):
    return bytes([0x80])*31+bytes([n])


def build(outer,inner,k,q):
    arena=bytearray(8192)
    def put(off,*args):
        pack_into('<'+'Q'*len(args),arena,off,*args)
    def node(root,keys,children=()):
        for i,n in enumerate(keys):
            arena[root+32*i:root+32*i+32]=key(n)
        pack_into('<H',arena,root+0x482,len(keys))
        if children:
            put(root+0x488,*(base+c for c in children))
    if outer<2:
        put(256,4,base+1200,3,3)
        for i,n in enumerate([76,77+outer,79]):
            put(1200+56*((i+3)%4),n)
        selected=1208
    else:
        put(256,tree,base+1200,0,3)
        put(1200+0x218,76,77+(outer-2),79)
        pack_into('<H',arena,1200+0x272,3)
        selected=1248
    if inner<8:
        put(selected,8,base+2048,inner,7)
        stale=2048+104*((inner+7)%8)
        arena[stale:stale+32]=key(255)
        for i in range(7):
            off=2048+104*((inner+i)%8)
            arena[off:off+32]=key(30*i+10)
    elif inner==8:
        put(selected,tree,base+2048,1,13)
        node(2048,[100],[3600,5200])
        node(3600,range(10,100,15))
        node(5200,range(115,205,15))
    elif inner==9:
        put(selected,tree,0,33,0)
    else:
        put(selected,0,8,0,0)
    return fixture(1,q,0,1)[:75]+key(k)+arena


cases=[build(o,i,k,q) for o in (0,2) for i in range(11)
       for k in [0,*range(10,201,15),99,101,255] for q in [0,2]]
cases.extend(build(o,0,100,2) for o in (1,3))
for i in (0,4,8):
    for byte in range(31):
        case=bytearray(build(0,i,100,2))
        case[75+byte]^=1
        cases.append(case)
machine=Member(image)
expected=[machine.compare(c) for c in cases]
with TemporaryDirectory() as tmp:
    args=[]
    for name,path,edition in [('node115_validator_epoch_ring',epoch,'2024'),
                              ('node115_staking_projection',source,'2021')]:
        lib=tmp+'/lib'+name+'.rlib'
        check_output(['rustc','--edition='+edition,'-O','--crate-name='+name,
                      '--crate-type=rlib',path,'-o',lib])
        args+=['--extern',name+'='+lib]
    exe=tmp+'/probe'
    check_output(['rustc','--edition=2024','-O',here/'probe.rs',*args,'-o',exe])
    actual=check_output([exe],input=b''.join(cases)).decode().splitlines()
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(a,e) in enumerate(zip(actual,expected)):
    if not (a==e):
        raise AssertionError((i,a,e))
    print(i,e)
for addr,v in [(0x368bca2,0x84),(0x368bab5,156),(0x368bdef,0x85)]:
    m=Member(image,{addr:v})
    for i,c in enumerate(cases):
        result=m.compare(c)
        if result!=expected[i]:
            print('detected',hex(addr),v,i,result)
            break
    else:
        raise AssertionError(hex(addr))
print('matched',len(actual),'inserts',sum('I' in t for t in actual),'accepted',sum(t.endswith('/1') for t in actual))
