"""Static weighted-vote differential. Only the Rust probe runs natively."""
from pathlib import Path
import contextlib,io,runpy,sys
from struct import pack,pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
prior=here.parent/'i3928-profile-submit-vote'
with contextlib.redirect_stdout(io.StringIO()) as log:
    old=runpy.run_path(str(prior/'check.py'))
lines=log.getvalue().splitlines()
if not (lines[7:]==(prior/'offline.log').read_text().splitlines()[7:]):
    raise AssertionError()
print(*lines[:10],lines[-1],sep='\n')
from check import x,base,pair,history,image,source,dump,sha256
weight=Path('src/node115-staking-weight-comparison/lib.rs')
for p in [weight,source,here/'probe.rs',source.parent/'profiles/vote/store/quorum.rs',
          source.parent/'profiles/vote/store/quorum/weighted.rs']:
    print(p.relative_to(here) if p.is_absolute() else p,sha256(p.read_bytes()).hexdigest())
bodies={0x36872c0:0x36874d1,0x36c7f70:0x36c8424,0x3bcb550:0x3bcb6b7,
        0x3dd9480:0x3dd99d3,0x4351de0:0x4351f56,0x422e0f0:0x422e273,
        0x4351520:0x43516c2,0x37c9490:0x37c96b1,0x455abb0:0x455ad9c}
for start,end in bodies.items():
    dump(start,end)

class Weighted(old['Flow']):
    def compare(self,data):
        self.bits=[]
        result=super().compare(data)
        if not self.bits:
            return result
        if not ('I' in result):
            raise AssertionError()
        if len(self.bits)==2:
            result=result[:65]+self.bits[1]+result[65:]
        return self.bits[0]+result

    def select(self,pc):
        if pc not in (0x368c0cb,0x368c114):
            return super().select(pc)
        self.real.update(bodies)
        end=pc+5
        m,r=self.memory,self.regs
        pc=self.advance(pc)
        for _ in range(20000):
            a,b,c=[r[i] for i in (x.RDI,x.RSI,x.RDX)]
            if pc==end:
                self.bits.append(f'Q{epoch}/{r[x.RAX]&255}')
                return pc
            if pc==0x3687391:
                if not (m.read(b,8)==2):
                    raise AssertionError()
                keys=[]
                for at in (8,24):
                    start,stop=m.read(b+at,8),m.read(b+at+8,8)
                    keys.extend(m.bytes_at(j,32) for j in range(start,stop,32))
                if not (keys==sorted(set(keys)) and len(keys)<=4):
                    raise AssertionError()
                root=base+4096 if keys else 0
                if keys:
                    m.put_bytes(root,b''.join(keys))
                    m.write(root+0x16a,2,len(keys))
                m.put_bytes(a,pack('<3Q',root,0,len(keys)))
            elif pc==0x36873a0:
                if not (a==history):
                    raise AssertionError()
                epoch=b
                pc=self.advance(pc)
                continue
            elif pc==0x3dd968b:
                if not (280<=a<=1024):
                    raise AssertionError()
                r[x.RAX]=base+5120
                pc+=6
                continue
            elif pc in (0x3bcb65e,0x3bcb5b8,0x3bcb62a):
                # Unique, sorted input. Sorting, dedup and zero rotation are identities.
                if pc==0x3bcb65e:
                    if not (a==base+5120 and b==7):
                        raise AssertionError()
                    keys=[m.bytes_at(a+40*i,32) for i in range(b)]
                    if not (keys==sorted(set(keys))):
                        raise AssertionError()
                if pc==0x3bcb62a:
                    if not (b==0):
                        raise AssertionError()
            elif pc==0x36c834b:
                if not (a==base+5120):
                    raise AssertionError()
                pc+=6
                continue
            elif pc in (0x36873ac,0x36874a2):
                pass
            elif pc==0x455ac9e or 0x455abb0<=pc<0x455ad9c and self.read_code(pc,2)==b'\xff\x15':
                ins=x.decode(self.read_code,pc)
                if not (self.get(ins.a,8)==0x64dfb50 and c==32):
                    raise AssertionError()
                u,v=m.bytes_at(a,c),m.bytes_at(b,c)
                r[x.RAX]=((u>v)-(u<v))&0xffffffff
                pc=ins.next
                continue
            else:
                pc=self.advance(pc)
                continue
            pc+=5
        raise AssertionError('quorum step bound')

def probe(cases,opt):
    with TemporaryDirectory() as tmp:
        args=[]
        for name,path,ed in [('node115_validator_epoch_ring',old['prior']['epoch'],'2024'),
                             ('node115_staking_projection',source,'2021'),
                             ('node115_staking_weight_comparison',weight,'2024')]:
            lib=tmp+'/lib'+name+'.rlib'
            check_output(['rustc','-Copt-level='+opt,'--edition='+ed,'--crate-name='+name,'--crate-type=rlib',path,'-o',lib])
            args+=['--extern',name+'='+lib]
        check_output(['rustc','-Copt-level='+opt,'--edition=2024',here/'probe.rs',*args,'-o',tmp+'/probe'])
        return check_output([tmp+'/probe'],input=b''.join(cases)).decode().splitlines()

def fixture(state,head,k,weights):
    data=old['fixture'](state,head,0,k,0,1)
    for i,(a,b) in enumerate(weights):
        at=107+2048+104*((5+i)%8)+32
        nested=6000+96*i
        pack_into('<4Q',data,at,3,base+nested,2,2)
        for j,n in [(2,a),(0,b),(1,999)]:
            pack_into('<Q',data,107+nested+32*j+24,n)
    return data

limit=(1<<64)-1
groups=[[(i,0) for i in row] for row in [[1]*7,[0]*7,[1,2,0,0,0,0,0],[3,1,0,0,0,0,0],
    [1,3,0,0,0,0,0],[limit,1,0,0,0,0,0],[0,limit,0,1,0,0,0],[0,0,1,1,0,0,1]]]
groups.extend([[(limit,1),(i,0)]+[(0,0)]*5 for i in (0,1)])
cases=[fixture(state,h,k,w) for w in groups for state in (4,3) for h in range(4)
       for k in (10,40,70,130,190,101)]
for w in groups:
    for h in range(4):
        case=fixture(4,h,10,w)
        case[107+3200+32*h+31]=41
        cases.append(case)
for n in range(3):
    for w in groups:
        case=fixture(4,3,10,w)
        case[107+792]=n
        cases.append(case)
machine=Weighted(image)
actual=probe(cases,'3')
if not (actual==probe(cases,'0')):
    raise AssertionError()
for i,(data,result) in enumerate(zip(cases,actual,strict=True)):
    expected=machine.compare(data)
    if not (result==expected):
        raise AssertionError((i,result,expected))
    print(i,result)
print('matched',len(actual),'accepted',sum('/1:' in t for t in actual))
for addr,new,i in [(0x422e24e,4,96),(0x4351e49,0x43,384),(0x422e169,0,432),
                   (0x4351693,24,96)]:
    changed=Weighted(image,{addr:new}).compare(cases[i])
    if not (changed!=actual[i]):
        raise AssertionError((hex(addr),i))
    print('detected',hex(addr),new,i,changed)
