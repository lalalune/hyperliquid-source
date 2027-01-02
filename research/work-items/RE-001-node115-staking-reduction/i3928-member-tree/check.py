"""Static #115 active tree materialization and final decision."""
from pathlib import Path
import sys
from struct import pack_into
from tempfile import TemporaryDirectory
from subprocess import check_output
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-entry'))
from replay import Search, x, image, base, dump, source, sha256
weight=Path('src/node115-staking-weight-comparison/lib.rs')
for p in (source,weight,source.parent/'profiles/vote/store/quorum/weighted.rs',here/'check.py',here/'probe.rs'):
    print(p.name,sha256(p.read_bytes()).hexdigest())
bodies=(0x36c7f70,0x4551810,0x3bcb550,0x3dd9480,0x37c5530,0x4351de0,
        0x422e0f0,0x4351520,0x37c9490,0x455abb0)
for a in bodies:
    dump(*image.exact_fde(a))

class Predicate(Search):
    def run(self,data):
        self.setup(data)
        self.real=set(bodies)
        m,r=self.memory,self.regs
        r[x.RSI],r[x.RDX]=77,base+128
        pc=0x36c7f70
        for _ in range(30000):
            a,b,c=[r[i] for i in (x.RDI,x.RSI,x.RDX)]
            if not pc:
                if not (r[x.RSP]==x.STACK_TOP):
                    raise AssertionError()
                return rows.hex()+'/'+str(r[x.RAX]&255)
            if pc==0x3dd968b:
                if not (40<=a<=1024):
                    raise AssertionError()
                r[x.RAX]=base+8192
                pc+=6
            elif pc==0x3bcb595:
                result=r[x.RSP]+8
                ptr,n=m.read(result+8,8),m.read(result+16,8)
                rows=m.bytes_at(ptr,n*40) if n else b''
                keys=[rows[i:i+32] for i in range(0,len(rows),40)]
                if not (keys==sorted(set(keys)) and n<=20):
                    raise AssertionError()
                pc=self.advance(pc)
            elif pc in (0x3bcb65e,0x3bcb5b8,0x3bcb62a):
                if pc==0x3bcb62a:
                    if not (b==0):
                        raise AssertionError()
                pc+=5
            elif pc==0x36c834b:
                if not (a==base+8192):
                    raise AssertionError()
                pc+=6
            elif pc==0x455ac9e or 0x455abb0<=pc<0x455ad9c and self.read_code(pc,2)==b'\xff\x15':
                ins=x.decode(self.read_code,pc)
                if not (self.get(ins.a,8)==0x64dfb50 and c==32):
                    raise AssertionError()
                u,v=m.bytes_at(a,c),m.bytes_at(b,c)
                r[x.RAX]=((u>v)-(u<v))&0xffffffff
                pc=ins.next
            else:
                pc=self.advance(pc)
        raise AssertionError('predicate step bound')

def key(i):
    return bytes([i])+sha256(bytes([i])).digest()[:31]

def case(n,mode,selected):
    data=bytearray(8192)
    def put(at,*values):
        pack_into('<'+'Q'*len(values),data,at,*values)
    put(0,1,base+64,0,1)
    put(64,77,1<<63,base+1024,int(n>11),n)
    put(128,base+256,0,len(selected))
    pack_into('<H',data,256+0x16a,len(selected))
    for j,i in enumerate(selected):
        data[256+j*32:288+j*32]=key(i)
    def node(pos,start,size,edge=None):
        pack_into('<HH',data,pos+0x480,edge or 0,size)
        if edge is not None:
            put(pos+0x160,base+1024)
        for j in range(size):
            i=start+j
            data[pos+32*j:pos+32*j+32]=key(i)
            raw=5120+i*96
            put(pos+0x168+72*j,3,base+raw,2,2)
            a,b=[(1,0),(i,i*i),(int(i==7)*100,1),
                 ((1<<64)-1 if i==7 else 0,int(i==7)),
                 ((1<<64)-1 if i==7 else 1,0)][mode]
            put(raw+88,a)
            put(raw+24,b)
            put(raw+56,999)
    if n<=11:
        node(1024,1,n)
    else:
        pivot=1+n//2
        node(1024,pivot,1)
        put(1024+0x488,base+2304,base+3584)
        node(2304,1,pivot-1,0)
        node(3584,pivot+1,n-pivot,1)
    return data

def probe(data,opt):
    with TemporaryDirectory() as tmp:
        args=[]
        for name,path,ed in [('node115_staking_projection',source,'2021'),
                             ('node115_staking_weight_comparison',weight,'2024')]:
            lib=tmp+'/lib'+name+'.rlib'
            check_output(['rustc','-Copt-level='+opt,'--edition='+ed,'--crate-name='+name,'--crate-type=rlib',path,'-o',lib])
            args+=['--extern',name+'='+lib]
        check_output(['rustc','-Copt-level='+opt,'--edition=2024',here/'probe.rs',*args,'-o',tmp+'/probe'])
        return check_output([tmp+'/probe'],input=data).decode().splitlines()

cases=[case(n,mode,keys) for n in range(1,21) for mode in range(5)
       for keys in [[],[7],[1,2,3,4,5,6,7,8,9,10,11],[1,7,18,240]]]
cases.append(case(0,0,[1]))
empty=case(9,1,[1])
pack_into('<Q',empty,80,0)
cases.append(empty)
bad=[case(13,0,[1]),case(2,1,[1]),case(8,2,[3])]
pack_into('<Q',bad[0],1024+0x490,0)
bad[1][1056:1088]=key(1)
pack_into('<H',bad[2],1024+0x482,12)
data=b''.join(cases+bad)
actual=probe(data,'3')
if not (actual==probe(data,'0')):
    raise AssertionError()
if not (actual[-3:]==['invalid']*3):
    raise AssertionError()
machine=Predicate(image)
for i,(case_data,result) in enumerate(zip(cases,actual[:-3],strict=True)):
    expected=machine.run(case_data)
    if not (result==expected):
        raise AssertionError((i,result[-100:],expected[-100:]))
    print(i,sha256(bytes.fromhex(result[:-2])).hexdigest(),result[-1])
print('matched',len(cases),'true',sum(v.endswith('/1') for v in actual),'invalid',len(bad))
for addr,new,i in [(0x37c5713,0x68+8,249),(0x37c5708,4,25),(0x4351e49,0x43,253)]:
    changed=Predicate(image,{addr:new}).run(cases[i])
    if not (changed!=actual[i]):
        raise AssertionError()
    print('detected',hex(addr),i,sha256(changed.encode()).hexdigest())
