"""Compare first-set keys before bulk construction on sorted unique inputs."""
from pathlib import Path
import sys
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'i3928-profile-entry'))
from replay import Search, x, image, base, dump, source, sha256, pack_into, probe
for path in [source,source.parent/'profiles/vote/store/quorum/weighted.rs',here/'probe.rs',here/'check.py']:
    print(path.name,sha256(path.read_bytes()).hexdigest())
for a in (0x36872c0,0x451d640,0x3dd9f10,0x37c9490):
    dump(*image.exact_fde(a))

class Collect(Search):
    def collect(self,data):
        self.setup(data)
        self.real={0x451d640,0x3dd9f10,0x37c9490}
        pc=0x36872c0
        m,r=self.memory,self.regs
        for _ in range(50000):
            if pc==0x451d68a:
                out=r[x.RDI]
            if pc==0x3dd9ffb:
                if not (r[x.RDI]<=16384):
                    raise AssertionError()
                r[x.RAX]=base+32768
                pc+=6
            elif pc==0x451d68f:
                ptr,n=m.read(out+8,8),m.read(out+16,8)
                return m.bytes_at(ptr,n*32).hex() if n else ''
            else:
                pc=self.advance(pc)
        raise AssertionError('collector bound')

def case(height,slots,n=None):
    data=bytearray(24576)
    def node(level,parent,index):
        nonlocal offset,total
        pos=offset
        offset+=480
        size=slots if level==height else 5
        pack_into('<QHH',data,pos+0x160,parent,index,size)
        for i in range(size+1):
            if level:
                child=node(level-1,base+pos,i)
                pack_into('<Q',data,pos+0x170+8*i,child)
            if i<size:
                total+=1
                key=total.to_bytes(2,'big')
                data[pos+32*i:pos+32*i+32]=key+sha256(key).digest()[:30]
        return base+pos
    offset,total=512,0
    root=node(height,0,0)
    pack_into('<4Q',data,0,1<<63,root,height,total if n is None else n)
    return data

cases=[case(h,s) for h,limit in [(0,11),(1,11),(2,6)] for s in range(1,limit+1)]
cases.extend(case(2,2,n) for n in (0,1,5,6,7,35,36,37,71,72,73,106))
for head in range(7):
    for n in range(8):
        d=case(0,7)
        pack_into('<4Q',d,0,7,base+512,head,n)
        for j in range(n):
            pack_into('>Q',d,512+32*((head+j)%7),j)
        cases.append(d)
machine=Collect(image)
bad=[case(0,1,2),case(0,1),case(1,1)]
bad[1][512+0x16a]=12
bad[2][512+0x170:512+0x178]=bytes(8)
actual=probe(b''.join(cases+bad),here)
if not (actual[-3:]==['invalid']*3):
    raise AssertionError()
for i,(d,k) in enumerate(zip(cases,actual[:-3],strict=True)):
    expected=machine.collect(d)
    if not (k==expected):
        raise AssertionError((i,k[:70],expected[:70]))
    print(i,len(k)//64,sha256(bytes.fromhex(k)).hexdigest())
print('matched',len(cases),'invalid storage rejected',len(bad))
for addr,new,i in [(0x3dda0e5,64,95),(0x37c95c2,0x70,11)]:
    changed=Collect(image,{addr:new}).collect(cases[i])
    if not (changed!=actual[i]):
        raise AssertionError()
    print('detected',hex(addr),i,sha256(bytes.fromhex(changed)).hexdigest())
