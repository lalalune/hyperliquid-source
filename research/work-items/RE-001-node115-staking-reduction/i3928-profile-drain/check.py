"""Static replay of both consuming iterators under the publication caller."""
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack_from
import io, runpy, sys

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
prior = here.parent/'i3928-profile-submit'
with redirect_stdout(io.StringIO()) as log:
    sub = runpy.run_path(str(prior/'check.py'))
lines = log.getvalue().splitlines()
if not (lines[2:] == (prior/'offline.log').read_text().splitlines()[2:]):
    raise AssertionError()
print(*lines[:14],lines[-1],sep='\n')
x,image,c = (sub[k] for k in ('x','image','c'))
path = sub['src'].with_name('drain.rs')
print(path,sha256(path.read_bytes()).hexdigest())
for bounds in [(0x3911120,0x39114ca),(0x3909ff0,0x390a332)]:
    c['chain']['dump'](*bounds)
base=0x600040000
tag=1<<63


class Drain(sub['Submit']):
    def advance(self,pc):
        pc=c['Caller'].advance(self,pc)
        if pc != 0x44d80c1:
            if not self.events and pc in (0x393469a,0x3934815,0x393484f):
                self.prefix+=f'D{self.regs[x.RDI]:x}/{self.regs[x.RSI]}'
            return pc
        r,m=self.regs,self.memory
        self.real.update((0x3f0e920,0x3911120,0x3909ff0))
        active=m.read(sub['base']+88,8)
        out=None
        for _ in range(150000):
            if not (m.read(sub['base']+88,8)==active):
                raise AssertionError()
            if pc==0x3f0e952:
                self.events+=f'S{r[x.RDX]}/'+m.bytes_at(r[x.RCX],33).hex()
                m.put_bytes(r[x.RDI],self.records[:64])
                m.put_bytes(base,self.records[64:])
                pc+=5
                continue
            if pc in (0x3911225,0x391124c,0x391134a,0x390a0e5,0x390a108,0x390a1e3,0x3f0e9ff):
                short=pc in (0x3911225,0x391134a,0x390a0e5,0x390a1e3)
                if not ((r[x.RBX] if short else m.read(0x64df4a0,8))==0x635de30):
                    raise AssertionError()
                if not (r[x.RDX]==0):
                    raise AssertionError()
                self.events+=f'R{r[x.RDI]:x}/{r[x.RSI]}'
                pc+=2 if short else 6
                continue
            if pc in (0x3f0ea36,0x3f0eac6):
                out=r[x.RDI]
            if pc in (0x3f0ea3b,0x3f0eacb) and m.read(out,8):
                node,level,index=unpack_from('<QQQ',m.bytes_at(out,24))
                self.events+=f'I{node:x}/{level}/{index}'
            if pc==0x44d80c6:
                return pc
            pc=c['Caller'].advance(self,pc)
        raise AssertionError('step bound')


def fixture(a,b,seed):
    arena=bytearray(65536)
    pos=0
    def record(height,leaf):
        nonlocal pos
        if height==-2:
            return (3,base+64000,2,0)
        if height==-1:
            return (tag,0,998,999)
        def build(h,parent,edge):
            nonlocal pos
            start=pos
            pos+=leaf+96*bool(h)
            if not (pos<=64000):
                raise AssertionError()
            count=(5+(seed+edge+start//16)%7 if parent else
                   (1+seed%4 if h==2 else 1+seed%11 if h else seed%12))
            pack_into('<QHH',arena,start+leaf-16,parent,edge,count)
            total=count
            if h:
                for i in range(count+1):
                    address,n=build(h-1,base+start,i)
                    pack_into('<Q',arena,start+leaf+8*i,address)
                    total+=n
            return base+start,total
        root,total=build(height,0,0)
        return tag,root,height,total
    return pack('<8Q',*record(a,368),*record(b,16))+arena


cases=[(c['cases'][437],fixture(a,b,seed)) for seed in range(12)
       for a in (-2,-1,0,1,2) for b in (-1,0,1,2)]
machine=Drain(image)
expected=[machine.compare(*v) for v in cases]
actual=sys.modules['replay'].probe(b''.join(p[64:]+p[:64]+v for v,p in cases),here)
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(a,e) in enumerate(zip(actual,expected)):
    if not (a==e):
        raise AssertionError((i,a[:500],e[:500]))
    print(i,e)
for addr,v,i in [(0x391130b+1,0x71,12),(0x390a1b0+1,17,2),
                 (0x39113c9+3,8,48),(0x390a251+3,8,41)]:
    changed=Drain(image,{addr:v}).compare(*cases[i])
    if not (changed!=expected[i]):
        raise AssertionError()
    print('detected',hex(addr),v,i,changed)
print('matched',len(actual),'items',sum(s.count('I') for s in actual),
      'releases',sum(s.count('R') for s in actual))
