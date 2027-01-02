"""Interpret the submission wrapper inline between equality and publication."""
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import io, runpy, sys

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
prior = here.parent/'i3928-profile-consume'
with redirect_stdout(io.StringIO()) as log:
    c = runpy.run_path(str(prior/'check.py'))
lines = log.getvalue().splitlines()
if not (lines[2:] == (prior/'offline.log').read_text().splitlines()[2:]):
    raise AssertionError()
print(*lines[:11], *lines[-2:], sep='\n')
x, image, base = (c[k] for k in ('x','image','base'))
src = c['source'].parent/'profiles/submit.rs'
print(src,sha256(src.read_bytes()).hexdigest())
c['chain']['dump'](0x3f0e920,0x3f0eb08)
for line in lines:
    if line.startswith(('0x44d80c1 ', '00000000064df4a0')):
        print(line)


class Submit(c['Caller']):
    def compare(self, data, records):
        self.events = ''
        self.prefix = ''
        self.records = records
        trace = super().run(data)
        if not (trace.startswith(self.prefix)):
            raise AssertionError()
        return self.prefix + self.events + trace[len(self.prefix):]

    def advance(self, pc):
        pc = super().advance(pc)
        if not self.events and pc in (0x393469a,0x3934815,0x393484f):
            self.prefix+=f'D{self.regs[x.RDI]:x}/{self.regs[x.RSI]}'
        if pc != 0x44d80c1:
            return pc
        r,m = self.regs,self.memory
        self.real.add(0x3f0e920)
        epoch = r[x.RSI]
        active = m.read(base+88,8)
        pc = super().advance(pc)
        seen = set()
        for _ in range(500):
            if not (m.read(base+88,8)==active):
                raise AssertionError()
            if pc == 0x3f0e952:
                if not ((r[x.RSI],r[x.RDX],r[x.R8],r[x.R9])==(base+512+0x128,epoch,base,1)):
                    raise AssertionError()
                self.events+=f'S{epoch}/'+m.bytes_at(r[x.RCX],33).hex()
                m.put_bytes(r[x.RDI],self.records)
                pc+=5
            elif pc == 0x3f0e9ff:
                if not (r[x.RDX]==0 and m.read(0x64df4a0,8)==0x635de30):
                    raise AssertionError()
                self.events+=f'B{r[x.RDI]}/{r[x.RSI]}'
                pc+=6
            elif pc in (0x3f0ea36,0x3f0eac6):
                a=r[x.RSI]
                if pc not in seen:
                    tag=m.read(a,8)
                    if not (tag==m.read(a+32,8) and tag in (0,1)):
                        raise AssertionError()
                    count=m.read(a+64,8)
                    root=height=0
                    if tag:
                        if not (m.bytes_at(a,32)==m.bytes_at(a+32,32)):
                            raise AssertionError()
                        if not (m.read(a+8,8)==0):
                            raise AssertionError()
                        root,height=unpack_from('<QQ',m.bytes_at(a+16,16))
                    self.events+=f'T{int(pc==0x3f0eac6)}/{root}/{height}/{count}'
                    seen.add(pc)
                m.write(r[x.RDI],8,0)
                pc+=5
            elif pc == 0x44d80c6:
                if not (r[x.RDX]==epoch):
                    raise AssertionError()
                return pc
            else:
                pc=super().advance(pc)
        raise AssertionError('step bound')


tree=1<<63
first=[(tree+1,9,8,7),(0,123,9,9),(1,456,0,1),(37,789,0,3),
       (tree,0,8,9),(tree,111,0,6),(tree,222,1,14)]
second=[(0,4,5,6),(tree,0,7,8),(tree,333,0,5),(tree,444,2,99)]
pairs=[pack('<8Q',*a,*b) for a in first for b in second]
cases=[(c['cases'][437],p) for p in pairs]
cases.extend((v,pairs[i%len(pairs)]) for i,v in enumerate(c['cases']))
machine=Submit(image)
expected=[machine.compare(*v) for v in cases]
actual=sys.modules['replay'].probe(b''.join(p+v for v,p in cases),here)
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(a,e) in enumerate(zip(actual,expected)):
    if not (a==e):
        raise AssertionError((i,a,e))
    print(i,e)
for addr,v,i in [(0x3f0e964,0x74,0),(0x3f0e9fc,4,8),(0x3f0ea4c,0x84,7)]:
    changed=Submit(image,{addr:v}).compare(*cases[i])
    if not (changed!=expected[i]):
        raise AssertionError()
    print('detected',hex(addr),v,i,changed)
print('matched',len(actual),*(sum(k in s for s in actual) for k in ('S','B','T0','T1','N')))
