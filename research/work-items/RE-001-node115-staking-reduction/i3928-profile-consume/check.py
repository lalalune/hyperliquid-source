"""Replay the caller from profile return to the common normal epilogue."""
from pathlib import Path
from struct import pack, pack_into, unpack_from
from contextlib import redirect_stdout
from hashlib import sha256
from subprocess import check_output
import io, runpy, sys

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
with redirect_stdout(io.StringIO()) as log:
    chain = runpy.run_path(str(here.parent/'i3928-profile-output/chain.py'))
lines = log.getvalue().splitlines()
if not (lines[8:] == (here.parent/'i3928-profile-output/offline.log').read_text().splitlines()[8:]):
    raise AssertionError()
print(*lines[:8],lines[-10],sep='\n')
x, image, Search, leaf, source = (chain[k] for k in ('x','image','Search','leaf','source'))
for f in ['profiles/consume.rs','profile_build/release.rs']:
    print(f,sha256((source.parent/f).read_bytes()).hexdigest())
for a,b in [(0x44d7f10,0x44d83e2),(0x392b930,0x392be20)]:
    chain['dump'](a,b)
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'],text=True).splitlines():
    if line.startswith(('00000000064e8fa8','00000000064df4a0')):
        print(line)
base = leaf-65536
other = leaf+65536
value = bytes(range(32))


class Caller(Search):
    def run(self,data):
        active,response = unpack_from('<QQ',data)
        self.setup(bytes(1024))
        sp = x.STACK_TOP-0x400
        m,r = self.memory,self.regs
        m.put_bytes(other,data[88:88+12288])
        m.put_bytes(leaf,data[88+12288:])
        m.put_bytes(sp+0xd0,data[16:48])
        m.put_bytes(sp+16,data[48:88])
        m.put_bytes(sp+0x190,value)
        m.write(sp+8,8,base+512)
        m.write(base+88,8,active)
        m.statics[0x64df4a0] = 0x635de30
        m.statics[0x64f01d8] = 0
        r[x.RSP],r[x.RBX],r[x.R15] = sp,base+128,base
        r[x.R12],r[x.R13] = active,unpack_from('<Q',data,40)[0]
        self.real = {0x392b930,0x3934540}
        pc,trace = 0x44d800b,''
        for _ in range(100000):
            if pc in (0x393469a,0x3934815,0x393484f):
                if not (r[x.RDX]==0):
                    raise AssertionError()
                if pc!=0x393484f:
                    if not (r[x.R12]==0x635de30):
                        raise AssertionError()
                trace+=f'D{r[x.RDI]:x}/{r[x.RSI]}'
                pc=self.pop() if pc==0x393484f else pc+3
            elif pc==0x44d80c1:
                if not ((r[x.RDI],r[x.RCX],r[x.R8])==(base+512+0x128,base,1)):
                    raise AssertionError()
                trace+=f'S{r[x.RSI]}/'+m.bytes_at(r[x.RDX],33).hex()
                r[x.RAX]=response
                pc+=5
            elif pc==0x44d8105:
                if not ((r[x.RSI],r[x.RCX],r[x.R8])==(base+512+0xf0,1,0)):
                    raise AssertionError()
                if not (m.read(base+88,8)==r[x.RDX]):
                    raise AssertionError()
                trace+=f'N{r[x.RDX]}'
                m.write(r[x.RDI],8,0)
                pc+=5
            elif pc==0x44d832c:
                if not (r[x.RSP]==sp):
                    raise AssertionError()
                return trace+f'={m.read(base+128,2)}/{m.read(base+88,8)}'
            else:
                pc=self.advance(pc)
        raise AssertionError('step bound')


def relocated(data):
    fields,arena = bytearray(data[8:40]),bytearray(data[40:])
    def shift(buf,offset):
        pointer = unpack_from('<Q',buf,offset)[0]
        if pointer:
            pack_into('<Q',buf,offset,pointer+other-leaf)
        return pointer-leaf
    def node(pos,height):
        shift(arena,pos+0x210)
        if height:
            for i in range(unpack_from('<H',arena,pos+0x21a)[0]+1):
                node(shift(arena,pos+0x220+8*i),height-1)
    root = shift(fields,0)
    if root>=0:
        node(root,unpack_from('<Q',fields,8)[0])
    return fields,arena


cases=[]
def add(data,active=0,response=1,candidate=None,flip=None):
    fields,arena=relocated(candidate or data)
    if flip is not None:
        if flip<0:
            fields[flip]^=1
        else:
            arena[flip]^=1
    cases.append(pack('<QQ',active,response)+fields+data[:40]+arena+data[40:])


outputs=[bytes.fromhex(s[7:]) for s in chain['expected'] if s.startswith('return ')]
hits=[s for s in outputs if s[:2]==b'\xa2\x01']
large=max(hits,key=lambda s:unpack_from('<Q',s,24)[0])
for s in outputs:
    if s in hits:
        add(s)
    else:
        add(s,candidate=large)
for active in (0,76,77,78,2**63,2**64-1):
    for response in (0,1,2,2**64-1):
        add(large,active,response)
add(large,flip=-8)
add(large,candidate=hits[0])
# Keep the sequence, change which key is promoted in a two-leaf set.
twelve = next(s for s in hits if unpack_from('<Q',s,24)[0]==12)
alternate = bytearray(twelve)
top = 40+unpack_from('<Q',twelve,8)[0]-leaf
left,right = (40+a-leaf for a in unpack_from('<QQ',twelve,top+0x220))
n = unpack_from('<H',twelve,left+0x21a)[0]
if not (n in (5,6)):
    raise AssertionError()
rows = twelve[left:left+48*n]+twelve[top:top+48]+twelve[right:right+48*(11-n)]
pivot = 11-n
alternate[left:left+48*pivot] = rows[:48*pivot]
alternate[top:top+48] = rows[48*pivot:48*(pivot+1)]
alternate[right:right+48*n] = rows[48*(pivot+1):]
pack_into('<H',alternate,left+0x21a,pivot)
pack_into('<H',alternate,right+0x21a,n)
add(twelve,candidate=alternate)
add(alternate,candidate=twelve)
root=unpack_from('<Q',large,8)[0]-leaf
for pos in (0,root):
    for i in range(48):
        add(large,flip=pos+i)
machine=Caller(image)
expected=[machine.run(c) for c in cases]
actual=sys.modules['replay'].probe(b''.join(cases),here)
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(a,e) in enumerate(zip(actual,expected)):
    if not (a==e):
        raise AssertionError((i,a,e))
    print(i,e)
for at,v,i in [(0x44d8069,56,-1),(0x44d80c9,2,437),(0x392bd64,0,437)]:
    changed=Caller(image,{at:v}).run(cases[i])
    if not (changed!=expected[i]):
        raise AssertionError(hex(at))
    print('detected',hex(at),v,i,changed)
from collections import Counter
print('matched',len(actual),Counter(s.split('=')[1].split('/')[0] for s in actual))
print('submit',sum('S' in s for s in actual),'notify',sum('N' in s for s in actual))
