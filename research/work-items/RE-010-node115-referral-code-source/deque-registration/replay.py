"""MIT. Independent flat insertion and rotation oracle, static #115 only."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from struct import pack
import subprocess as sp

here = Path(__file__).resolve().parent
base = run_path(str(here.parent/'address-index/replay.py'))
helpers = [(0x4548960,0x4548aa0),(0x45479a0,0x4547aca)]
r = base['verify'](helpers+[(0x3c193d0,0x3c1a24b),(0x457adf0,0x457b026),(0x4579e10,0x457a106)],
    helpers+[(0x3c19aed,0x3c19b82)],{
    0x3c19af8:'call 0x4548960',0x3c19b6e:'call 0x45479a0',
    0x454896b:'mov r8, qword ptr [rdi + 0x18]',0x4548972:'ja 0x4548a6c',
    0x4548984:'jne 0x4548996',0x4548996:'sub r8, r15',0x454899d:'cmp r8, r15',
    0x45489a0:'jae 0x45489ed',0x45489d1:'call 0x457adf0',0x45489d6:'inc qword ptr [r14 + 0x18]',
    0x45489ed:'lea rax, [rdx - 1]',0x45489fb:'mov qword ptr [r14 + 0x10], rcx',
    0x4548a06:'call 0x457adf0',0x4548a0b:'inc qword ptr [r14 + 0x18]',
    0x4548a22:'imul rax, r15, 0x68',0x4548a2e:'mov qword ptr [rax + 0x60], rcx',
    0x45479ab:'mov r8, qword ptr [rdi + 0x18]',0x45479b2:'ja 0x4547a90',
    0x45479c4:'jne 0x45479d6',0x45479d6:'sub r8, r15',0x45479dd:'cmp r8, r15',
    0x45479e0:'jae 0x4547a2d',0x4547a11:'call 0x4579e10',0x4547a16:'inc qword ptr [r14 + 0x18]',
    0x4547a2d:'lea rax, [rdx - 1]',0x4547a3b:'mov qword ptr [r14 + 0x10], rcx',
    0x4547a46:'call 0x4579e10',0x4547a4b:'inc qword ptr [r14 + 0x18]',
    0x4547a62:'lea rax, [r15 + r15*2]',0x4547a66:'shl rax, 4',
})
for lo,hi in [(0x457ae46,0x457ae65),(0x4579e6d,0x4579e9b)]:
    r.update(base['common']['decode'](lo,hi))
base['common']['check'](r,{0x457ae46:'imul rbx, r15, 0x68',0x4579e6d:'shl rax, 4',0x4579e71:'lea rbx, [rax + rax*2]'})
rel = sp.check_output(['readelf','-rW',base['elf']],text=True)
line = next(x for x in rel.splitlines() if x.startswith('00000000064df568 '))
assert 'memmove@' in line
print(line.rstrip())
for a in (0x457ae5f,0x4579e95):
    assert a+r[a].size+r[a].operands[0].mem.disp == 0x64df568

def ring(cap,h,items,pos,item,slot):
    # JAE after comparing suffix length against prefix length.
    if len(items)-pos >= pos:
        h = (h-1)%cap
    items.insert(pos,item)
    header = pack('<4Q',cap,slot,h,len(items))
    items.extend([bytes([0xdd if slot==1 else 0xee])*len(item)]*(cap-len(items)))
    return header,b''.join(items[-h:]+items[:-h])

def expected():
    for cap in [*range(1,10),64,65]:
        for n in (range(cap) if cap<64 else [cap-1]):
            for head in (range(cap) if cap<64 else [0,1,31,63]):
                for pos in range(n+1):
                    if n==64:
                        yield 'conversion'
                        continue
                    user = bytes([2*pos])*20
                    a = [bytes([2*i+1])*104 for i in range(n)]
                    b = [pack('<3Q',1,10000+i,1)+bytes([2*i+1])*24 for i in range(n)]
                    x = user+bytes(4)+pack('<10Q',1,2000,1,0,4,0,0,0,0,0)
                    y = pack('<3Q',1,1000,1)+user+bytes(4)
                    ha,sa = ring(cap,head,a,pos,x,1)
                    hb,sb = ring(cap,cap-head-1,b,n-pos,y,2)
                    yield (ha+hb+sa+sb+bytes([2*(n-pos)])*2).hex()

out = base['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
actual = out.splitlines()
for i,(a,b) in enumerate(zip(actual,expected(),strict=True)):
    assert a == b,i
print('paired inserts',len(actual)-actual.count('conversion'),'conversion exits',actual.count('conversion'))
print('all outputs',sha256(out.encode()).hexdigest())
