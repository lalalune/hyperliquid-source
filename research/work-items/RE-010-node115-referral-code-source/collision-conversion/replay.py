"""MIT. Check the collision path against bulk-load operands and sorted ranks."""
from pathlib import Path
from runpy import run_path
from struct import pack,pack_into
from hashlib import sha256
here=Path(__file__).resolve().parent
a=run_path(str(here.parent/'address-index/replay.py'))
bounds=[(0x3c193d0,0x3c1a24b),(0x3ccb770,0x3ccbba4),(0x387feb0,0x388008b),
        (0x3576110,0x3576bdb),(0x364e8b0,0x364ec0b),(0x3dda9c0,0x3ddae58)]
r=a['verify'](bounds,[(0x3c1961a,0x3c19707),(0x3ccb8ad,0x3ccba15),*bounds[2:]],{
0x3c19665:'call 0x3ccb770',0x3c196ec:'call 0x3cc9c90',0x3c196fc:'mov word ptr [rbp], 0xa7',
0x3ccb8d6:'cmp qword ptr [r15 + 0x18], 0x3f',0x3ccb919:'call 0x387feb0',
0x3ccb9fc:'mov qword ptr [r15], r12',0x3ccba10:'movups xmmword ptr [r13], xmm0',
0x387fedc:'call 0x3dda9c0',0x387ff17:'mov edi, 0x458',0x387ff56:'imul rax, r12, 0x68',
0x387ff9b:'call 0x3576110',0x364e92c:'lea rcx, [r13 + 0x68]',0x364e947:'mov rsi, qword ptr [r13 + 0x18]',
0x3576305:'cmp rax, 0xb',0x3576309:'jb 0x3576230',0x3576348:'mov edi, 0x4b8',
0x357636f:'mov qword ptr [rax + 0x458], r14',0x357637f:'mov qword ptr [r14 + 0x370], r15',
0x357639b:'mov edi, 0x458',0x3576445:'movups xmmword ptr [r15 + rdx*4 + 0x378], xmm0',
0x3576486:'mov qword ptr [r15 + rax*8 + 0x460], rbp',0x3576498:'mov word ptr [rbp + 0x454], ax',
0x357672c:'cmp rcx, 5',0x3576730:'jae 0x3576700',0x357676e:'mov word ptr [r12 + 0x456], bp',
0x3576777:'mov word ptr [r13 + 0x456], 5',0x35768b8:'movups xmmword ptr [rbx + rax*4 + 0x378], xmm0'})
limit=r[0x3576305].operands[1].imm
minimum=r[0x357672c].operands[1].imm
seps=list(range(limit,64,limit+1))
seps[-1]=min(seps[-1],63-minimum)
groups=[seps]+[range(l+1,h) for l,h in zip([-1]+seps,seps+[64])]
want=pack('<4Q',1<<63,30,1,64)
for j,group in enumerate(groups):
    node=bytearray(r[0x357639b if j else 0x3576348].operands[1].imm)
    if j:
        pack_into('<Q',node,0x370,30)
        pack_into('<H',node,0x454,j-1)
    else:
        pack_into('<6Q',node,0x458,*range(31,37))
    pack_into('<H',node,0x456,len(group))
    for i,k in enumerate(group):
        pack_into('<20s',node,0x378+20*i,bytes([2*k+1])*20)
        pack_into('<10Q',node,80*i,1,1004+k*8,1,0,4,0,0,0,0,k)
    want+=node
out=a['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8")).splitlines()
assert out==[want.hex()]*64
print('separator ranks',seps,'snapshot',sha256(want).hexdigest())
print('64 collision conversions, 8256 lookups, 320 invalid IDs and 128 earlier rejections passed')
