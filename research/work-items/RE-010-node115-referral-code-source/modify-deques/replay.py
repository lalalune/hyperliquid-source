"""MIT. Verify nonzero mode and compare the two physical rings."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from struct import pack

here = Path(__file__).resolve().parent
prior = run_path(str(here.parent/'initial-deques/replay.py'))
base = prior['base']
r = base['verify']([(0x3c193d0,0x3c1a24b)],[
    (0x3c193e1,0x3c1942f),(0x3c19648,0x3c19653),(0x3c1967f,0x3c19772),
    (0x3c19985,0x3c199e7),(0x3c19aed,0x3c19b82),(0x3c1a11c,0x3c1a122)],{
    0x3c193e1:'mov rbx, r9',0x3c193fa:'je 0x3c19460',0x3c193fc:'cmp r12, 0x64',
    0x3c19400:'ja 0x3c19648',0x3c1941c:'call 0x3ccb770',0x3c19429:'jne 0x3c1967f',
    0x3c19648:'mov word ptr [rbp], 0xa4',0x3c196ec:'call 0x3cc9c90',
    0x3c196fa:'jne 0x3c19707',0x3c196fc:'mov word ptr [rbp], 0xa7',
    0x3c19759:'mov r13, rbx',0x3c19985:'mov r13, rbx',
    0x3c199d4:'mov qword ptr [rsp + 0x1d8], r13',
    0x3c19af8:'call 0x4548960',0x3c19b6e:'call 0x45479a0',
    0x3c1a11c:'mov word ptr [rbp], 0x1a2'})
quota = r[0x3c199d4].operands[0].mem.disp-r[0x3c19991].operands[0].mem.disp
assert quota == 72
left = prior['ring'](0,104,16)
right = prior['ring'](0,48,24)
out = prior['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
strings = b''
for i,line in zip(range(64),out.splitlines(),strict=True):
    user = bytes([37*i%67])*20
    code = b'' if not i else ('é'*50 if i==1 else f'k{53*i%67:02}').encode()
    n = len(code)
    key,val = (1000+256*i,1128+256*i) if n else (1,1)
    value = pack('<9Q',n,val,n,0,4,0,0,0,0)
    assert len(value)==quota
    next(left)
    next(right)
    a,x = left.send((user,user+bytes(4)+value+pack('<Q',2**64-1-i)))
    b,y = right.send((code,pack('<3Q',n,key,n)+user+bytes(4)))
    strings += code*2
    assert bytes.fromhex(line)==a+b+x+y+strings,i
print('modify paired snapshots 64 length errors 65 occupied 64 collisions 63 aliases 63 threshold stops 1')
print('modify output',sha256(out.encode()).hexdigest())
