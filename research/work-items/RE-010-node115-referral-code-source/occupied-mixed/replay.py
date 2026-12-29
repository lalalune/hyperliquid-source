"""MIT. Continue collision-conversion and modify-trees Rust probes."""
from pathlib import Path
from runpy import run_path
from struct import pack, pack_into
from hashlib import sha256
from contextlib import redirect_stdout
from io import StringIO

here=Path(__file__).resolve().parent
with redirect_stdout(StringIO()):
    prior=run_path(str(here.parent/'collision-conversion/replay.py'))
a=prior['a']
common=a['common']
print(common['digest'],common['cs'].__version__,a['sp'].check_output(['rustc','-V'],text=True).strip())
print('collision conversion replay passed',prior['seps'])
def extend(folder,stop,tail):
    src=(here.parent/folder/'probe.rs').read_text(encoding="utf-8")
    assert src.count(stop)==1
    head=src.split(stop)[0]
    if folder=='modify-trees':
        head+='        let _ = prior;\n    }\n'
    return head+(here/tail).read_text(encoding="utf-8")+('\n}\n}\n' if folder=='collision-conversion' else '\n}\n')
src=extend('collision-conversion','        for b in &state[248..280]', 'mixed.rs')
out=common['run_probe'](src)
r=a['verify']([(0x3c193d0,0x3c1a24b),(0x3ccb770,0x3ccbba4)],[
 (0x3c1941c,0x3c19460),(0x3ccba36,0x3ccbabc),
 (0x3c197af,0x3c198e4),(0x3c19936,0x3c19985),(0x3c19bf9,0x3c19c37)],{
 0x3c1941c:'call 0x3ccb770',0x3c19442:'je 0x3c19772',
 0x3c19450:'lea rax, [rax + rax*4]',0x3c19454:'shl rax, 4',
 0x3c19458:'add r13, rax',0x3c1945b:'jmp 0x3c197af',
 0x3ccba36:'movzx eax, word ptr [r13 + 0x456]',0x3ccba58:'mov r14d, 0x378',
 0x3ccbaaf:'mov r13, qword ptr [r13 + rbp*8 + 0x458]',
 0x3c19813:'movzx edx, word ptr [rcx + 0x1ee]',0x3c1981f:'lea r13, [rcx + 0xfc]',
 0x3c19879:'add r13, 0x14',0x3c1989c:'je 0x3c19936',
 0x3c198d7:'mov rcx, qword ptr [rcx + rbp*8 + 0x1f0]',
 0x3c1996f:'je 0x3c19bf9',0x3c1997a:'mov word ptr [rbp], 0xa7',
 0x3c19c1a:'jne 0x3c19cdc',0x3c19c32:'call 0x39023e0'})
assert r[0x3c1981f].operands[1].mem.disp+r[0x3c19879].operands[1].imm==0x110
tree=bytearray(prior['want'][32:])
for j,group in enumerate(prior['groups']):
    for i,k in enumerate(group):
        start=(0 if j==0 else 0x4b8+(j-1)*0x458)+80*i
        pack_into('<3Q',tree,start,3,4128+256*k,3)
        pack_into('<2Q',tree,start+64,0,2**64-1-k)
lines=out.splitlines()
assert len(lines)==64
for h,line in enumerate(lines):
    keys=[bytes([2*i+1]) for i in range(64)]
    head=h
    for i in range(64):
        pos=keys.index(bytes([2*i+1]))
        keys.pop(pos)
        name=f'z{i:02}'.encode()
        keys=sorted(keys+[name])
        head=(head+int(pos<32)-int(keys.index(name)<32))%64
    rows=[pack('<3Q20s4x',3,4000+256*i,3,bytes([2*i+1])*20) for i in range(64)]
    want=prior['want'][:32]+pack('<4Q',64,24,head,64)+tree+b''.join(rows[-head:]+rows[:-head])
    assert bytes.fromhex(line)==want,h
print('64 mixed snapshots 4096 writes and 4096 owner rejections',sha256(out.encode()).hexdigest())
src=extend('modify-trees','        if i == 64 || (i + 1)', 'trees.rs')
print(common['run_probe'](src).strip())
