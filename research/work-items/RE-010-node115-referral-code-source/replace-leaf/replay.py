"""MIT. Reconstruct both indexes independently as ordered runs per level."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import unpack_from

here = Path(__file__).resolve().parent
with redirect_stdout(StringIO()):
    prior = run_path(str(here.parent/'modify-trees/replay.py'))
base, common = prior['base'], prior['common']
print(common['digest'],common['cs'].__version__,base['sp'].check_output(['rustc','-V'],text=True).strip())
print('modify-trees replay passed')
rel=next(x for x in base['sp'].check_output(['readelf','-rW',base['elf']],text=True).splitlines()
         if x.startswith('00000000064df568 '))
assert 'memmove@' in rel
print(rel.rstrip())
r=base['verify']([(0x3c193d0,0x3c1a24b),(0x39023e0,0x390253f),(0x3712e80,0x3712f7b),
                   (0x35b8dd0,0x35b90b6),(0x35a2640,0x35a325d)],[
    (0x3c19c20,0x3c19c6d),(0x390240f,0x3902519),(0x3712e91,0x3712ed3),
    (0x35b8ddb,0x35b8def),(0x35b9002,0x35b902e),(0x35a2664,0x35a272b),
    (0x3c19f40,0x3c19f4d),(0x3c1a02f,0x3c1a04f),(0x3c1a104,0x3c1a122)],{
    0x3c19c32:'call 0x39023e0',0x3902420:'movzx ecx, word ptr [rcx + 0x1ee]',
    0x390248b:'je 0x39024b5',0x39024a8:'mov rcx, qword ptr [rcx + r14*8 + 0x1f0]',
    0x39024e1:'call 0x3712e80',0x3712ea0:'call 0x35b8dd0',0x3712ec8:'dec qword ptr [rax + 0x10]',
    0x35b8de9:'je 0x35b9002',0x35b901d:'call 0x35a2640',
    0x35a2678:'lea rdi, [rbp + rax*8 + 8]',0x35a26c5:'call r14',
    0x35a26d3:'lea rdi, [rbp + rax*4 + 0x110]',0x35a270c:'call r14',
    0x35a2713:'mov word ptr [rbp + 0x1ee], r9w',0x35a2720:'cmp r9w, 4',0x35a2725:'ja 0x35a2b71',
    0x3c19c5b:'cmp rax, 0x20',0x3c19c5f:'setb dl',0x3c19c67:'jne 0x3c19edd',
    0x3c19f48:'call 0x3cc9c90',0x3c1a03f:'call 0x3709200',
    0x3c1a110:'mov qword ptr [r13 + 0x48], rbx',0x3c1a114:'mov qword ptr [r13 + 0x40], 0',
    0x3c1a11c:'mov word ptr [rbp], 0x1a2'})
move=r[0x35a26be]
assert move.address+move.size+move.operands[-1].mem.disp==0x64df568
src=(here.parent/'modify-trees/probe.rs').read_text(encoding="utf-8").split('        if i == 64 || (i + 1)')[0]
src=src.replace('2000u64','120u64')+'let _=prior;\n}\n'+(here/'probe.rs').read_text(encoding="utf-8")+'\n}'
data=prior['data']
trees=[prior['Index'](side) for side in range(2)]
for k in range(64,120):
    for t in trees:
        t.add(k)
internal=[k for level in trees[1].levels[1:] for _,keys in level for k in keys]
src='const INTERNAL:&[u64]=&'+str(internal)+';\n'+src
out=common['run_probe'](src)
lines=iter(out.splitlines())
print('occupied::modify baseline 480 unsupported unchanged, excluding internal keys',internal)
assert b'p1000' not in [x[1] for x in data[:120]]
def verify(t,h,heap,i,n=120):
    side=t.side
    tag,root,height,count=unpack_from('<4Q',h,32*side)
    assert (tag,root,height,count)==(1<<63,t.levels[-1][0][0],len(t.levels)-1,n)
    size=[0x458,0x1f0][side]
    links=[(root,0,0)]
    for level in reversed(t.levels):
        children=[]
        for (id,keys),(target,parent,slot) in zip(level,links,strict=True):
            node=heap.pop(id)
            assert id==target and unpack_from('<Q',node,[0x370,0][side])[0]==parent
            assert unpack_from('<HH',node,size-4)==(slot,len(keys))
            if level is not t.levels[0]:
                children.extend((unpack_from('<Q',node,size+j*8)[0],id,j) for j in range(len(keys)+1))
            for j,k in enumerate(keys):
                idx=n if k==i else k
                user,name=data[idx]
                ptr=100000+32*idx+16*(1-side)
                assert heap.pop(ptr)==name
                if side:
                    assert unpack_from('<3Q',node,8+24*j)==(5,ptr,5)
                    assert node[272+20*j:292+20*j]==user
                else:
                    assert node[888+20*j:908+20*j]==user
                    quota=2**64-1 if k==i else 0xf123456700000000+k
                    assert unpack_from('<10Q',node,80*j)==(5,ptr,5,0,4,0,0,0,0,quota)
        links=children

repair=run_path(str(here.parent/'rotate/oracle.py'))['repair']
passed=skips=splits=0
for i,(user,old) in enumerate(data[:120]):
    if i in internal: continue
    for name in (old,b'a0000',b'z0000',b'p1000'):
        line=next(lines)
        code=deepcopy(trees[1])
        leaf=next((keys for _,keys in code.levels[0] if i in keys),None)
        assert leaf is not None
        leaf.remove(i)
        if len(leaf)<=r[0x35a2720].operands[1].imm and not repair(code,leaf,12):
            assert line=='skip'
            skips+=1
            continue
        data[120]=(user,name)
        code.add(120)
        h,*parts=line.split()
        heap={int(k):bytes.fromhex(v) for k,v in (x.split('=') for x in parts)}
        splits+=741 in heap
        for t in (trees[0],code):
            verify(t,bytes.fromhex(h),heap,i)
        assert not heap
        passed+=1
assert next(lines,None) is None and splits and not skips
print('accepted and alias controls',passed,'including split and missing storage controls',splits,
      'unsupported atomic',skips,'snapshot hash',sha256(out.encode()).hexdigest())
