"""MIT. Internal deletions via sorted predecessor ranks, no node walk in the oracle."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import unpack_from
import sys

here=Path(__file__).resolve().parent
with redirect_stdout(StringIO()):
    leaf=run_path(str(here.parent/'replace-leaf/replay.py'))
prior=leaf['prior']
base,common=prior['base'],prior['common']
print(common['digest'],common['cs'].__version__,base['sp'].check_output(['rustc','-V'],text=True).strip())
print('replace-leaf replay passed')
r=base['verify']([(0x35b8dd0,0x35b90b6)],[(0x35b8ddb,0x35b8fc1)],{
    0x35b8de9:'je 0x35b9002',0x35b8def:'mov rcx, qword ptr [rax + rcx*8 + 0x1f0]',
    0x35b8dfd:'je 0x35b8ece',0x35b8e20:'movzx r9d, word ptr [rcx + 0x1ee]',
    0x35b8e28:'mov rcx, qword ptr [rcx + r9*8 + 0x1f0]',
    0x35b8ece:'movzx eax, word ptr [rcx + 0x1ee]',0x35b8ed5:'dec rax',
    0x35b8ef3:'call 0x35a2640',0x35b8f40:'movzx edx, word ptr [rax + 0x1ec]',
    0x35b8f47:'mov rax, qword ptr [rax]',0x35b8f54:'jae 0x35b8f40',
    0x35b8f79:'movups xmmword ptr [rax + rsi*8 + 8], xmm0',
    0x35b8f86:'mov qword ptr [rax + rsi*8 + 0x18], r8',
    0x35b8fab:'movups xmmword ptr [rax + rdi*4 + 0x110], xmm0',
    0x35b8fba:'mov dword ptr [rax + rdi*4 + 0x120], esi'})
repair=run_path(str(here.parent/'rotate/oracle.py'))['repair']
data=prior['data']
original=[((157*i%2111).to_bytes(20,"big"), f"p{827*i%2111:04}".encode()) for i in range(2000)]
builder=(here.parent/'modify-trees/probe.rs').read_text(encoding="utf-8").split('        if i == 64 || (i + 1)')[0]
for n in [120,144,297]:
    data[:]=original
    trees=[prior['Index'](side) for side in range(2)]
    for k in range(64,n):
        for t in trees:
            t.add(k)
    internal=[k for level in trees[1].levels[1:] for _,keys in level for k in keys]
    src=f'const INTERNAL:&[u64]=&{internal}; const N:u64={n};\n'
    src+=builder.replace('2000u64','N')+'let _=prior;\n}\n'+(here/'probe.rs').read_text(encoding="utf-8")+'\n}'
    out=common['run_probe'](src)
    if '--baseline' in sys.argv:
        assert out.splitlines()==['skip']*(4*len(internal))
        print(n,'all unsupported',4*len(internal))
        continue
    lines=iter(out.splitlines())
    passed=skips=splits=deep=0
    ordered=sorted(range(n),key=trees[1].key)
    assert b'p1000' not in [x[1] for x in data[:n]]
    for i in internal:
        user,old=data[i]
        pred=ordered[ordered.index(i)-1]
        for name in (old,b'a0000',b'z0000',b'p1000'):
            line=next(lines)
            code=deepcopy(trees[1])
            source=next(keys for _,keys in code.levels[0] if pred in keys)
            assert source[-1]==pred
            depth,keys=next((d,keys) for d,level in enumerate(code.levels) for _,keys in level if i in keys)
            keys[keys.index(i)]=source.pop()
            if len(source)<=leaf['r'][0x35a2720].operands[1].imm and not repair(code,source,12):
                assert line=='skip'
                skips+=1
                continue
            deep+=depth>1
            data[n]=(user,name)
            code.add(n)
            h,*parts=line.split()
            h=bytes.fromhex(h)
            heap={int(k):bytes.fromhex(v) for k,v in (x.split('=') for x in parts)}
            splits+=501+2*n in heap
            for t in (trees[0],code):
                side=t.side
                assert unpack_from('<4Q',h,32*side)==(1<<63,t.levels[-1][0][0],len(t.levels)-1,n)
                size=[0x458,0x1f0][side]
                links=[(t.levels[-1][0][0],0,0)]
                for d in reversed(range(len(t.levels))):
                    children=[]
                    for (id,rows),(expected,parent,slot) in zip(t.levels[d],links,strict=True):
                        node=heap.pop(id)
                        assert id==expected and unpack_from('<Q',node,[0x370,0][side])[0]==parent
                        assert unpack_from('<HH',node,size-4)==(slot,len(rows))
                        if d:
                            children.extend((unpack_from('<Q',node,size+8*j)[0],id,j) for j in range(len(rows)+1))
                        for j,k in enumerate(rows):
                            idx=n if k==i else k
                            owner,text=data[idx]
                            ptr=100000+32*idx+16*(1-side)
                            assert heap.pop(ptr)==text
                            if side:
                                assert unpack_from('<3Q',node,8+24*j)==(5,ptr,5)
                                assert node[272+20*j:292+20*j]==owner
                            else:
                                assert node[888+20*j:908+20*j]==owner
                                quota=2**64-1 if k==i else 0xf123456700000000+k
                                assert unpack_from('<10Q',node,80*j)==(5,ptr,5,0,4,0,0,0,0,quota)
                    links=children
            assert not heap
            passed+=1
    assert next(lines,None) is None
    print(n,'foreign rejected',4*len(internal),'accepted',passed,'deep',deep,'split',splits,
          'unsupported underflow',skips,sha256(out.encode()).hexdigest())
