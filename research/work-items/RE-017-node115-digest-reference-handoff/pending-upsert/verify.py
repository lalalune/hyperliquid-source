"""Static #115 binding and independent deque comparison. Run from root."""
import hashlib, json, runpy, tempfile
from pathlib import Path
import subprocess as sp
here=Path(__file__).resolve().parent
prior=runpy.run_path(str(here.parent/'tree-to-ring/verify.py'))
flat,cal=prior['flat'],prior['cal']
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def body(a,b):
    bound=f'pc={a:016x}..{b:016x}'
    assert bound in cal['frames']
    print(bound)
    return cal['witness'](a,b,sha(cal['data'][a-4096:b-4096]))
for a,b in [(0x4dbe1e0,0x4dbe6ad),(0x57ec710,0x57ec80d),(0x57fe5d0,0x57fe66b),
            (0x43bbf00,0x43bbf64),(0x515d620,0x515d7b9),(0x51ef9a0,0x51efab6),
            (0x58127f0,0x5812ac5)]:
    body(a,b)
target=body(0x57f95d0,0x57f96ec)
cal['bind'](0x57ec739,0x64e5e50,0x57fe5d0)
cal['bind'](0x57fe5db,0x64e6600,0x43bbf00)
for va,op in {
    0x43bbf0d:'lea rax, [rsi + rsi]',0x43bbf11:'cmp rax, 5',
    0x43bbf15:'mov r14d, 4',0x43bbf1b:'cmovae r14, rax',
    0x43bbf2c:'mov r9d, 0x18',0x43bbf49:'mov qword ptr [rbx], r14',
    0x57fe5f2:'jbe 0x57fe646',0x57fe600:'cmp rdx, rax',0x57fe603:'setbe sil',
    0x57fe61b:'jne 0x57fe64c',0x57fe642:'mov qword ptr [rbx + 0x10], r14',
    0x57ec750:'jae 0x57ec799',0x4dbe393:'je 0x4dbe426',
    0x4dbe526:'mov qword ptr [r14], rbx',0x4dbe5f8:'call 0x51ef9a0',
    0x4dbe623:'mov dword ptr [rax], 0'
}.items(): flat['check'](va,op)
batch=[]
expected=[]
for tree in range(2):
    for n in [0,1,2,3,4,7,30,31,32,33,63,64,65]:
        for cap in ([n] if tree else [n,n+3]):
            for head in ([0] if tree else range(max(1,cap))):
                for key in [*range(2*n+1),2**64-1]:
                    batch.append(f'{tree} {n} {cap} {head} {key}')
                    hit=key<2*n and key%2
                    count=n+int(not hit)
                    if tree and n>=32 or n>=64 and not hit:
                        expected.append(f'tree {count}')
                        continue
                    size,start=cap,head
                    if not hit:
                        if cap==n:
                            size=max(4,2*n)
                            if head and head*2>=n:
                                start+=size-n
                        if min(key//2,n)<=n//2:
                            start=(start-1)%size
                    expected.append(f'ring {size} {start} {count}')
with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp)
    lib,exe=tmp/'libhandoff.rlib',tmp/'compare'
    rust=['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    args=[*rust,here/'compare.rs','--extern','handoff='+str(lib)]
    builds=[]
    for i in range(2):
        obj=tmp/f'{i}.o'
        sp.run([*args,'--emit=obj','-o',obj],check=True)
        sp.run(['objcopy','--dump-section','.text.locate='+str(tmp/'code'),obj],check=True)
        builds.append((tmp/'code').read_bytes())
    code=builds[0]
    assert builds[1]==code
    offsets=[i for i in range(max(len(code),len(target))) if code[i:i+1]!=target[i:i+1]]
    print(json.dumps(dict(target=cal['api']['sha'],label='locate',dependency='rust-alloc',va='57f95d0',
        size=len(target),source_sha256=sha((here/'compare.rs').read_bytes()),raw_equal=not offsets,
        differing_offsets=offsets,compiler_hex=code.hex(),compiled_size=len(code))))
    sp.run([*args,'-o',exe],check=True)
    actual=sp.check_output([exe],input=('\n'.join(batch)+'\n').encode())
    for case,got,want in zip(batch,actual.decode().splitlines(),expected,strict=True):
        assert got==want,(case,got,want)
    print('upsert',len(batch),sha(actual))
