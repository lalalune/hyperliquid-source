"""Static FDE binding and independent synthetic tree layout traversal."""
import hashlib
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

here=Path(__file__).resolve().parent
flat=runpy.run_path(str(here.parent/'flat-replay/verify.py'))
cal=flat['cal']
for lo,hi,digest in [
    (0x51dc470,0x51dc81a,'46d6927cb8bf1656ffa9f9ec683f0f92a2da5bfd3a136b7d36a76fe178a393e5'),
    (0x5b86860,0x5b86ae1,'4cd6f11acac185b1fa9d1b38ed1c51b71001492dbf3af3768a4dc30195d214f4')]:
    bound=f'pc={lo:016x}..{hi:016x}'
    assert bound in cal['frames']
    print(bound)
    cal['witness'](lo,hi,digest)
for va,op in {
    0x4de0792:'mov rax, qword ptr [rbx + 0x18]',
    0x4de079c:'cmp rax, 0x20',0x4de07a0:'setb dl',
    0x4de0815:'call 0x5b86860',0x4de0827:'mov qword ptr [rsp + 0x18], 0',
    0x4de08d0:'movups xmmword ptr [rbx + 0x10], xmm1',
    0x51dc680:'movzx r14d, word ptr [rdi + 0xe4]',
    0x51dc4d3:'add rcx, 0xf0',0x51dc6b8:'lea rdx, [r14 + 1]',
    0x5b86994:'mov ecx, dword ptr [rax + rsi*4 + 0x60]',
    0x5b8699a:'je 0x5b869bb',0x5b8699c:'mov rdx, qword ptr [rax + rdx*8 + 8]',
    0x5b869a1:'mov rax, qword ptr [rax + rsi*4 + 0x64]',
    0x5b869b5:'add r13, 0x18',0x5b869e8:'mov qword ptr [rbx + 0x10], rax'
}.items():
    flat['check'](va,op)

def node(rows, parent=0, edge=0):
    raw=bytearray(0x148)
    assert len(rows)<=11
    struct.pack_into('<Q',raw,0,parent)
    struct.pack_into('<HH',raw,0xe4,edge,len(rows))
    for i,(key,date,sec,nano) in enumerate(rows):
        struct.pack_into('<Q',raw,8+i*8,key)
        struct.pack_into('<III',raw,0x60+i*12,date,sec,nano)
    return raw

def fixture(rows):
    # Synthetic pointer IDs. Up to three leaves with 5..11 entries.
    if len(rows)<=11:
        return {1:node(rows)}
    m=2 if len(rows)<=23 else 3
    nodes={}
    separators=[]
    for edge in range(m):
        size=(len(rows)+1)//(m-edge)-1
        nodes[2+edge]=node(rows[:size],1,edge)
        if edge+1<m:
            separators.append(rows[size])
        rows=rows[size+1:]
    nodes[1]=node(separators)
    for edge in range(m):
        struct.pack_into('<Q',nodes[1],0xe8+edge*8,2+edge)
    return nodes

def traverse(nodes,count):
    def read(p,at,fmt='Q'):
        return struct.unpack_from('<'+fmt,nodes[p],at)[0]
    p=read(1,0xe8) or 1
    i=0
    out=[]
    for _ in range(count):
        if i==read(p,0xe6,'H'):
            i,p=read(p,0xe4,'H'),read(p,0)
        if not read(p,0x60+12*i,'I'):
            break
        out.append((nodes[p][8+8*i:16+8*i]+nodes[p][0x60+12*i:0x6c+12*i]).hex())
        child=read(p,0xf0+8*i) if p==1 and len(nodes)>1 else 0
        p,i=(child,0) if child else (p,i+1)
    return out

batch,expected=[],[]
controls=set()
for n in range(35):
    for removed in (0,1,33):
        rows=[((i<<48)+i,20,101+i,i*1234567) for i in range(n)]
        early=[((i<<48)+i+1,20,100,0) for i in range(removed)]
        batch.append(' '.join(str(x) for row in reversed(early+rows) for x in row))
        result=[f's{r[0]}' for r in early]
        if n<32:
            nodes=fixture(rows)
            slots=traverse(nodes,n)
            assert len(slots)==n
            result.extend([f'r{n}-0-{n}',*slots])
            if n+removed>=32:
                controls.add('pre-count')
            if len(nodes)>1:
                struct.pack_into('<I',nodes[1],0x60,0)
                assert 0<len(traverse(nodes,n))<n
                controls.add('zero separator')
                struct.pack_into('<I',nodes[1],0x60,20)
                nodes[2][0x68]^=1
                assert traverse(nodes,n)!=slots
                controls.add('fraction')
        else:
            if n==32:
                controls.add('inclusive')
            result.append(f't{n}')
        result.extend(f's{r[0]}' for r in rows)
        result.extend([f'r{n if n<32 else 0}-0-0','end'])
        expected.append(' '.join(result))
assert len(controls)==4
print('controls',sorted(controls))
with tempfile.TemporaryDirectory() as tmp:
    lib,exe = Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
    rust = ['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    actual = sp.check_output([exe],input=('\n'.join(batch)+'\n').encode())
    for index,(got,want) in enumerate(zip(actual.decode().splitlines(),expected,strict=True)):
        assert got == want, (index,got[:80],want[:80])
    print(len(batch),"two-pass comparisons",hashlib.sha256(actual).hexdigest())
