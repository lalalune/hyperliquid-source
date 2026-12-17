"""Bind the single-result caller and compare both native suffix bodies."""
from pathlib import Path
import runpy
import json

api = runpy.run_path(str(Path(__file__).resolve().parent.parent/'selection-once/verify.py'))
data,md,frames,rel,span = (api[k] for k in ('data','md','frames','rel','span'))
for a,b in [(0x537b870,0x537c677),(0x5afa7f0,0x5afadc3),(0x5376540,0x5376f7b),
            (0x4de4560,0x4de4a5c),(0x4de55d0,0x4de5acc),(0x4524e40,0x4524fb1)]:
    bound=f'pc={a:016x}..{b:016x}'
    assert bound in frames
    print(bound)
for slot,target in [(0x64e4ea8,0x4524e40),(0x64bc878,0x44d8e1)]:
    line=next(s for s in rel.splitlines() if s.startswith(f'{slot:016x} '))
    assert line.split()[2:]==['R_X86_64_RELATIVE',f'{target:x}']
    print(line)
loc=data[0x64bc880-8192:0x64bc890-8192]
assert loc.hex()=='25000000000000007b00000020000000'
print(loc.hex(),data[0x44d8e1:0x44d8e1+37].decode())
ins={}
for a,b in [(0x5afa801,0x5afa83b),(0x5afaaa5,0x5afaacb),(0x5afab57,0x5afad11),
            (0x5afad3f,0x5afad86),(0x537b889,0x537b8c4),(0x537ba6a,0x537ba8b),
            (0x537c180,0x537c1b2),(0x537c2fd,0x537c31f),(0x537c383,0x537c430),
            (0x537c5af,0x537c610),(0x5376554,0x53765b9)]:
    ins.update(span(a,b))
for addr,op in {
    0x5afab8f:'call 0x537b870',0x5afaba0:'inc r13',0x5afaba6:'je 0x5afad02',
    0x5afac05:'pcmpeqb xmm0, xmmword ptr [rsp + 0x1a0]',
    0x5afac0e:'pcmpeqb xmm1, xmmword ptr [rsp + 0x190]',
    0x5afac1c:'pand xmm1, xmm0',0x5afac24:'cmp eax, 0xffff',
    0x5afac29:'je 0x5afac3d',0x5afac32:'mov edi, 0xa',
    0x5afac4a:'cmova rax, r15',0x5afac5d:'jne 0x5afad3f',
    0x5afad81:'jmp 0x5afac63',0x5afac82:'call 0x4dbe1e0',
    0x5afac93:'jne 0x5afac9f',0x5afac95:'mov word ptr [r14 + 0x90], 1',
    0x5afaca4:'sub rdx, 0xc350',0x5afacab:'cmovb rdx, rax',
    0x5afacce:'call 0x5376540',0x5376580:'call 0x4de4560',
    0x5afad05:'setne byte ptr [rbp + 2]',0x5afad09:'mov ax, 0x1a2'
}.items():
    x=ins[addr]
    fmt=lambda i:(i.mnemonic+' '+i.op_str).strip() if i else ''
    assert fmt(x)==op,(fmt(x),op)
    bad=bytearray(x.bytes)
    bad[-1]^=1
    assert fmt(next(md.disasm(bad,addr),None))!=op
    print('mutation rejected',hex(addr))
for va,dest in [(0x5afac2b,0x64bc878),(0x5afac37,0x64e4ea8),(0x5afac55,0x64f01d8),
                (0x5afad78,0x64df9f0),(0x5afad5d,0x63fe250)]:
    x=ins[va]
    assert va+x.size+int.from_bytes(x.bytes[-4:],'little',signed=True)==dest

def split(a):
    raw=data[a-4096:a-4096+1276]
    rows=list(md.disasm(raw,a))
    assert len(rows)==281 and sum(i.size for i in rows)==1276
    return raw,rows

left,xs=split(0x4de4560)
right,ys=split(0x4de55d0)
gaps=[]
for x,y in zip(xs,ys):
    assert x.address-xs[0].address==y.address-ys[0].address
    if x.bytes==y.bytes:
        continue
    assert x.bytes[:-4]==y.bytes[:-4] and x.mnemonic in ('call','lea')
    resolve=lambda i:i.address+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)
    u,v=resolve(x),resolve(y)
    print(hex(x.address),x.bytes.hex(),hex(u),hex(y.address),y.bytes.hex(),hex(v))
    if u!=v:
        gaps.append([hex(u),hex(v)])
assert len(gaps)==5 and xs[0].address==0x4de4560
print(json.dumps(dict(target=api['target'],kind='native vs native',size=len(left),raw_equal=left==right,
    differing_offsets=[n for n,(a,b) in enumerate(zip(left,right)) if a!=b],unresolved_calls=gaps)))
