#!/usr/bin/env python3
"""Compare independent Rust against static interpretation, never captured execution."""
import hashlib, json, subprocess, sys
from elftools.elf.elffile import ELFFile
from pathlib import Path
import capstone
ROOT=Path(__file__).resolve().parents[3]
PACKET=Path(__file__).resolve().parent
WORK=ROOT/'work/worker34/bytes-adapter'
WORK.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as c
import fde_extents

def run(args,**kw):
    return subprocess.run(args,cwd=ROOT,check=True,text=True,capture_output=True,**kw)
def sha(b): return hashlib.sha256(b).hexdigest()
data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(data)==c.SHA115
image=c.Image(data)
_,fdes,_=fde_extents.fde_extents(data)
start,end=0x531cd60,0x531ceab
assert next(f for f in fdes if f['start']==start)['end']==end
body=image.read(start,end-start)
assert sha(body)=='9a47b36c950ed1453c88b213adc83751c00886c304cbe5921b9aac7cf6422547'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
ins=list(md.disasm(body,start)); bounds={i.address for i in ins}
assert sum(i.size for i in ins)==len(body)
for i in ins:
    if i.mnemonic.startswith('j'): assert int(i.op_str,16) in bounds
assert image.read(0x5af57cb,5)==bytes.fromhex('e8907582ff')
caller=next(f for f in fdes if f['start']==0x5af5570)
assert caller['end']==0x5af5af6
caller_ins=list(md.disasm(image.read(caller['start'],caller['end']-caller['start']),caller['start']))
assert any(i.address==0x5af57cb and i.mnemonic=='call' and i.op_str==hex(start) for i in caller_ins)
# The existing interpreter deliberately poisons caller-saved registers after
# stubs. This adapter returns a second scalar in RDX. Preserve precisely that
# one stub-supplied return through the poison write; all other poisoning stays.
class Returns(dict):
    pending=None
    def __setitem__(self,k,v):
        if k==2 and v==c.CLOBBER and self.pending is not None:
            v,self.pending=self.pending,None
        super().__setitem__(k,v)

def oracle(case):
    n,cap,length,human,status,owned=case
    events=[]
    def mark(m,b):
        l=m.load(c.VEC_BASE+16,8); cp=m.load(c.VEC_BASE,8)
        m.store(c.VEC_BASE,max(cp,l+len(b)),8)
        for j,x in enumerate(b): m.store(c.DATA_BASE+l+j,x,1)
        m.store(c.VEC_BASE+16,l+len(b),8)
    def fmt(m,a):
        assert a[1:3]==(c.IN_BASE+0x100,n)
        events.append(f'format:{n}')
        for off,v in [(0,4 if owned else 0),(8,c.OWNED_BASE),(16,4)]: m.store(a[0]+off,v,8)
        for j,b in enumerate(b'stub'): m.store(c.OWNED_BASE+j,b,1)
        return 0
    def string(m,a):
        assert a[:3]==(c.VEC_BASE,c.OWNED_BASE,4)
        events.append('string:4'); mark(m,b'\xc1S')
        m.regs.pending=0x123456789abcdef0
        return status
    def header(m,a):
        assert a[1:3]==(c.VEC_BASE,n & 0xffffffff)
        events.append(f'header:{a[2]}'); mark(m,b'\xc1H')
        m.store(a[0],status,8); m.store(a[0]+8,0x123456789abcdef0,8)
        return 0
    def reserve(m,a):
        l=m.load(c.VEC_BASE+16,8)
        assert a==(c.VEC_BASE,l,n,1,1)
        events.append(f'reserve:{n}'); m.store(c.VEC_BASE,l+n,8)
        return 0
    def copy(m,a):
        assert a[:3]==(c.DATA_BASE+m.load(c.VEC_BASE+16,8),c.IN_BASE+0x100,n)
        events.append(f'copy:{n}')
        for j in range(n): m.store(a[0]+j,m.load(a[1]+j,1),1)
        return a[0]
    def free(m,a):
        assert a[:3]==(c.OWNED_BASE,4,0)
        events.append('free'); return 0
    m=c.Machine(image,{0x58603e0:fmt,0x57cf5d0:string,0x57cf350:header,0x5963a10:reserve,('slot',0x64df508):copy,('slot',0x64df4a0):free})
    m.regs=Returns(m.regs)
    m.regs.update({7:c.OUT_BASE,6:c.IN_BASE,2:c.VEC_BASE})
    for off,v in [(0,n),(8,c.IN_BASE+0x100),(16,n)]: m.store(c.IN_BASE+off,v,8)
    for j in range(n if status==2 and not human else 0): m.store(c.IN_BASE+0x100+j,(j*73+19)&255,1)
    for off,v in [(0,cap),(8,c.DATA_BASE),(16,length)]: m.store(c.VEC_BASE+off,v,8)
    m.store(c.VEC_BASE+0x1a,human,1)
    for j in range(length): m.store(c.DATA_BASE+j,0x71,1)
    for j in range(24): m.store(c.OUT_BASE+j,0xa5,1)
    m.run(start)
    success=status==2
    words=[m.load(c.OUT_BASE,8)] if success else [m.load(c.OUT_BASE+j,8) for j in (0,8,16)]
    if success: assert m.load(c.OUT_BASE+8,16)==int.from_bytes(b'\xa5'*16,'little')
    out=bytes(m.load(c.DATA_BASE+j,1) for j in range(m.load(c.VEC_BASE+16,8)))
    return '\t'.join([out.hex(),str(m.load(c.VEC_BASE,8)),','.join(f'{x:016x}' for x in words),','.join(events)]),m.trace
cases=[]
for n in [0,1,2,15,16,31,32,255,256,1024]:
    for length in [0,3]:
        for spare in sorted({0,1,2,n+1,n+2,n+3}):
            for human in [0,1]:
                for status in [0,1,2,3,0xffffffffffffffff]:
                    for owned in [0,1]: cases.append((n,length+spare,length,human,status,owned))
# Corrupt only JA -> JAE in a scratch image; no disk bytes are changed.
class MutatedImage:
    def __init__(self): self.cache={}
    def read(self,va,n):
        b=bytearray(image_original.read(va,n))
        if va<=0x531ce06<va+n: b[0x531ce06-va]=0x73
        return bytes(b)
image_original=image
control=(1,3,0,0,2,0)
good,_=oracle(control)
image=MutatedImage()
bad,_=oracle(control)
assert good!=bad
image=image_original
wide_lengths=[2**32-1,2**32,2**32+1,2**63-1]
for n in wide_lengths:
    row,_=oracle((n,0,0,0,0,0))
    assert row.endswith(f'header:{n & 0xffffffff}')
expected=[]; reached=set()
for case in cases:
    row,trace=oracle(case);expected.append(row);reached.update(trace)
stdin=''.join(' '.join(map(str,c))+'\n' for c in cases)
source=ROOT/'src/node115-read-precompile-result/src'
mutations={
 'inverted-mode':('if human_readable {','if !human_readable {'),
 'reserve-on-equality':('writer.remaining() < bytes.len()','writer.remaining() <= bytes.len()'),
 'wrong-error-tag':('0x8000_0000_0000_0000','0x8000_0000_0000_0001'),
 'omit-payload':('writer.append_reserved(bytes);','writer.append_reserved(&[]);'),
}
results={}
for label in ['build-a','build-b',*mutations]:
    dest=WORK/label; dest.mkdir(exist_ok=True)
    # Copy current crate sources into isolated mutation/build directories.
    for p in source.glob('*.rs'): (dest/p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
    if label in mutations:
        p=dest/'lib.rs'; old,new=mutations[label]; text=p.read_text(encoding="utf-8"); assert text.count(old)==1; p.write_text(text.replace(old,new), encoding="utf-8")
    lib=dest/'libnode115_read_precompile_result.rlib'
    run(['rustc','--edition=2021','--crate-type=rlib','--crate-name=node115_read_precompile_result','-C','opt-level=3','--remap-path-prefix',f'{dest}=/recovered',str(dest/'lib.rs'),'-o',str(lib)])
    exe=dest/'probe'
    run(['rustc','--edition=2021','-C','opt-level=3',str(PACKET/'probe.rs'),'--extern',f'node115_read_precompile_result={lib}','-o',str(exe)])
    got=run([str(exe)],input=stdin).stdout.splitlines()
    assert len(got)==len(expected)
    bad=[i for i,(a,b) in enumerate(zip(got,expected)) if a!=b]
    if label in mutations: assert bad,label
    else: assert not bad,[(cases[i],got[i],expected[i]) for i in bad[:2]]
    results[label]={'mismatches':len(bad),'rlib_sha256':sha(lib.read_bytes())}
assert results['build-a']['rlib_sha256']==results['build-b']['rlib_sha256']
(WORK/'target-cases.tsv').write_text('\n'.join(' '.join(map(str,c))+'\t'+r for c,r in zip(cases,expected))+'\n', encoding="utf-8")
relocs=image.relative_addends({0x64df508,0x64df4a0})
assert relocs[0x64df4a0][1]==0x635de30
with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
    elf=ELFFile(f); sec=elf.get_section_by_name('.rela.dyn')
    memcpy=next(r for r in sec.iter_relocations() if r['r_offset']==0x64df508)
    symbol=elf.get_section(sec['sh_link']).get_symbol(memcpy['r_info_sym']).name
    assert memcpy['r_info_type']==6 and symbol=='memcpy' and memcpy['r_addend']==0
report={'target_sha256':c.SHA115,'body':{'start':hex(start),'end':hex(end),'sha256':sha(body),'instructions':len(ins),'reached':len(reached)},'compiler':run(['rustc','--version']).stdout.strip(),'capstone':capstone.__version__,'cases':len(cases),'synthetic_header_error_lengths':wide_lengths,'target_branch_corruption_detected':True,'memcpy_relocation':{'slot':'0x64df508','type':6,'symbol':symbol,'addend':0},'results':results,'case_output_sha256':sha((WORK/'target-cases.tsv').read_bytes()),'relocations':{hex(k):{'file_offset':hex(v[0]),'addend':hex(v[1])} for k,v in relocs.items()},'unreached':[hex(i.address) for i in ins if i.address not in reached],'sources':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [source/'lib.rs',PACKET/'probe.rs',PACKET/'replay.py']}}
(PACKET/'observations.txt').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n', encoding="utf-8")
print(json.dumps(report,indent=2))
