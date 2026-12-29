#!/usr/bin/env python3
"""Offline composition: original instructions interpreted, only new Rust executed.
No-argument replay writes exclusively to ignored work/.
"""
import hashlib, json, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
P=Path(__file__).resolve().parent
W=ROOT/'work/worker34/binary-result'
W.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as c
import dex_registry_entry_stages_115 as d
import fde_extents

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, *, cwd=ROOT, **kw):return subprocess.run(args,cwd=cwd,text=True,capture_output=True,check=True,**kw)
data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(data)==c.SHA115
image=c.Image(data); leaf=d.Image(data)
_,fdes,_=fde_extents.fde_extents(data)
starts=[0x5af5570,0x531cd60,0x57cfd20,0x57cf350,0x57d0b20]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
records=[]; decoded={}
for start in starts:
    end=next(f['end'] for f in fdes if f['start']==start)
    body=image.read(start,end-start)
    ins=list(md.disasm(body,start));decoded[start]=ins
    assert sum(i.size for i in ins)==len(body)
    bounds={i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):assert int(i.op_str,16) in bounds
    records.append(dict(start=hex(start),end=hex(end),sha256=sha(body),instructions=len(ins),calls=[dict(site=hex(i.address),raw=i.bytes.hex(),operand=i.op_str) for i in ins if i.mnemonic=='call']))
# Original direct edges joining the five bodies, independently decoded above.
edges=[(0x5af5570,0x57cfd20),(0x5af5570,0x531cd60),(0x531cd60,0x57cf350),(0x57cf350,0x57d0b20)]
for caller,callee in edges:assert any(i.mnemonic=='call' and i.op_str==hex(callee) for i in decoded[caller])
# Pin relocation of the one external copying primitive used on this path.
with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
    elf=ELFFile(f);sec=elf.get_section_by_name('.rela.dyn')
    r=next(r for r in sec.iter_relocations() if r['r_offset']==0x64df508)
    sym=elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name
    assert (r['r_info_type'],sym,r['r_addend'])==(6,'memcpy',0)
coverage=set();reserves=[]
def reserve(m,a):
    ptr,ln,n,align,size=a[:5]
    assert ptr==c.VEC_BASE and ln==m.load(ptr+16,8) and (align,size)==(1,1)
    cap=m.load(ptr,8);assert cap-ln<n
    m.store(ptr,max(cap*2,ln+n,8),8)
    reserves.append((ln,n))
    return 0

def copy(m,a):
    dst,src,n=a[:3]
    assert src==c.IN_BASE+0x100 and dst==c.DATA_BASE+m.load(c.VEC_BASE+16,8)
    for k in range(n):m.store(dst+k,m.load(src+k,1),1)
    return dst

def leaf_call(entry):
    def invoke(parent,a):
        old=d.STACK_TOP;d.STACK_TOP=c.STACK_TOP-0x2000
        try:
            def grow(m,args):reserve(m,args);m.regs[0]=0
            m=d.Machine(leaf,set(starts[2:]),{0x5963a10:grow},{},coverage)
            m.mem=parent.mem
            for reg,val in zip((7,6,2,1,8),a):m.regs[reg]=val
            m.run(entry)
            return m.regs[0]
        finally:d.STACK_TOP=old
    return invoke

def adapter(parent,a):
    old=c.STACK_TOP;c.STACK_TOP-=0x1000
    try:
        m=c.Machine(image,{0x57cf350:leaf_call(0x57cf350),0x5963a10:reserve,('slot',0x64df508):copy})
        m.mem=parent.mem
        for reg,val in zip((7,6,2,1,8),a):m.regs[reg]=val
        m.run(0x531cd60)
        coverage.update(m.trace)
        return m.regs[0]
    finally:c.STACK_TOP=old

def oracle(case):
    tag,flag,gas,n,prefix,cap=case
    m=c.Machine(image,{0x57cfd20:leaf_call(0x57cfd20),0x531cd60:adapter,0x5963a10:reserve})
    for off,val in [(0,tag),(8,gas),(16,n),(24,c.IN_BASE+0x100),(32,n)]:m.store(c.IN_BASE+off,val,8)
    for k in range(n):m.store(c.IN_BASE+0x100+k,(k*73+19)&255,1)
    for off,val in [(0,cap),(8,c.DATA_BASE),(16,prefix),(24,flag<<24)]:m.store(c.VEC_BASE+off,val,8)
    for k in range(prefix):m.store(c.DATA_BASE+k,0x71,1)
    for k in range(24):m.store(c.OUT_BASE+k,0xa5,1)
    m.regs.update({7:c.OUT_BASE,6:c.IN_BASE,2:c.VEC_BASE})
    m.run(0x5af5570,limit=2000);coverage.update(m.trace)
    assert m.load(c.OUT_BASE,8)==0x8000000000000004
    assert m.load(c.OUT_BASE+8,16)==int.from_bytes(b'\xa5'*16,'little')
    nout=m.load(c.VEC_BASE+16,8)
    b=bytes(m.load(c.DATA_BASE+k,1) for k in range(nout))
    return f'{m.load(c.VEC_BASE,8)}\t{b.hex()}'

def main():
    cases=[]
    for gas in [0,1,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]:
        for n in [0,1,31,32,255,256]:
            for flag in [0,1]:
                for prefix in [0,3]:
                    for spare in [0,1,4,8,32,300]:cases.append((0,flag,gas,n,prefix,prefix+spare))
    for n in [65535,65536,65537]:
        for flag in [0,1]:
            for spare in [0,n+32]:cases.append((0,flag,2**64-1,n,3,3+spare))
    for tag in [1,2,3]:
        for flag in [0,1]:
            for prefix in [0,3]:
                for spare in [0,1,8,32]:cases.append((tag,flag,0,0,prefix,prefix+spare))
    # Targeted spare-space boundaries close every returning scalar/header block.
    for gas in [0,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]:
        for spare in range(24):cases.append((0,0,gas,0,0,spare))
    for n in [65535,65536]:
        for spare in [6,7,8,9,10,11]:cases.append((0,0,0,n,0,spare))
    cases=list(dict.fromkeys(cases))
    expected=[oracle(case) for case in cases]
    normal_coverage=set(coverage)
    stdin=''.join(' '.join(map(str,c))+'\n' for c in cases)
    mutations={
        'gas-fixint-boundary':('if value < 0x80 {','if value <= 0x80 {'),
        'binary-length-boundary':('if length < 0x100 {','if length <= 0x100 {'),
        'gas-endian':('value.to_be_bytes()','value.to_le_bytes()'),
        'binary-marker':('(0xc5, 2)','(0xc6, 2)'),
        'omit-payload':('self.put(bytes);','self.put(&[]);'),
    }
    results={};src=ROOT/'src/node115-read-precompile-result/src'
    for label in ['build-a','build-b',*mutations]:
        dest=W/label;dest.mkdir(exist_ok=True)
        for p in src.glob('*.rs'):(dest/p.name).write_bytes(p.read_bytes())
        if label in mutations:
            old,new=mutations[label];p=dest/'envelope.rs';s=p.read_text(encoding="utf-8");assert s.count(old)==1;p.write_text(s.replace(old,new), encoding="utf-8")
        lib=dest/'libnode115_read_precompile_result.rlib'
        run(['rustc','--edition=2021','--crate-type=rlib','--crate-name=node115_read_precompile_result','-C','opt-level=3','--remap-path-prefix',f'{dest}=/recovered',str(dest/'lib.rs'),'-o',str(lib)], cwd=dest)
        exe=dest/'probe'
        run(['rustc','--edition=2021','-C','opt-level=3',str(P/'probe.rs'),'--extern',f'node115_read_precompile_result={lib}','-o',str(exe)])
        got=run([str(exe)],input=stdin).stdout.splitlines();assert len(got)==len(expected)
        bad=[i for i,(a,b) in enumerate(zip(got,expected)) if a!=b]
        if label in mutations:assert bad,label
        else:assert not bad,[(cases[i],got[i][:100],expected[i][:100]) for i in bad[:3]]
        results[label]=dict(mismatches=len(bad),rlib_sha256=sha(lib.read_bytes()))
    assert results['build-a']['rlib_sha256']==results['build-b']['rlib_sha256']
    # Disable the full-digest guard only on a temporary in-memory leaf view.
    # Corrupt the header's 256 cutoff to 257; this must change real output.
    global leaf
    original=leaf
    assert image.read(0x57cf36d,4)==bytes.fromhex('00010000')
    leaf=d.PatchedImage(data,{0x57cf36d:1})
    try:assert oracle((0,0,0,256,0,300))!=oracle_original(original,(0,0,0,256,0,300))
    finally:leaf=original
    rows='\n'.join(' '.join(map(str,c))+'\t'+r for c,r in zip(cases,expected))+'\n'
    (W/'cases.tsv').write_text(rows, encoding="utf-8")
    excerpts=[]
    for rec in records:
        ins=decoded[int(rec['start'],16)]
        rec['reached']=sum(i.address in normal_coverage for i in ins)
        excerpts.extend(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ins if i.mnemonic=='call' or (int(rec['start'],16) in starts[2:] and i.mnemonic in ['cmp','bswap','rol','mov']))
    (W/'observations.txt').write_text('\n'.join(excerpts)+'\n', encoding="utf-8")
    print(json.dumps(dict(target_sha256=c.SHA115,compiler=run(['rustc','--version']).stdout.strip(),capstone=capstone.__version__,cases=len(cases),case_sha256=sha(rows.encode()),bodies=records,jump_table=dict(va='0x93d260',raw=image.read(0x93d260,16).hex(),arms=[hex(0x93d260+struct.unpack('<i',image.read(0x93d260+4*k,4))[0]) for k in range(4)]),results=results,target_header_corruption_rejected=True,reserve_events=len(reserves),memcpy_relocation=dict(slot='0x64df508',type=6,symbol='memcpy',addend=0),sources={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [src/'lib.rs',src/'envelope.rs',P/'probe.rs',P/'replay.py']}),indent=2))

def oracle_original(original,case):
    global leaf
    saved=leaf;leaf=original
    try:return oracle(case)
    finally:leaf=saved
if __name__=='__main__':main()
