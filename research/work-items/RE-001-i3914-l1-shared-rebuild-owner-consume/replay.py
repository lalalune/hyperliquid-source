#!/usr/bin/env python3
"""Authenticate and statically inspect #115; compile/test authored Rust only."""
import hashlib, io, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=P.parents[2]
sys.path.insert(0,str(R/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE=R/'src/node115-token-id/src/owner_remove.rs'
TEST=R/'src/node115-token-id/tests/owner_remove.rs'
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); MD.detail=True
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*args, **kw):
    return subprocess.run(list(map(str,args)),cwd=R,env={**os.environ,'CARGO_BUILD_JOBS':'2'},check=True,**kw)
def read(elf,va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(f'unmapped {va:x}')
def extract(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    sec=[(i,s) for i,s in enumerate(elf.iter_sections()) if s.name.startswith('.text.') and '12remove_owner' in s.name]
    assert len(sec)==1
    index,s=sec[0]; rels=[]
    for relsec in elf.iter_sections():
        if relsec['sh_type']=='SHT_RELA' and relsec['sh_info']==index:
            syms=elf.get_section(relsec['sh_link'])
            for r in relsec.iter_relocations():
                sym=syms.get_symbol(r['r_info_sym'])
                name=sym.name or elf.get_section(sym['st_shndx']).name
                rels.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=name))
    return dict(length=s['sh_size'],sha256=sha(s.data()),bytes=s.data().hex(),relocations=rels)
# Machine observations essential to the recovered transition, independently of full hash.
CHECKS={0x3ce6737:'31c0483b067113', # tree sentinel test
        0x3ce6757:'e8b4228700', # search_owner
        0x3ce6760:'7509', # ring miss bypasses mutation
        0x3ce6796:'488d044948c1e004', # 48-byte rows
        0x3ce6809:'49ffcd4c896b18', # decrement ring length
        0x3ce685e:'4883f8200f92c2', # post-op tree len <32
        0x3ce69d7:'48c7431000000000', # converted ring head zero
        0x3c49000:'498db6a8020000', # same canonical-owner state field
        0x3c4900f:'488d542410e807d70900'} # TokenSpec address and remove call

def anchors(reader):
    for va,h in CHECKS.items(): assert reader(va,len(bytes.fromhex(h)))==bytes.fromhex(h),hex(va)
def main():
    data=(R/'artifacts/node/115/hl-node').read_bytes(); assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data)); reader=lambda a,n:read(elf,a,n)
    fdes={f['start']:f['end'] for f in eh_frame_records(data)[1]}
    assert fdes[0x3ce6720]==0x3ce6a33
    assert fdes[0x3c48b40]==0x3c49212
    anchors(reader)
    relative={}; imported={}
    for s in elf.iter_sections():
        if s['sh_type']=='SHT_RELA':
            syms=elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                if r['r_info_type']==8: relative[r['r_offset']]=r['r_addend']
                elif r['r_info_sym']: imported[r['r_offset']]=syms.get_symbol(r['r_info_sym']).name
    observations=[]; assembly=[]
    for start,end in [(0x3ce6720,0x3ce6a33),(0x3901670,fdes[0x3901670]),(0x3dcc390,fdes[0x3dcc390]),(0x3c48ff1,0x3c49019)]:
        body=reader(start,end-start); ins=list(MD.disasm(body,start)); assert sum(i.size for i in ins)==len(body)
        bounds={i.address for i in ins}; calls=[]; edges=[]
        for i in ins:
            assembly.append(f'{i.address:x}: {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip())
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                d=i.operands[0].imm
                if start<=d<end: assert d in bounds
                edges.append([hex(i.address),hex(d)])
            if i.mnemonic=='call':
                op=i.operands[0]; c={'at':hex(i.address),'operand':i.op_str}
                if op.type==X86_OP_IMM:
                    d=op.imm; c.update(destination=hex(d),fde_end=hex(fdes[d]) if d in fdes else None)
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp
                    c.update(slot=hex(slot),destination=hex(relative[slot]) if slot in relative else imported.get(slot))
                else: c['resolution']='rbp loaded from allocator slot 0x64df4a0 at 0x3ce6987' if i.address==0x3ce69b4 else 'unresolved register call'
                calls.append(c)
        observations.append(dict(start=hex(start),end=hex(end),sha256=sha(body),calls=calls,edges=edges))
    assert [c.get('destination') for c in observations[0]['calls'] if c['operand'].startswith('0x')]==[
        '0x3901670','0x4558a10','0x4576aa0','0x3dcc390','0x3904b80','0x3904b80','0x63f0a50']
    (R/'work/w40').mkdir(parents=True,exist_ok=True)
    work=Path(tempfile.mkdtemp(prefix='consume-',dir=R/'work/w40'))
    builds=[]
    for suffix in ['a','b']:
        obj=work/f'{suffix}.o'
        run('rustc','+1.95.0','--edition=2021','--crate-name','owner_consume','--crate-type=lib','--emit=obj','-C','opt-level=3',P/'probe.rs','-o',obj)
        builds.append(extract(obj))
    assert builds[0]==builds[1]
    target=reader(0x3ce6720,0x313); src=bytes.fromhex(builds[0]['bytes'])
    result=dict(target_sha256=SHA,source_sha256=sha(SOURCE.read_bytes()),test_sha256=sha(TEST.read_bytes()),lookup_sha256=sha((R/"src/node115-token-id/src/owner_lookup.rs").read_bytes()),observations=observations,compiler=builds[0],
                comparison=dict(target_length=len(target),source_length=len(src),status='extent-mismatch' if len(src)!=len(target) else 'equal-extent-unqualified',raw_equal=src==target,normalization_masks=[],aligned_comparison=None))
    if '--record' in sys.argv:
        (P/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (P/'observations.asm').write_text('\n'.join(assembly)+'\n', encoding="utf-8")
    else:
        assert result==json.loads((P/'records.json').read_text(encoding="utf-8"))
        assert '\n'.join(assembly)+'\n'==(P/'observations.asm').read_text(encoding="utf-8")
    # Each changed branch, threshold, layout or caller operand must fail an independent anchor.
    for va,h in CHECKS.items():
        def corrupted(a,n):
            b=bytearray(reader(a,n))
            if a==va: b[-1]^=1
            return bytes(b)
        try: anchors(corrupted)
        except AssertionError: pass
        else: raise AssertionError('anchor corruption accepted')
    for release in [False,True]:
        run('cargo','+1.95.0','test',*(['--release'] if release else []),'--offline','--locked','--manifest-path',R/'src/node115-token-id/Cargo.toml','--target-dir',work/'cargo')
    # Compile source mutants and require semantic boundary tests to reject each.
    original=SOURCE.read_text(encoding="utf-8")
    mutations=[('inclusive','rows.len() < 32','rows.len() <= 32'),
               ('early','rows.len() < 32','rows.len() < 31'),
               ('miss','if rows.len() < 32 {','if result.is_some() && rows.len() < 32 {'),
               ('value','rows.remove(name)','rows.remove(name).map(|mut v| { v[19] ^= 1; v })')]
    for name,old,new in mutations:
        assert old in original
        source=work/f'{name}.rs';source.write_text(original.replace(old,new), encoding="utf-8")
        test=work/f'{name}_test.rs'
        test.write_text(TEST.read_text(encoding="utf-8").replace('../src/owner_lookup.rs',str(R/'src/node115-token-id/src/owner_lookup.rs')).replace('../src/owner_remove.rs',str(source)), encoding="utf-8")
        exe=work/name
        run('rustc','+1.95.0','--edition=2021','--test',test,'-o',exe,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        p=subprocess.run([str(exe)],capture_output=True,text=True)
        (work/f'{name}.log').write_text(p.stdout+p.stderr, encoding="utf-8")
        assert p.returncode!=0, f'mutant {name} survived'
    print(f'PASS two builds; {len(src)} versus {len(target)} bytes (extent mismatch retained); 9 static and 4 Rust mutation controls; full token crate debug/release tests.')
if __name__=='__main__':main()
