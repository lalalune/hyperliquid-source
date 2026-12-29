#!/usr/bin/env python3
"""Offline source tests and static target/object comparison; no target execution."""
import hashlib, io, json, pathlib, subprocess, tempfile, sys
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
P=pathlib.Path(__file__).resolve().parent
D='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args, cwd=None):
    p=subprocess.run(args,cwd=cwd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if p.returncode: raise RuntimeError(' '.join(map(str,args))+'\n'+p.stdout)
    return p.stdout

def target_records():
    data=pathlib.Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(data)==D
    elf=ELFFile(io.BytesIO(data)); sections=list(elf.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    selected={0x6129f60:0x612a000,0x612a000:0x612a01a,0x612ce10:0x612ce2f}
    fdes={f['initial_location']:f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE) and f['initial_location'] in selected}
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    records=[]; asm=[]
    for a,end in selected.items():
        f=fdes[a]; assert a+f['address_range']==end
        raw=read(a,end-a); ins=list(md.disasm(raw,a)); assert sum(i.size for i in ins)==len(raw)
        addresses={i.address for i in ins}; edges=[]
        for i in ins:
            asm.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
            if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
                assert i.operands[0].type==X86_OP_IMM
                dest=i.operands[0].imm
                if a<=dest<end: assert dest in addresses
                edges.append([hex(i.address),i.mnemonic,hex(dest)])
        records.append(dict(start=hex(a),end=hex(end),fde_section_offset=f.offset,sha256=sha(raw),bytes=len(raw),transfers=edges))
    # Complete-body authentication rejects a flip at every byte position.
    checks=0
    for r in records:
        raw=read(int(r['start'],16),r['bytes'])
        for i in range(len(raw)):
            changed=bytearray(raw); changed[i]^=1
            assert sha(changed)!=r['sha256']; checks+=1
    # Decode PLT relocation of the swap helper, independently of its display label.
    plt=elf.get_section_by_name('.plt'); rela=elf.get_section_by_name('.rela.plt')
    symbols=elf.get_section(rela['sh_link']); dest=0x63f11d0
    index=(dest-plt['sh_addr'])//16-1
    sym=symbols.get_symbol(rela.get_relocation(index)['r_info_sym']).name
    assert sym=='_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4swapERS4_'
    return dict(target_sha256=D,functions=records,swap_plt=dict(address=hex(dest),symbol=sym),byte_corruption_controls=checks), '\n'.join(asm)+'\n'

def compile_object(directory):
    run(['rustc','--edition=2021','--crate-type=lib','--crate-name=reset_cycle','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','--emit=obj','candidate.rs','-o','candidate.o'],directory)
    elf=ELFFile(io.BytesIO((directory/'candidate.o').read_bytes()))
    symbols=elf.get_section_by_name('.symtab'); results=[]
    for name,start in [('reset',0x6129f60),('swap_and_reset',0x612a000),('reset_annex',0x612ce10)]:
        candidates=[s for s in symbols.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s.name == name]
        assert len(candidates)==1,(name,[s.name for s in candidates])
        s=candidates[0]; sec=elf.get_section(s['st_shndx']); raw=sec.data()[s['st_value']:s['st_value']+s['st_size']]
        relocs=[]
        for relsec in elf.iter_sections():
            if relsec['sh_type']=='SHT_RELA' and relsec['sh_info']==s['st_shndx']:
                rs=elf.get_section(relsec['sh_link'])
                for r in relsec.iter_relocations():
                    if s['st_value']<=r['r_offset']<s['st_value']+s['st_size']:
                        relocs.append(dict(offset=r['r_offset']-s['st_value'],type=r['r_info_type'],addend=r['r_addend'],symbol=rs.get_symbol(r['r_info_sym']).name))
        results.append(dict(name=name,target_start=hex(start),compiled_bytes=len(raw),compiled_sha256=sha(raw),compiled_hex=raw.hex(),relocations=relocs))
    return results

def main():
    record='--record' in sys.argv
    if not record:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            h,name=line.split('  ',1); assert sha((P/name).read_bytes())==h,name
    version=run(['rustc','--version']).strip(); assert version.startswith('rustc 1.95.0 '),version
    observations,asm=target_records()
    source=(P/'candidate.rs').read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix='reset-cycle-') as t:
        tmp=pathlib.Path(t); (tmp/'candidate.rs').write_text(source, encoding="utf-8")
        for mode,opt in [('debug','0'),('optimized','3')]:
            run(['rustc','--edition=2021','--test','-C',f'opt-level={opt}','-C','overflow-checks=yes','candidate.rs','-o',mode],tmp)
            print(run([str(tmp/mode)],tmp).strip())
        compiled=compile_object(tmp)
        mutants=[
            ('first-offset','self.restarts.resize(1, 0);','self.restarts.clear(); self.restarts.push(0);'),
            ('empty-restart','self.restarts.resize(1, 0);','self.restarts.truncate(1);'),
            ('positive','self.increment > 0.0','self.increment >= 0.0'),
            ('nan','self.increment > 0.0','!(self.increment <= 0.0)'),
            ('disabled','self.enabled != 0 &&',''),
            ('noncanonical','self.enabled != 0','self.enabled == 1'),
            ('counter','self.counter = 0;','self.counter = 1;'),
            ('estimate','self.estimate = 8;','self.estimate = 4;'),
            ('annex','self.hashes.clear();',''),
            ('swap-order','std::mem::swap(&mut self.bytes, destination);\n        self.reset();','self.reset();\n        std::mem::swap(&mut self.bytes, destination);'),
        ]
        for name,old,new in mutants:
            assert old in source,name
            (tmp/'mutant.rs').write_text(source.replace(old,new,1), encoding="utf-8")
            run(['rustc','--edition=2021','--test','-C','opt-level=3','mutant.rs','-o','mutant'],tmp)
            p=subprocess.run([str(tmp/'mutant')],cwd=tmp,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            assert p.returncode!=0,name
        print('PASS: 10 compiled semantic mutants rejected')
    for c,r in zip(compiled,observations['functions']):
        assert c['target_start']==r['start']
        c['target_bytes']=r['bytes']; c['target_sha256']=r['sha256']
        c['comparison']='extent-mismatch' if c['compiled_bytes']!=r['bytes'] else 'unmatched'
    result=dict(compiler=version,normalization='none; unequal complete extents are not aligned',functions=compiled)
    outputs={'observations.json':json.dumps(observations,indent=2)+'\n','target.asm':asm,'comparison.json':json.dumps(result,indent=2)+'\n'}
    for name,value in outputs.items():
        if record: (P/name).write_text(value, encoding="utf-8")
        else: assert (P/name).read_text(encoding="utf-8")==value,name
    print('PASS: full target digest, 3 complete FDE/CFGs, swap PLT binding, 217 byte flips')
    for c in compiled: print(f"{c['name']}: Rust {c['compiled_bytes']} / target {c['target_bytes']} bytes: {c['comparison']}")
if __name__=='__main__': main()
