#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline rustc object comparison; never loads or executes the captured ELF."""
import argparse, hashlib, io, json, pathlib, subprocess, tempfile
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, SIZE = 0x64f06c0, 88

def sha(b): return hashlib.sha256(b).hexdigest()
def read(elf, va, n):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
            off = va-s['sh_addr']
            return s.name, s['sh_offset']+off, s.data()[off:off+n]
    raise AssertionError('range not file backed')

def object_record(path):
    e = ELFFile(io.BytesIO(path.read_bytes()))
    symbols = e.get_section_by_name('.symtab')
    candidates = [s for s in symbols.iter_symbols() if '13STATIC_CONFIG' in s.name and s['st_info']['type']=='STT_OBJECT']
    assert len(candidates)==1
    sym=candidates[0]; idx=sym['st_shndx']; sec=e.get_section(idx)
    assert sym['st_size']==SIZE and sec['sh_addralign']==8
    data=sec.data()[sym['st_value']:sym['st_value']+SIZE]
    rels=[]
    for rsec in e.iter_sections():
        if isinstance(rsec,RelocationSection) and rsec['sh_info']==idx:
            for r in rsec.iter_relocations():
                s=e.get_section(rsec['sh_link']).get_symbol(r['r_info_sym'])
                rels.append({'offset':r['r_offset']-sym['st_value'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':s.name or e.get_section(s['st_shndx']).name})
    assert len(rels)==1 and rels[0]['offset']==0 and rels[0]['type']==1 and rels[0]['addend']==0
    assert 'FnOnce9call_once' in rels[0]['symbol']
    return data, {'symbol':sym.name,'size':SIZE,'alignment':sec['sh_addralign'],'section':sec.name,'relocations':rels,'object_sha256':sha(path.read_bytes())}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--write',action='store_true'); args=ap.parse_args()
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes(); assert sha(raw)==DIGEST
    e=ELFFile(io.BytesIO(raw)); section, offset, target=read(e,VA,SIZE); assert section=='.data'
    rels=[{'offset':r['r_offset']-VA,'type':r['r_info_type'],'symbol_index':r['r_info_sym'],'addend':r['r_addend']} for r in e.get_section_by_name('.rela.dyn').iter_relocations() if VA-7 <= r['r_offset'] < VA+SIZE]
    expected_rels=[{'offset':0,'type':8,'symbol_index':0,'addend':0x17785f0}]
    assert rels==expected_rels
    commands=[]; records=[]; datas=[]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        d=pathlib.Path(td)
        for iteration in range(2):
            out=d/str(iteration); out.mkdir()
            for name, source in [('node115_chain_name_codec','node115-chain-name-codec'),('node115_spot_mark_codec','node115-spot-mark-codec')]:
                command=['rustc','--edition=2021','--crate-name',name,'--crate-type','rlib','-C','opt-level=3',f'src/{source}/src/lib.rs','-o',str(out/f'lib{name}.rlib')]
                subprocess.run(command,cwd=ROOT,check=True,capture_output=True); commands.append([x.replace(str(out),'<BUILD>') for x in command])
            command=['rustc','--edition=2021','--crate-name','global_constants','--crate-type','rlib','--emit=obj','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1']
            for name in ['node115_chain_name_codec','node115_spot_mark_codec']:
                command+=['--extern',f'{name}={out}/lib{name}.rlib']
            command+=['src/global-constants/src/lib.rs','-o',str(out/'constants.o')]
            result=subprocess.run(command,cwd=ROOT,check=True,capture_output=True,text=True)
            commands.append([x.replace(str(out),'<BUILD>') for x in command])
            data, record=object_record(out/'constants.o'); datas.append(data); records.append(record)
    assert records[0]==records[1] and datas[0]==datas[1]
    rebuilt=datas[0]
    def validate(t, rs):
        assert len(t)==SIZE and t==rebuilt and rs==expected_rels
    validate(target,rels)
    controls=[]
    for i in range(SIZE):
        changed=bytearray(target); changed[i]^=1
        try: validate(bytes(changed),rels)
        except AssertionError: controls.append(f'byte-{i}')
        else: raise AssertionError('byte corruption accepted')
    variants=[('truncated',target[:-1],rels),('extended',target+b'\0',rels),('missing-relocation',target,[])]
    for key in ('offset','type','symbol_index','addend'):
        r=[dict(rels[0])]; r[0][key]+=1; variants.append((f'relocation-{key}',target,r))
    for name,t,r in variants:
        try: validate(t,r)
        except AssertionError: controls.append(name)
        else: raise AssertionError('control accepted')
    # Focused, complete consumer decode binds the cell to its known GOT slot and state offset.
    _,_,body=read(e,0x15474d0,89)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    ins=list(md.disasm(body,0x15474d0)); assert sum(i.size for i in ins)==len(body)
    refs=[i.address+i.size+o.mem.disp for i in ins for o in i.operands if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP]
    assert 0x64e0918 in refs
    got=[r for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64e0918]
    assert len(got)==1 and got[0]['r_info_type']==8 and got[0]['r_addend']==VA
    assert next(i for i in ins if i.address==0x15474dc).bytes.hex()=='8b4350'
    assert next(i for i in ins if i.address==0x15474df).bytes.hex()=='85c0'
    assert next(i for i in ins if i.address==0x15474e3).bytes.hex()=='0fb64348'
    sources={str(f.relative_to(ROOT)):sha(f.read_bytes()) for crate in ('global-constants','node115-chain-name-codec','node115-spot-mark-codec') for f in sorted((ROOT/'src'/crate/'src').rglob('*.rs'))}
    metrics={'target_sha256':DIGEST,'target':{'va':hex(VA),'file_offset':hex(offset),'section':section,'size':SIZE,'bytes_hex':target.hex(),'sha256':sha(target),'relocations':rels},'rebuilt':records[0],'source_sha256':sources,'commands':commands[:3], 'versions':{'rustc':subprocess.check_output(['rustc','-vV'],text=True).strip(),'python':subprocess.check_output(['python3','--version'],text=True).strip(),'capstone':capstone.__version__,'pyelftools':elftools.__version__},'comparison':{'raw_equal_bytes':88,'non_relocation_equal_bytes':80,'relocation_field_bytes':8,'byte_mismatches':[],'normalization_masks':[],'unresolved_relocation_targets':1,'initializer_body_compared':False,'two_builds_equal':True},'negative_controls':{'rejected':len(controls),'cases':controls},'consumer':{'va':'0x15474d0','size':89,'sha256':sha(body),'got':'0x64e0918','got_addend':hex(VA)}}
    evidence='\n'.join(f'{i.address:#x}: {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    evidence+='\nTarget bytes: '+target.hex()+'\nRebuilt bytes: '+rebuilt.hex()+'\n'
    evidence+='Target relocation: '+json.dumps(rels)+'\nObject relocation: '+json.dumps(records[0]['relocations'])+'\n'
    evidence+='Compiler diagnostics (unmodified existing source):\n'+result.stderr.rstrip()+'\n'
    if args.write:
        (P/'measurements.json').write_text(json.dumps(metrics,indent=2)+'\n', encoding="utf-8"); (P/'raw-evidence.txt').write_text(evidence, encoding="utf-8")
    else:
        assert metrics==json.loads((P/'measurements.json').read_text(encoding="utf-8"))
        assert evidence==(P/'raw-evidence.txt').read_text(encoding="utf-8")
    print('PASS: 88/88 file bytes equal; 80 non-relocation bytes; 8 relocation bytes; 1 initializer target unresolved; 2 identical builds; 95 negative controls rejected')
if __name__=='__main__': main()
