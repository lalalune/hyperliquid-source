#!/usr/bin/env python3
"""Static #115 inspection and independent Rust only; no captured execution."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
WORK=ROOT/'work/w18/referrer-drop-replay'
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4535f30,0x4535feb
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
FACTS='''4535f3a|mov|rsi, qword ptr [rdi + 0x18]
4535f41|je|0x4535f4f
4535f43|mov|rdi, qword ptr [rbx + 0x20]
4535f47|xor|edx, edx
4535f4f|mov|rsi, qword ptr [rbx + 0x30]
4535f56|neg|rax
4535f59|jno|0x4535f99
4535f5b|mov|rcx, qword ptr [rbx + 0x38]
4535f62|je|0x4535fb2
4535f64|mov|rdx, qword ptr [rbx + 0x40]
4535f68|mov|rax, qword ptr [rbx + 0x48]
4535f6c|mov|qword ptr [rsp + 0x10], 0
4535f75|mov|qword ptr [rsp + 0x18], rcx
4535f7a|mov|qword ptr [rsp + 0x20], rdx
4535f7f|mov|qword ptr [rsp + 0x30], 0
4535f88|mov|qword ptr [rsp + 0x38], rcx
4535f8d|mov|qword ptr [rsp + 0x40], rdx
4535f92|mov|ecx, 1
4535f99|jae|0x4535fe3
4535f9b|mov|rdi, qword ptr [rbx + 0x38]
4535f9f|shl|rsi, 5
4535fa3|xor|edx, edx
4535fb2|xor|ecx, ecx
4535fb4|xor|eax, eax
4535fb6|mov|qword ptr [rsp + 8], rcx
4535fbb|mov|qword ptr [rsp + 0x28], rcx
4535fc0|mov|qword ptr [rsp + 0x48], rax
4535fd6|call|0x3905a40
4535fdb|cmp|qword ptr [rsp + 0x50], 0
4535fe1|jne|0x4535fd0'''
FACTS={int(a,16):(m,o) for a,m,o in (s.split('|') for s in FACTS.splitlines())}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(e,a,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise AssertionError('unbacked VA')
def check(raw):
    ins=list(MD.disasm(raw,START));assert sum(i.size for i in ins)==len(raw)
    obs={i.address:(i.mnemonic,i.op_str) for i in ins}
    for a,f in FACTS.items():assert obs.get(a)==f,(hex(a),obs.get(a),f)
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
            assert i.operands[0].imm in obs
    for a in [0x4535f49,0x4535fac]:
        i=next(i for i in ins if i.address==a)
        assert i.mnemonic==('call' if a==0x4535f49 else 'jmp')
        assert i.operands[0].type==capstone.x86.X86_OP_MEM
        assert i.address+i.size+i.operands[0].mem.disp==0x64df4a0
    return ins

def body(e,needle):
    symbols=[s for s in e.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type']=='STT_FUNC' and needle(s.name)]
    assert len(symbols)==1,[s.name for s in symbols]
    s=symbols[0];sec=e.get_section(s['st_shndx']);assert s['st_value']==0
    b=sec.data();assert len(b)==s['st_size']
    reloc=e.get_section_by_name('.rela'+sec.name);rs=[]
    if reloc:
        syms=e.get_section(reloc['sh_link'])
        for r in reloc.iter_relocations():
            sym=syms.get_symbol(r['r_info_sym']); name=sym.name or e.get_section(sym['st_shndx']).name
            rs.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
    return b,rs,s.name

def main():
    assert sys.argv[1:] in ([],['--record'])
    WORK.mkdir(parents=True,exist_ok=True)
    inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
    assert inputs['target_sha256']==PIN and inputs['seed_record']['binary_sha256']==PIN
    assert inputs['selected_function']['start']==hex(START) and inputs['selected_function']['end']==hex(END)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    e=ELFFile(io.BytesIO(data));raw=get(e,START,END-START)
    fdes={f['initial_location']:f['initial_location']+f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    assert fdes[START]==END
    ins=check(raw)
    corruptions=0
    for a in list(FACTS)+[0x4535f49,0x4535fac]:
        i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
        try:check(bad)
        except AssertionError:corruptions+=1
        else:raise AssertionError('static corruption accepted')
    xrefs=[]
    for a,t,parent in [(0x3c1941c,0x3ccb770,0x3c193d0),(0x3c19665,0x3ccb770,0x3c193d0),(0x3ccb9a0,0x458fc90,0x3ccb770),(0x458ff7c,START,0x458fc90),(0x458ff9c,START,0x458fc90)]:
        b=get(e,a,5);i=list(MD.disasm(b,a))[0];assert i.mnemonic=='call' and i.operands[0].imm==t
        assert parent<=a<a+5<=fdes[parent]
        xrefs.append(dict(site=hex(a),bytes=b.hex(),target=hex(t),caller_fde=[hex(parent),hex(fdes[parent])]))
    rela=next(r for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df4a0)
    assert rela['r_info_type']==8 and rela['r_addend']==0x635de30
    dependencies=[]
    for a in [0x3905a40,0x635de30]:
        dependencies.append(dict(start=hex(a),end=hex(fdes[a]),sha256=sha(get(e,a,fdes[a]-a))))
    assert dependencies[0]['sha256']==inputs['helper_record']['target_body_sha256']
    def compile(src,dst,level='3',extra=[]):
        run(['rustc','--edition=2024','--crate-name=referrer_drop','--crate-type=lib','--emit=obj','-C',f'opt-level={level}','-C','codegen-units=1','--remap-path-prefix',str(ROOT)+'=/node115',*extra,str(src),'-o',str(dst)])
    for n in ['a','b']:compile(HERE/'probe.rs',WORK/f'{n}.o')
    assert (WORK/'a.o').read_bytes()==(WORK/'b.o').read_bytes()
    obj=ELFFile(io.BytesIO((WORK/'a.o').read_bytes()))
    candidate,relocs,symbol=body(obj,lambda n:'drop_in_place' in n and '..Row$' in n)
    helper,hrel,hsym=body(obj,lambda n:'dying_next' in n)
    assert {r['type'] for r in relocs}=={4,9}
    assert all(r['addend']==-4 for r in relocs)
    assert sum(r['symbol']=='release' for r in relocs)==2
    assert all(r['symbol']=='release' or 'dying_next' in r['symbol'] for r in relocs)
    trials=[]
    compile(HERE/'abi_candidate.rs',WORK/'abi.o')
    ab,ar,_=body(ELFFile(open(WORK/'abi.o','rb')),lambda n:n=='drop_referrer')
    trials.append(dict(candidate='abi_candidate.rs',length=len(ab),sha256=sha(ab),relocations=ar))
    for level,extra,label in [('2',[],'owned-opt2'),('s',[],'owned-opts'),('3',['-C','llvm-args=-unroll-allow-peeling=false'],'owned-opt3-no-peel')]:
        compile(HERE/'probe.rs',WORK/(label+'.o'),level,extra)
        b,rs,_=body(ELFFile(open(WORK/(label+'.o'),'rb')),lambda n:'drop_in_place' in n and '..Row$' in n)
        trials.append(dict(candidate=label,length=len(b),sha256=sha(b),relocations=rs))
    logs=[]
    for level in ['0','3']:
        run(['rustc','--edition=2024','--cfg','test_allocator','-C',f'opt-level={level}',str(HERE/'check.rs'),'-o',str(WORK/f'check-{level}')])
        logs.append(run([str(WORK/f'check-{level}')]).strip())
    mutations=[('skip-code','std::ptr::drop_in_place(std::ptr::addr_of_mut!((*row).history));'),('skip-history','std::ptr::drop_in_place(std::ptr::addr_of_mut!((*row).code));'),('reverse-order','std::ptr::drop_in_place(std::ptr::addr_of_mut!((*row).history)); std::ptr::drop_in_place(std::ptr::addr_of_mut!((*row).code));')]
    controls=[]
    for name,statement in mutations:
        d=WORK/name;d.mkdir(exist_ok=True)
        s=(HERE/'probe.rs').read_text(encoding="utf-8").replace('std::ptr::drop_in_place::<Row> }','mutated_drop }')
        assert s!=(HERE/'probe.rs').read_text(encoding="utf-8")
        s+='\nunsafe fn mutated_drop(row:*mut Row) { unsafe { '+statement+' } }\n'
        (d/'probe.rs').write_text(s, encoding="utf-8");(d/'check.rs').write_bytes((HERE/'check.rs').read_bytes())
        run(['rustc','--edition=2024','--cfg','test_allocator','-C','opt-level=3',str(d/'check.rs'),'-o',str(d/'check')])
        p=subprocess.run([str(d/'check')],capture_output=True,text=True);assert p.returncode==101,(name,p.returncode,p.stderr)
        assert ('leaked allocation' if name!='reverse-order' else 'code must release first') in p.stderr
        controls.append(dict(name=name,exit=p.returncode))
    result=dict(target_sha256=PIN,fde=[hex(START),hex(END)],original_length=len(raw),original_sha256=sha(raw),source_sha256=sha((HERE/'probe.rs').read_bytes()),candidate_length=len(candidate),candidate_sha256=sha(candidate),candidate_symbol=symbol,comparison='extent-mismatch',raw_equal=False,normalization_masks=[],source_relocations=relocs,original_calls=[dict(site='0x4535f49',slot='0x64df4a0',target='0x635de30'),dict(site='0x4535fac',kind='tail-jump',slot='0x64df4a0',target='0x635de30'),dict(site='0x4535fd6',target='0x3905a40')],dependencies=dependencies,xrefs=xrefs,helper_candidate=dict(length=len(helper),sha256=sha(helper),symbol=hsym,relocations=hrel,original_length=fdes[0x3905a40]-0x3905a40,comparison='extent-mismatch'),repeat_objects_equal=True,static_corruptions=corruptions,rust_controls=controls,tests=logs,negative_trials=trials,tools=dict(rustc=run(['rustc','--version']).strip(),binutils=run(['objdump','--version']).splitlines()[0],capstone=capstone.__version__))
    assert len(candidate)!=len(raw) and len(helper)!=fdes[0x3905a40]-0x3905a40
    outputs={'comparison.json':json.dumps(result,indent=2)+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins),'candidate.hex':candidate.hex()+'\n','abi-candidate.hex':ab.hex()+'\n'}
    for name,value in outputs.items():
        if '--record' in sys.argv:(HERE/name).write_text(value, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==value,('replay mismatch',name)
    print('\n'.join(logs));print(f'PASS {corruptions} static corruptions; 3 Rust mutations; deterministic builds; original {len(raw)} / candidate {len(candidate)} bytes UNMATCHED; helper {len(helper)} / {fdes[0x3905a40]-0x3905a40} bytes UNMATCHED')
if __name__=='__main__':main()
