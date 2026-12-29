#!/usr/bin/env python3
"""Offline static checks plus authored Rust; default replay never writes tracked files."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x23876e0,0x23878fa
WORK=ROOT/'work/worker18/tree-cursor'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(elf,va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(f'unbacked {va:x}')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
FACT_TEXT='''23876e1|mov|rax, qword ptr [rdi + 0x40]
23876e8|je|0x2387723
23876ea|dec|rax
23876ed|mov|qword ptr [rdi + 0x40], rax
23876f1|cmp|dword ptr [rdi], 1
23876f4|jne|0x23878eb
23876fa|mov|rax, qword ptr [rdi + 8]
2387701|je|0x2387727
2387703|mov|rsi, qword ptr [rdi + 0x10]
2387707|mov|rcx, qword ptr [rdi + 0x18]
238770b|movzx|edx, word ptr [rax + 0x1ee]
2387712|cmp|rcx, rdx
2387715|jae|0x23877e0
2387723|xor|eax, eax
238772b|mov|rax, qword ptr [rdi + 0x10]
238772f|mov|rdx, qword ptr [rdi + 0x18]
238773b|and|rsi, 7
2387750|mov|rax, qword ptr [rax + 0x1f0]
2387765|cmp|rdx, 8
2387770|mov|rax, qword ptr [rax + 0x1f0]
23877a8|add|rsi, -8
23877ae|mov|qword ptr [rdi], 1
23877b5|mov|qword ptr [rdi + 8], rax
23877bc|movups|xmmword ptr [rcx], xmm0
23877bf|xor|ecx, ecx
23877c1|xor|esi, esi
23877c3|movzx|edx, word ptr [rax + 0x1ee]
23877cd|jb|0x238771b
23877e0|mov|rdx, qword ptr [rax]
23877e6|je|0x23878dc
23877ec|inc|rsi
23877ef|movzx|ecx, word ptr [rax + 0x1ec]
23877f9|cmp|cx, word ptr [rdx + 0x1ee]
2387800|jae|0x23877e0
2387805|je|0x2387842
2387807|lea|rax, [rdx + rcx*8]
238780b|add|rax, 0x1f8
2387814|and|r9, 7
2387820|mov|r8, qword ptr [rax]
2387823|lea|rax, [r8 + 0x1f0]
2387842|lea|rsi, [rcx + 1]
2387846|mov|r8, rdx
2387860|mov|rax, qword ptr [rax]
238788d|mov|r8, qword ptr [rax + 0x1f0]
238789b|add|r9, -8
23878a1|lea|rax, [rcx + rcx*4]
23878a5|lea|rax, [rdx + rax*4]
23878a9|add|rax, 0x110
23878af|lea|rcx, [rcx + rcx*2]
23878b3|lea|rdx, [rdx + rcx*8 + 8]
23878b8|mov|qword ptr [rdi + 8], r8
23878bc|mov|qword ptr [rdi + 0x10], 0
23878c4|mov|qword ptr [rdi + 0x18], rsi'''
FACTS={int(a,16):(m,o) for a,m,o in (line.split('|') for line in FACT_TEXT.splitlines())}
def check(raw):
    ins=list(md.disasm(raw,START));assert sum(i.size for i in ins)==len(raw)
    obs={i.address:(i.mnemonic,i.op_str) for i in ins}
    for a,w in FACTS.items():assert obs.get(a)==w,(hex(a),obs.get(a),w)
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in obs
    return ins

def main():
    assert sys.argv[1:] in ([],['--record'])
    WORK.mkdir(parents=True,exist_ok=True)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    elf=ELFFile(io.BytesIO(data));raw=get(elf,START,END-START)
    assert sha(raw)=='307b6bc9a614cf5645539f70f256dee13b086dfd04f84049f2219560b5c4e0b3'
    _,fdes=eh_frame_records(data,sections(data));fde={f['start']:f for f in fdes}
    assert fde[START]['end']==END
    ins=check(raw)
    for a in FACTS:
        i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
        try:check(bad)
        except AssertionError:pass
        else:raise AssertionError('accepted semantic corruption')
    xref=list(md.disasm(get(elf,0x2c76613,5),0x2c76613))[0]
    assert xref.mnemonic=='call' and xref.operands[0].imm==START
    assert fde[0x2c76380]['end']==0x2c766dc
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    panic=rel[0x64df830];assert panic['r_info_type']==8
    calls=[]
    for i in ins:
        if i.mnemonic=='call':
            op=i.operands[0];assert op.type==capstone.x86.X86_OP_MEM
            assert i.address+i.size+op.mem.disp==0x64df830
            calls.append({'site':hex(i.address),'slot':'0x64df830','target':hex(panic['r_addend'])})
    assert len(calls)==2
    locations=[]
    for site,va in [(0x23878dc,0x642fbc0),(0x23878eb,0x642e318)]:
        i=next(i for i in ins if i.address==site);assert i.mnemonic=='lea'
        assert i.address+i.size+i.operands[1].mem.disp==va
        locations.append({'site':hex(site),'address':hex(va),'prefix24_sha256':sha(get(elf,va,24))})
    command=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',str(HERE/'probe.rs')]
    for name in ['a','b']:run(command+['-o',str(WORK/f'{name}.o')])
    objdata=(WORK/'a.o').read_bytes();assert objdata==(WORK/'b.o').read_bytes()
    obj=ELFFile(io.BytesIO(objdata));candidate=obj.get_section_by_name('.text.next_tree').data()
    symbol=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='next_tree')
    assert symbol['st_value']==0 and symbol['st_size']==len(candidate)
    rs=obj.get_section_by_name('.rela.text.next_tree');sym=obj.get_section(rs['sh_link'])
    relocations=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':sym.get_symbol(r['r_info_sym']).name} for r in rs.iter_relocations()]
    assert {r['symbol'] for r in relocations}=={'BAD_TAG','MISSING_PARENT','tree_invariant_failed'}
    assert all(r['type']==9 and r['addend']==-4 for r in relocations)
    run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3',str(HERE/'probe.rs'),'-o',str(WORK/'test-profile.o')])
    test_obj=ELFFile(io.BytesIO((WORK/'test-profile.o').read_bytes()))
    assert test_obj.get_section_by_name('.text.next_tree').data()==candidate
    for crate,source in [('probe',HERE/'probe.rs'),('core_probe',HERE.parent/'RE-010-i3924-action-dispatch-rebuild-core-ownership/probe.rs')]:
        run(['rustc','--edition=2024','--crate-type=rlib',f'--crate-name={crate}','-C','opt-level=3',str(source),'-o',str(WORK/f'lib{crate}.rlib')])
    run(['rustc','--edition=2024',str(HERE/'check.rs'),'--extern',f'probe={WORK}/libprobe.rlib','--extern',f'core_probe={WORK}/libcore_probe.rlib','-o',str(WORK/'check')])
    testlog=run([str(WORK/'check')]).strip()
    for arg,code in [('bad-tag',71),('missing-parent',72)]:
        p=subprocess.run([str(WORK/'check'),arg],capture_output=True,text=True);assert p.returncode==code,(arg,p.returncode,p.stderr)
    target=panic['r_addend'];f=fde[target]
    result={'target_sha256':PIN,'target_fde':[hex(START),hex(END)],'target_body_sha256':sha(raw),'target_length':len(raw),'source_sha256':sha((HERE/'probe.rs').read_bytes()),'candidate_length':len(candidate),'candidate_sha256':sha(candidate),'raw_equal':candidate==raw,'comparison':'extent-mismatch' if len(candidate)!=len(raw) else 'unmatched','normalization_masks':[],'repeat_objects_equal':True,'test_profile_body_equal':True,'core_source_sha256':sha((HERE.parent/'RE-010-i3924-action-dispatch-rebuild-core-ownership/probe.rs').read_bytes()),'semantic_facts_and_corruptions':len(FACTS),'target_calls':calls,'panic_helper_fde':[hex(target),hex(f['end'])],'panic_helper_sha256':sha(get(elf,target,f['end']-target)),'opaque_locations':locations,'source_relocations':relocations,'tests':testlog,'failure_fixture_exit_codes':[71,72],'tools':{'rustc':run(['rustc','--version']).strip(),'binutils':run(['objdump','--version']).splitlines()[0],'capstone':capstone.__version__}}
    outputs={'comparison.json':json.dumps(result,indent=2)+'\n','candidate.hex':candidate.hex()+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins),'compiler.txt':run(['objdump','-dr','-Mintel',str(WORK/'a.o')]).replace(str(WORK),'work/worker18/tree-cursor')}
    outputs['compiler.txt']='\n'.join(line.rstrip() for line in outputs['compiler.txt'].splitlines())+'\n'
    for name,value in outputs.items():
        if '--record' in sys.argv:(HERE/name).write_text(value, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==value,('replay mismatch',name)
    print(testlog);print(f'PASS: {len(FACTS)} static facts and semantic corruptions; 2 failure controls; repeated objects equal; target {len(raw)} / source {len(candidate)} bytes ({result["comparison"]})')
if __name__=='__main__':main()
