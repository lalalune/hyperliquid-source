#!/usr/bin/env python3
"""Static #115 ABI checks; execute only independently authored Rust."""
import hashlib, importlib.util, io, json, pathlib, subprocess
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
# Reuse only ELF/FDE utilities from the previous committed packet, not its claims.
spec=importlib.util.spec_from_file_location('previous',HERE.parent/'RE-010-i3924-action-dispatch-rebuild-display-wrapper/replay.py')
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
PIN=p.PIN; START=0x2c76380; END=0x2c766dc
WORK=ROOT/'work/worker18/core-ownership'
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def sha(b):return hashlib.sha256(b).hexdigest()
FACT_TEXT="""2c76391|mov|r14, rcx
2c76394|mov|r15, rsi
2c76397|mov|rbx, rdi
2c7639a|mov|r13, qword ptr [rcx + 0x10]
2c763a1|je|0x2c76406
2c763a7|cmp|r13, 0x14
2c763ab|ja|0x2c76437
2c763b5|cmp|r13, 3
2c763b9|jb|0x2c76437
2c763bb|mov|rcx, qword ptr [r15 + 0x3f88]
2c763c5|neg|rax
2c763d2|jno|0x2c76463
2c763d8|mov|r12, qword ptr [r15 + 0x3f90]
2c763ec|mov|rsi, qword ptr [r15 + 0x3fa0]
2c763f3|mov|rax, qword ptr [r15 + 0x3f98]
2c76413|call|0x2dcd870
2c76422|jo|0x2c76433
2c76424|jae|0x2c76433
2c7642b|xor|edx, edx
2c76437|mov|word ptr [rbx], ax
2c7643a|mov|rsi, qword ptr [r14]
2c76440|je|0x2c7644e
2c76442|mov|rdi, qword ptr [r14 + 8]
2c76446|xor|edx, edx
2c76463|mov|rax, qword ptr [r15 + 0x3fa0]
2c7646d|je|0x2c7649a
2c7646f|mov|rdx, qword ptr [r15 + 0x3f98]
2c76478|cmp|rdx, rcx
2c7647b|cmovae|rsi, rcx
2c7647f|sub|rdx, rsi
2c76485|sub|rdi, rdx
2c7648b|sub|rsi, rdi
2c7648e|ja|0x2c764a0
2c764a7|lea|rbx, [rdx + rdx*2]
2c764ab|shl|rbx, 4
2c764c8|mov|edx, 2
2c764cd|mov|qword ptr [rsp], rdx
2c764d1|mov|qword ptr [rsp + 8], rbx
2c764d6|mov|qword ptr [rsp + 0x10], r12
2c764db|mov|qword ptr [rsp + 0x18], rax
2c764e0|mov|qword ptr [rsp + 0x20], rcx
2c764e5|mov|qword ptr [rsp + 0x28], 0
2c764ee|mov|qword ptr [rsp + 0x30], r12
2c764f3|mov|qword ptr [rsp + 0x38], rax
2c764f8|mov|qword ptr [rsp + 0x40], rsi
2c7651b|lea|rbx, [rbx + 0x30]
2c7652a|cmp|qword ptr [rax + 0x28], r13
2c76578|mov|rdi, qword ptr [rax + 0x20]
2c7658c|mov|ax, 0xe4
2c76604|lea|rdx, [rax + 0x18]
2c76613|call|0x23876e0
2c76618|test|rax, rax
2c7661d|cmp|qword ptr [rdx + 0x10], r13
2c76623|mov|rdi, qword ptr [rdx + 8]
2c7663c|movabs|rbx, 0x8000000000000000
2c76651|mov|qword ptr [rsp + 0x10], rax
2c76656|movups|xmm0, xmmword ptr [r14]
2c76663|mov|eax, dword ptr [rcx + 0x10]
2c7666a|movups|xmm0, xmmword ptr [rcx]
2c76685|call|0x2dbff30
2c76692|cmp|rsi, rbx
2c76695|je|0x2c766ac
2c7669a|je|0x2c766ac
2c766a4|xor|edx, edx
2c766b1|mov|word ptr [rbx], 0x1a2
2c766b6|jmp|0x2c7644e
2c766c0|mov|rsi, qword ptr [r14]
2c766c6|je|0x2c766d4
2c766d7|call|0x63f0a50"""
FACTS={int(a,16):(m,o) for a,m,o in (s.split('|') for s in FACT_TEXT.splitlines())}
def check(raw):
    ins=p.rows(raw,START);assert sum(i.size for i in ins)==len(raw)
    observed={i.address:(i.mnemonic,i.op_str) for i in ins}
    for a,want in FACTS.items():assert observed.get(a)==want,(hex(a),observed.get(a),want)
    for i in ins:
        if i.group(p.capstone.CS_GRP_JUMP):assert i.operands[0].imm in observed
    return ins
def main():
    WORK.mkdir(parents=True,exist_ok=True)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    elf=ELFFile(io.BytesIO(data));raw=p.get(elf,START,END-START)
    assert sha(raw)=='c62228768dba0728cc302de45383c29ed52c692c394939651959ca7e905dc677'
    _,fdes=p.eh_frame_records(data,p.sections(data));fde={f['start']:f for f in fdes}
    assert fde[START]['end']==END
    ins=check(raw);rejected=[]
    for a in FACTS:
        i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
        try:check(bad)
        except AssertionError:rejected.append(hex(a))
        else:raise AssertionError('accepted corruption')
    xref=p.rows(p.get(elf,0x239228d,5),0x239228d)[0]
    assert xref.mnemonic=='call' and xref.operands[0].imm==START
    relocs={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    bindings=[]
    for slot in [0x64df4a0,0x64df9f8]:
        r=relocs[slot];entry={'slot':hex(slot),'type':r['r_info_type'],'addend':hex(r['r_addend'])}
        if slot==0x64df4a0:assert (r['r_info_type'],r['r_addend'])==(8,0x635de30);entry['role']='release_bytes'
        else:
            assert r['r_info_type']==6
            entry['symbol']=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name;assert entry['symbol']=='bcmp'
        bindings.append(entry)
    calls=[]
    for i in ins:
        if i.mnemonic!='call':continue
        op=i.operands[0];c={'site':hex(i.address),'bytes':i.bytes.hex()}
        if op.type==p.capstone.x86.X86_OP_IMM:c['target']=hex(op.imm)
        elif op.type==p.capstone.x86.X86_OP_MEM:
            slot=i.address+i.size+op.mem.disp;assert slot in (0x64df4a0,0x64df9f8);c['slot']=hex(slot)
        else:assert i.op_str=='rbx';c['slot']='0x64df9f8';c['binding_load']='0x2c765a9'
        calls.append(c)
    assert p.get(elf,0x2c765a9,7)==bytes.fromhex('488b1d48948603')
    helpers=[]
    for address in [0x2dcd870,0x2dbff30,0x23876e0,relocs[0x64df4a0]['r_addend']]:
        f=fde[address];helpers.append({'fde':[hex(address),hex(f['end'])],'sha256':sha(p.get(elf,address,f['end']-address))})
    command=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',str(HERE/'probe.rs')]
    for suffix in ['a','b']:run(command+['-o',str(WORK/f'{suffix}.o')])
    a=(WORK/'a.o').read_bytes();assert a==(WORK/'b.o').read_bytes()
    obj=ELFFile(io.BytesIO(a));candidate=obj.get_section_by_name('.text.display_core').data()
    symbol=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='display_core')
    assert symbol['st_value']==0 and symbol['st_size']==len(candidate)
    rs=obj.get_section_by_name('.rela.text.display_core');syms=obj.get_section(rs['sh_link'])
    source_relocs=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name} for r in rs.iter_relocations()]
    assert {r['symbol'] for r in source_relocs}=={'remove_name','insert_name','next_tree','compare_bytes','release_bytes'}
    assert all(r['type']==9 and r['addend']==-4 for r in source_relocs)
    run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3',str(HERE/'probe.rs'),'-o',str(WORK/'test-profile.o')])
    testelf=ELFFile(io.BytesIO((WORK/'test-profile.o').read_bytes()))
    assert testelf.get_section_by_name('.text.display_core').data()==candidate
    run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=probe','-C','opt-level=3',str(HERE/'probe.rs'),'-o',str(WORK/'libprobe.rlib')])
    run(['rustc','--edition=2024','--test',str(HERE/'check.rs'),'--extern',f'probe={WORK}/libprobe.rlib','-o',str(WORK/'check')])
    testlog=run([str(WORK/'check'),'--test-threads=1'])
    (HERE/'original.tsv').write_text('address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins), encoding="utf-8")
    (HERE/'candidate.hex').write_text(candidate.hex()+'\n', encoding="utf-8")
    listing=run(['objdump','-dr','-Mintel',str(WORK/'a.o')]).replace(str(WORK),'work/worker18/core-ownership')
    (HERE/'compiler.txt').write_text('\n'.join(x.rstrip() for x in listing.splitlines())+'\n', encoding="utf-8")
    result={'target_sha256':PIN,'source_sha256':sha((HERE/'probe.rs').read_bytes()),'target_fde':[hex(START),hex(END)],'original_sha256':sha(raw),'target_length':len(raw),'candidate_length':len(candidate),'candidate_sha256':sha(candidate),'comparison':'extent-mismatch' if len(raw)!=len(candidate) else 'unmatched','raw_equal':raw==candidate,'normalization_masks':[],'repeat_objects_equal':True,'test_profile_body_equal':True,'static_facts':len(FACTS),'semantic_corruptions_rejected':len(rejected),'xref':hex(xref.address),'target_calls':calls,'target_bindings':bindings,'helper_extents':helpers,'source_relocations':source_relocs,'rust_tests':3,'synthetic_vectors':23*4*3+4+4+sum(2*c*sum(n+1 for n in range(c+1)) for c in range(1,9)),'tools':{'rustc':run(['rustc','--version']).strip(),'binutils':run(['objdump','--version']).splitlines()[0],'capstone':p.capstone.__version__},'limits':'Normal-return boundary probe. Native helpers not linked; unwind cleanup omitted; no target execution, emulation or whole-handler identity.'}
    (HERE/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print(json.dumps(result,indent=2));print(testlog)
if __name__=='__main__':main()
