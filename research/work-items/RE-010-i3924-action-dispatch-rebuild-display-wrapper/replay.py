#!/usr/bin/env python3
"""Static target checks and independent compiler output. Never execute captured code."""
import hashlib, io, json, pathlib, struct, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2392200,0x2392308
WORK=ROOT/'work/worker18/replay'
WORK.mkdir(parents=True,exist_ok=True)
def sha(x): return hashlib.sha256(x).hexdigest()
def run(args): return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(elf,va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise ValueError(f'unbacked {va:x}')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def rows(raw,base): return list(md.disasm(raw,base))
# These instruction assertions are separate from the full-body digest check.
FACTS={0x18:('cmp','r14, 0x65'),0x1c:('jb','0x239222d'),0x1e:('mov','word ptr [rbx + 0x10], 0x158'),0x24:('mov','qword ptr [rbx + 0x18], rsi'),0x2d:('test','r14, r14'),0x68:('mov','r15d, 1'),0x6e:('mov','qword ptr [rsp + 8], r14'),0x73:('mov','qword ptr [rsp + 0x10], r15'),0x78:('mov','qword ptr [rsp + 0x18], r14'),0x87:('mov','rsi, rcx'),0x8a:('mov','rcx, rax'),0x8d:('call','0x2c76380'),0x92:('cmp','word ptr [rsp + 0x20], 0x1a2'),0x9b:('mov','byte ptr [rbx], 0xe'),0xde:('movaps','xmmword ptr [rbx + 0x10], xmm0'),0xe2:('mov','byte ptr [rbx], 0xf'),0xfa:('mov','edi, 1')}
FACTS.update({0x14:('mov','r14, qword ptr [rsi + 0x10]'),0x38:('mov','r12, qword ptr [rsi + 8]'),0x3c:('mov','rdi, r14'),0x51:('mov','rdi, rax'),0x54:('mov','rsi, r12'),0x57:('mov','rdx, r14'),0x82:('lea','rax, [rsp + 8]'),0x99:('jne','0x23922a0'),0xff:('mov','rsi, r14')})
FACTS.update({0xa0:('movaps','xmm0, xmmword ptr [rsp + 0x80]'),0xa8:('movaps','xmmword ptr [rbx + 0x70], xmm0'),0xac:('movaps','xmm0, xmmword ptr [rsp + 0x70]'),0xb1:('movaps','xmmword ptr [rbx + 0x60], xmm0'),0xb5:('movaps','xmm0, xmmword ptr [rsp + 0x60]'),0xba:('movaps','xmmword ptr [rbx + 0x50], xmm0'),0xbe:('movaps','xmm0, xmmword ptr [rsp + 0x20]'),0xc3:('movaps','xmm1, xmmword ptr [rsp + 0x30]'),0xc8:('movaps','xmm2, xmmword ptr [rsp + 0x40]'),0xcd:('movaps','xmm3, xmmword ptr [rsp + 0x50]'),0xd2:('movaps','xmmword ptr [rbx + 0x40], xmm3'),0xd6:('movaps','xmmword ptr [rbx + 0x30], xmm2'),0xda:('movaps','xmmword ptr [rbx + 0x20], xmm1')})
def check_facts(raw):
    observed={i.address-START:(i.mnemonic,i.op_str) for i in rows(raw,START)}
    for offset,expected in FACTS.items():
        assert observed.get(offset)==expected,(hex(offset),observed.get(offset),expected)

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
    elf=ELFFile(io.BytesIO(data)); raw=get(elf,START,END-START)
    assert sha(raw)=='483533a7ffcc753a1eca1d168a2e937f8523919de2a2d23a06e0c453a44be3a5'
    _,fdes=eh_frame_records(data,sections(data))
    assert [(f['start'],f['end']) for f in fdes if f['start']==START]==[(START,END)]
    assert [(f['start'],f['end']) for f in fdes if f['start']==0x2bdbaa0]==[(0x2bdbaa0,0x2bdcb65)]
    caller=rows(get(elf,0x2bdc670,5),0x2bdc670)[0]
    assert caller.mnemonic=='call' and caller.operands[0].imm==START
    ins=rows(raw,START); assert sum(i.size for i in ins)==len(raw)
    boundaries={i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP): assert i.operands[0].imm in boundaries
    check_facts(raw)
    rejected=[]
    for off in FACTS:
        i=next(i for i in ins if i.address==START+off)
        bad=bytearray(raw);bad[off+i.size-1]^=1
        try:check_facts(bad)
        except AssertionError:rejected.append(hex(off))
        else:raise AssertionError('corruption accepted')
    reloc={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    sym=elf.get_section_by_name('.dynsym')
    calls=[]
    names=['name_allocate','memcpy','display_core','name_allocation_failed']
    for i,name in zip([i for i in ins if i.mnemonic=='call'],names,strict=True):
        row={'instruction':hex(i.address),'bytes':i.bytes.hex(),'role':name}
        op=i.operands[0]
        if op.type==capstone.x86.X86_OP_IMM:
            row['target']=hex(op.imm);assert op.imm==0x2c76380
        else:
            slot=i.address+i.size+op.mem.disp;r=reloc[slot]
            assert (slot,r['r_info_type'],r['r_addend']) == {'name_allocate':(0x64df480,8,0x6355830),'memcpy':(0x64df508,6,0),'name_allocation_failed':(0x64df498,8,0x141e264)}[name]
            row.update(slot=hex(slot),relocation_type=r['r_info_type'],addend=hex(r['r_addend']))
            if r['r_info_sym']:
                row['symbol']=sym.get_symbol(r['r_info_sym']).name; assert row['symbol']=='memcpy'
            else:
                assert r['r_info_type']==8
                fs=[f for f in fdes if f['start']==r['r_addend']];assert len(fs)==1
                row['helper_fde']=[hex(fs[0]['start']),hex(fs[0]['end'])]
                row['helper_sha256']=sha(get(elf,fs[0]['start'],fs[0]['end']-fs[0]['start']))
        calls.append(row)
    command=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',str(HERE/'probe.rs')]
    bodies=[]; objects=[]
    for name in ['a','b']:
        obj=WORK/f'{name}.o';run(command+['-o',str(obj)]);objects.append(obj.read_bytes())
        compiled=ELFFile(io.BytesIO(objects[-1]));sec=compiled.get_section_by_name('.text.display_wrapper');bodies.append(sec.data())
    assert objects[0]==objects[1] and bodies[0]==bodies[1]
    obj=ELFFile(io.BytesIO(objects[0]));rs=obj.get_section_by_name('.rela.text.display_wrapper');symbols=obj.get_section(rs['sh_link'])
    source_relocations=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':symbols.get_symbol(r['r_info_sym']).name} for r in rs.iter_relocations()]
    assert [r['symbol'] for r in source_relocations]==names
    assert all(r['type']==9 and r['addend']==-4 for r in source_relocations)
    candidate=bodies[0]
    fn=[s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='display_wrapper']; assert len(fn)==1 and fn[0]['st_value']==0 and fn[0]['st_size']==len(candidate)
    assert len(candidate)!=len(raw),'review comparison if compiler extent changes'
    # No resizing, placement, transplantation, or masking is performed.
    (HERE/'candidate.hex').write_text(candidate.hex()+'\n', encoding="utf-8")
    (HERE/'original.tsv').write_text('address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins), encoding="utf-8")
    (HERE/'compiler.txt').write_text(run(['objdump','-dr','-Mintel',str(WORK/'a.o')]).replace(str(WORK),'work/worker18/replay'), encoding="utf-8")
    listing=HERE/'compiler.txt'; listing.write_text('\n'.join(line.rstrip() for line in listing.read_text(encoding="utf-8").splitlines())+'\n', encoding="utf-8")
    testobj=WORK/'test-profile.o'
    run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3',str(HERE/'probe.rs'),'-o',str(testobj)])
    testelf=ELFFile(io.BytesIO(testobj.read_bytes()))
    assert testelf.get_section_by_name('.text.display_wrapper').data()==candidate
    rlib=WORK/'libprobe.rlib'
    run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=probe','-C','opt-level=3',str(HERE/'probe.rs'),'-o',str(rlib)])
    run(['rustc','--edition=2024','--test',str(HERE/'check.rs'),'--extern',f'probe={rlib}','-o',str(WORK/'check')])
    testlog=run([str(WORK/'check'),'--test-threads=1'])
    result={'target_sha256':PIN,'source_sha256':sha((HERE/'probe.rs').read_bytes()),'fde':[hex(START),hex(END)],'caller':hex(caller.address),'original_sha256':sha(raw),'target_length':len(raw),'source_length':len(candidate),'source_body_sha256':sha(candidate),'comparison':'extent-mismatch','raw_equal':False,'normalization_masks':[],'two_build_objects_equal':True,'test_profile_body_equal':True,'target_calls':calls,'source_relocations':source_relocations,'static_facts':len(FACTS),'corruptions_rejected':rejected,'synthetic_wrapper_vectors':413,'tools':{'rustc':run(['rustc','--version']).strip(),'objdump':run(['objdump','--version']).splitlines()[0],'capstone':capstone.__version__},'limits':'Unplaced external core/allocator, unmatched complete bodies; no target execution or full action identity.'}
    (HERE/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print(json.dumps(result,indent=2));print(testlog)
if __name__=='__main__':main()
