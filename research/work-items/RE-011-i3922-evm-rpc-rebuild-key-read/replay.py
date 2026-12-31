#!/usr/bin/env python3
"""Static #115 checks and execution of authored Rust tests only. Root, no args."""
import hashlib, json, subprocess, pathlib, io
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
ROOT=pathlib.Path(__file__).resolve().parents[3]
P=pathlib.Path(__file__).resolve().parent
W=ROOT/'work/worker44-key-read-replay'; W.mkdir(parents=True,exist_ok=True)
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw=TARGET.read_bytes(); assert hashlib.sha256(raw).hexdigest()==SHA
elf=ELFFile(io.BytesIO(raw))
def read(va,n):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off=s['p_offset']+va-s['p_vaddr']; return raw[off:off+n]
    raise AssertionError(hex(va))
START,END=0x3d48700,0x3d4882d
body=read(START,END-START)
cs=Cs(CS_ARCH_X86,CS_MODE_64)
ins=list(cs.disasm(body,START)); assert sum(i.size for i in ins)==len(body)
# Semantic instruction obligations, independent of the full-image digest.
FACTS={
0x3d4870c:('mov','r15, qword ptr [rsi + 0x18]'),
0x3d48716:('call','0x3d47d20'),
0x3d4871b:('mov','qword ptr [rsp + 0x18], 0'),
0x3d48724:('mov','qword ptr [rsp + 0x20], 1'),
0x3d4872d:('mov','qword ptr [rsp + 0x28], 0'),
0x3d4873b:('mov','edx, 2'),
0x3d48743:('call','0x3d9e820'),
0x3d4875e:('mov','rsi, qword ptr [r15 + 0x40]'),
0x3d4876c:('call','0x3d5e960'),
0x3d48779:('neg','rcx'),
0x3d4877c:('jno','0x3d487d4'),
0x3d4877e:('cmp','dword ptr [rsp + 0x38], 1'),
0x3d48783:('jne','0x3d487f2'),
0x3d487a8:('call','0x3d48180'),
0x3d487c3:('inc','rax'),
0x3d487c6:('mov','qword ptr [rbx], rax'),
0x3d487d9:('mov','qword ptr [rbx + 8], 3'),
0x3d487e9:('mov','qword ptr [rbx], 2'),
0x3d487f2:('mov','qword ptr [rbx], 0'),
0x3d48815:('call','0x63f0a50'),
0x3d48820:('call','0x3d54580'),
0x3d48828:('call','0x63f0a50'),
}
def facts(data):
    decoded={i.address:(i.mnemonic,i.op_str) for i in cs.disasm(data,START)}
    for va,expected in FACTS.items(): assert decoded.get(va)==expected,(hex(va),decoded.get(va),expected)
facts(body)
for va in FACTS:
    mutant=bytearray(body);mutant[va-START]=0xcc
    try:facts(mutant)
    except AssertionError:pass
    else:raise AssertionError('accepted changed instruction')
# Decode real unwind ownership, not a start-table estimate.
fdes=[f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE) and f['initial_location']==START]
assert len(fdes)==1
fde=fdes[0];assert fde['address_range']==END-START
# Every local branch targets a decoded instruction; both cleanup pads retained.
boundaries={i.address for i in ins}
for i in ins:
    if i.mnemonic.startswith('j'):
        assert int(i.op_str,16) in boundaries
assert read(0x43c8a5e,5)[0]==0xe8
assert 0x43c8a63+int.from_bytes(read(0x43c8a5f,4),'little',signed=True)==START
rel=elf.get_section_by_name('.rela.dyn'); dyn=elf.get_section(rel['sh_link'])
slots={}
for r in rel.iter_relocations():
    if r['r_offset'] in (0x64df4a0,0x64e61b0,0x64e61b8):
        slots[hex(r['r_offset'])]={'type':r['r_info_type'],'addend':hex(r['r_addend']),'symbol':dyn.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else None}
expected_slots={'0x64df4a0':0x635de30,'0x64e61b0':0x5d35050,'0x64e61b8':0x5d35010}
def slot_facts(rows):
    assert set(rows)==set(expected_slots)
    for key,value in expected_slots.items():
        assert rows[key]['type']==8 and int(rows[key]['addend'],16)==value
slot_facts(slots)
for key in expected_slots:
    mutant={k:dict(v) for k,v in slots.items()};mutant[key]['addend']=hex(expected_slots[key]+1)
    try:slot_facts(mutant)
    except AssertionError:pass
    else:raise AssertionError('accepted changed relocation')
report={'target_sha256':SHA,'range':[hex(START),hex(END)],'body_sha256':hashlib.sha256(body).hexdigest(),'bytes':len(body),'instructions':len(ins),'fde_offset':hex(fde.offset),'cie_offset':hex(fde.cie.offset),'facts':len(FACTS),'changed_instruction_controls':len(FACTS),'relocation_controls':3,'relocations':slots}
print(json.dumps(report,indent=2, sort_keys=True),flush=True)
text='\n'.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
assert text==(P/'target.asm').read_text()
for slot in slots:
    va=int(slot,16)
    references=[i.address for i in ins if i.mnemonic=='call' and '[rip' in i.op_str and i.address+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)==va]
    print('slot',slot,'callers',','.join(hex(x) for x in references),flush=True)
# Two fresh full component builds, each with a separate ignored target directory.
for n in (1,2):
    dest=W/f'build{n}'
    subprocess.run(['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path',str(ROOT/'src/evm-rpc/Cargo.toml'),'--target-dir',str(dest)],check=True,cwd=ROOT)
    deps=dest/'debug/deps';lib=dest/'debug/libevm_rpc.rlib'
    out=W/f'checks{n}'
    subprocess.run(['rustc','+1.95.0','--edition=2021','--test',str(P/'checks.rs'),'--extern',f'evm_rpc={lib}','-L',f'dependency={deps}','-o',str(out)],check=True,cwd=ROOT)
    subprocess.run([str(out)],check=True,cwd=ROOT)
print('PASS: complete target FDE, 22 instruction and 3 relocation mutation controls, 2 component builds and 2 x 3 Rust tests',flush=True)
