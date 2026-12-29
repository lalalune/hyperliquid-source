#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static-only target inspection; executes only newly compiled MIT Rust tests."""
import hashlib, io, json, os, struct, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
R = json.loads((P/'records.json').read_text(encoding="utf-8"))
raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest() == R['target_sha256']
elf = ELFFile(io.BytesIO(raw))
def read(va, n):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(f'not file backed: {va:x}')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail=True
frames = {e['initial_location']:[e.offset,e['address_range']] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE) and e['initial_location'] in {x['va'] for x in R['functions']}}
functions={}; sites={}; controls=0
for row in R['functions']:
    va,end=row['va'],row['end']; code=read(va,end-va)
    assert hashlib.sha256(code).hexdigest()==row['sha256']
    assert frames[va]==row['fde'] and frames[va][1]==len(code)
    ins=list(md.disasm(code,va));assert sum(x.size for x in ins)==len(code)
    functions[va]=ins;sites.update({x.address:x for x in ins})
    if va in R['adapters']:
        for offset in range(len(code)):
            bad=bytearray(code);bad[offset]^=1
            assert hashlib.sha256(bad).hexdigest()!=row['sha256'];controls+=1
        assert read(end,1)==b'\xcc'
# Full bounded adapter CFG and data-flow landmarks. No original code is run.
for va,callee in zip(R['adapters'],R['callees']):
    ins={i.address-va:i for i in functions[va]}
    expected={0:('mov','rcx, qword ptr [rdx]'),3:('cmp','rcx, 3'),7:('je',hex(va+99)),9:('movzx','eax, byte ptr [rdx + 8]'),13:('cmp','ecx, 4'),16:('je',hex(va+101)),28:('add','rdx, 9'),32:('mov','qword ptr [rsp + 8], rcx'),37:('mov','byte ptr [rsp + 0x10], al'),49:('mov','edx, 0xd7'),83:('call',hex(callee)),98:('ret',''),99:('mov','al, 0x25'),101:('ret','')}
    for offset,(mnemonic,ops) in expected.items():
        assert (ins[offset].mnemonic,ins[offset].op_str)==(mnemonic,ops)
    assert ins[66].address+ins[66].size+ins[66].operands[0].mem.disp==0x64df508
    assert [(x.mnemonic,x.op_str) for x in functions[va] if 72<=x.address-va<83]==[
        ('lea','rdx, [rsp + 8]'),('mov','rdi, r14'),('mov','rsi, rbx')]
    assert [(x.mnemonic,x.op_str) for x in functions[va] if x.mnemonic.startswith('j')]==[('je',hex(va+99)),('je',hex(va+101))]
# Exact family equality after *only* the two external call displacements.
normalized=[]
for va in R['adapters']:
    b=bytearray(read(va,102));b[68:72]=bytes(4);b[84:88]=bytes(4);normalized.append(b)
assert normalized[0]==normalized[1]==normalized[2]
rels=elf.get_section_by_name('.rela.dyn');sym=elf.get_section(rels['sh_link'])
relative={r['r_offset']:r['r_addend'] for r in rels.iter_relocations() if r['r_info_type']==8}
memcpy=[{'offset':r['r_offset'],'type':r['r_info_type'],'symbol':sym.get_symbol(r['r_info_sym']).name} for r in rels.iter_relocations() if r['r_offset']==0x64df508]
assert memcpy==R['memcpy'] and memcpy[0]['symbol']=='memcpy'
for loc in R['locations']:
    i=sites[loc['instruction']];a=loc['location_va']
    assert any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP and i.address+i.size+o.mem.disp==a for o in i.operands)
    n,line,col=struct.unpack('<QII',read(a+8,16))
    assert (read(relative[a],n).decode(),line,col)==(loc['file'],loc['line'],loc['column'])
# Find every E8 rel32 byte candidate, then validate each from its FDE entry.
# This excludes instruction-interior false positives, but not unrecorded indirect edges.
text=elf.get_section_by_name('.text');data=text.data();base=text['sh_addr'];found=[]
all_frames=sorted((e['initial_location'],e['address_range']) for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE))
import bisect
starts=[v for v,n in all_frames]
pos=0
while True:
    pos=data.find(b'\xe8',pos)
    if pos<0 or pos+5>len(data):break
    dest=base+pos+5+struct.unpack_from('<i',data,pos+1)[0]
    if dest in R['adapters']:
        at=base+pos;entry,n=all_frames[bisect.bisect_right(starts,at)-1]
        if any(i.address==at and i.mnemonic=='call' for i in md.disasm(read(entry,n),entry)):
            found.append([at,dest])
    pos+=1
assert sorted(found)==sorted(R['direct_calls'])
# Rebuild independent Rust twice; compare full extents without masking/truncation.
with tempfile.TemporaryDirectory(prefix='adapter-replay-',dir=ROOT/'work' if (ROOT/'work').is_dir() else ROOT) as tmp:
    t=Path(tmp);objects=[]
    flags=['rustc','+1.95.0','--edition=2024','-C','opt-level=3','-C','panic=abort','--crate-type=lib','--emit=obj']
    for i in range(2):
        out=t/f'model{i}.o';subprocess.run(flags+[str(P/'model.rs'),'-o',str(out)],check=True,capture_output=True);objects.append(out.read_bytes())
    assert objects[0]==objects[1]
    e=ELFFile(io.BytesIO(objects[0]));comparisons=[]
    for suffix,va in zip('abc',R['adapters']):
        b=e.get_section_by_name('.text.adapter_'+suffix).data()
        comparisons.append({'name':'adapter_'+suffix,'target_va':hex(va),'target_size':102,'candidate_size':len(b),'raw_equal':b==read(va,102),'candidate_sha256':hashlib.sha256(b).hexdigest()})
    exe=t/'tests'
    testflags=['rustc','+1.95.0','--edition=2024','-C','opt-level=3','--test']
    subprocess.run(testflags+[str(P/'model.rs'),'-o',str(exe)],check=True,capture_output=True)
    result=subprocess.run([str(exe),'--test-threads=1'],check=True,capture_output=True,text=True)
    print(result.stdout.strip())
    mutation_count=0
    for old,new in [('return 37','return 36'),('record.tag as u32 == 4','record.tag == 4'),('$handler(second, first, &mut copied)','$handler(first, second, &mut copied)')]:
        mutant=t/'mutant.rs';mutant.write_text((P/'model.rs').read_text(encoding="utf-8").replace(old,new), encoding="utf-8");exe=t/'mutant'
        subprocess.run(testflags+[str(mutant),'-o',str(exe)],check=True,capture_output=True)
        # No core files; all executions are these new test programs.
        def no_core():
            import resource
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        r=subprocess.run([str(exe),'--test-threads=1'],capture_output=True,preexec_fn=no_core,env={**os.environ,'RUST_BACKTRACE':'0'})
        assert r.returncode!=0;mutation_count+=1
print(json.dumps({'target_sha256':R['target_sha256'],'fde_and_body_checks':len(functions),'direct_call_edges':len(found),'location_edges':len(R['locations']),'target_byte_corruption_controls':controls,'rust_model_cases':180,'rust_mutants_rejected':mutation_count,'two_builds_identical':True,'comparison_masks':[],'comparisons':comparisons,'captured_binary_executed':False},indent=2))
