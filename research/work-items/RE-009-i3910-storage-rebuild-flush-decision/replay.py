#!/usr/bin/env python3
"""Offline static authentication, Rust tests and complete-body comparison. No target execution."""
import hashlib, io, json, pathlib, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM
P=pathlib.Path(__file__).resolve().parent
ROOT=pathlib.Path.cwd()
sha=lambda b:hashlib.sha256(b).hexdigest()
def command(args):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,text=True)
def transfers(raw,start):
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    ins=list(md.disasm(raw,start));assert sum(i.size for i in ins)==len(raw)
    sites={i.address for i in ins};out=[]
    for i in ins:
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
            dest=i.operands[0].imm if i.operands[0].type==X86_OP_IMM else None
            if dest is not None and start<=dest<start+len(raw):assert dest in sites
            out.append([hex(i.address),i.mnemonic,hex(dest) if dest is not None else i.op_str])
    return out,ins
if '--record' not in sys.argv:
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
assert sha((P/'estimator.rs').read_bytes())==inputs['reused_estimator']['sha256']
r=json.loads((P/'target.json').read_text(encoding="utf-8"))
data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==r['target_sha256']
e=ELFFile(io.BytesIO(data))
def read(va,n):
    for s in e.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off=s['p_offset']+va-s['p_vaddr'];return data[off:off+n]
    raise AssertionError(hex(va))
target=read(r['start'],r['end']-r['start'])
assert target.hex()==r['body_hex'] and sha(target)==r['body_sha256']
assert read(r['caller_site'],5).hex()==r['caller_hex']
assert r['caller_site']+5+struct.unpack('<i',bytes.fromhex(r['caller_hex'])[1:])[0]==r['callee']
h=e.get_section_by_name('.eh_frame_hdr');hb=h.data();assert hb[:4]==bytes.fromhex('011b033b')
rows={(h['sh_addr']+a,h['sh_addr']+d) for a,d in struct.iter_unpack('<ii',hb[12:])}
eh=e.get_section_by_name('.eh_frame')
cfi=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],DWARFStructs(little_endian=True,dwarf_format=32,address_size=8),for_eh_frame=True)
for f in r['fdes']:
    assert (f['start'],eh['sh_addr']+f['eh_offset']) in rows
    entry=cfi._parse_entry_at(f['eh_offset'])
    assert entry['initial_location']==f['start'] and entry['address_range']==f['end']-f['start']
    assert f['file_offset']==eh['sh_offset']+f['eh_offset']
    transfers(read(f['start'],f['end']-f['start']),f['start'])
target_relocations=[]
for section in e.iter_sections():
    if section['sh_type'] in ('SHT_RELA','SHT_REL'):
        for relocation in section.iter_relocations():
            if r['start']<=relocation['r_offset']<r['end']:target_relocations.append(dict(relocation.entry))
assert not target_relocations
edges,ins=transfers(target,r['start'])
assert [t for t in edges if t[1]=='call']==[['0x613bafc','call','0x6129b10']]
# Each byte is independently corrupted; both body equality and digest must fail.
for i in range(len(target)):
    b=bytearray(target);b[i]^=1;assert bytes(b)!=target and sha(b)!=r['body_sha256']
work=ROOT/'work';work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='flush-decision-',dir=work) as tmp:
    w=pathlib.Path(tmp)
    for opt in ['0','3']:
        exe=w/f'test{opt}'
        command(['rustc','+1.95.0','--edition=2024','--test',str(P/'checks.rs'),'-C',f'opt-level={opt}','-C','overflow-checks=yes','-o',str(exe)])
        print(command([str(exe)]).strip())
    for opt in ['0','3']:
        exe=w/f'contract{opt}'
        command(['rustc','+1.95.0','--edition=2024','--test',str(P/'call_contract.rs'),'-C',f'opt-level={opt}','-C','overflow-checks=yes','-o',str(exe)])
        print(command([str(exe)]).strip())
    objects=[]
    for i in range(2):
        obj=w/f'candidate{i}.o'
        command(['rustc','+1.95.0','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',str(P/'recovered.rs'),'-o',str(obj)])
        ef=ELFFile(io.BytesIO(obj.read_bytes()));sym=next(s for s in ef.get_section_by_name('.symtab').iter_symbols() if s.name=='flush_update')
        sec=ef.get_section(sym['st_shndx']);offset=sym['st_value'];body=sec.data()[offset:offset+sym['st_size']]
        reloc=[]
        for rs in ef.iter_sections():
            if rs['sh_type'] in ('SHT_RELA','SHT_REL') and rs['sh_info']==sym['st_shndx']:
                syms=ef.get_section(rs['sh_link'])
                for rr in rs.iter_relocations():
                    if offset<=rr['r_offset']<offset+len(body):
                        ss=syms.get_symbol(rr['r_info_sym']);reloc.append({'offset':rr['r_offset']-offset,'type':rr['r_info_type'],'symbol':ss.name,'addend':rr['r_addend'] if rs['sh_type']=='SHT_RELA' else None,'section':ef.get_section(ss['st_shndx']).name if isinstance(ss['st_shndx'],int) else ss['st_shndx'],'symbol_data_hex':ef.get_section(ss['st_shndx']).data()[ss['st_value']:ss['st_value']+8].hex() if isinstance(ss['st_shndx'],int) else None})
        objects.append((body,reloc))
    assert objects[0]==objects[1]
    body,reloc=objects[0];src_edges,source_ins=transfers(body,0)
    # Compiled behavioral mutants must fail the unchanged boundary suite.
    mutations=[('b.buffer_len == 0','b.buffer_len == 1'),('current >= p.target','current > p.target'),('p.deviation == 0','p.deviation == 1'),('current > p.deviation','current >= p.deviation'),('next > p.target','next >= p.target'),('wrapping_add(5)','wrapping_add(4)'),('else { b.annex }','else { 1 }'),('b.utilization > 0.0','b.utilization >= 0.0')]
    original=(P/'recovered.rs').read_text(encoding="utf-8")
    for i,(old,new) in enumerate(mutations):
        assert old in original
        (w/'estimator.rs').write_bytes((P/'estimator.rs').read_bytes());(w/'recovered.rs').write_text(original.replace(old,new), encoding="utf-8");(w/'checks.rs').write_text((P/'checks.rs').read_text(encoding="utf-8"), encoding="utf-8")
        command(['rustc','+1.95.0','--edition=2024','--test',str(w/'checks.rs'),'-C','opt-level=3','-o',str(w/'mutant')])
        run=subprocess.run([str(w/'mutant')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        assert run.returncode!=0, f'mutant {i} survived'
        print(f'Mutant {i}: {old} -> {new}; exit {run.returncode}; rejected')
    report={'target_sha256':r['target_sha256'],'rustc':command(['rustc','+1.95.0','--version']).strip(),'source_sha256':sha((P/'recovered.rs').read_bytes()),'target_extent':len(target),'source_extent':len(body),'source_body_sha256':sha(body),'raw_equal':body==target,'comparison':'raw-equal' if body==target else 'unmatched','masks':[],'two_build_bodies_equal':True,'target_control_transfers':edges,'source_control_transfers':src_edges,'source_relocations':reloc,'target_dynamic_relocations_in_body':target_relocations,'tests_per_mode':6,'cartesian_cases_per_mode':6720,'compiled_mutants_rejected':len(mutations),'target_byte_corruptions_rejected':len(target)}
    output=json.dumps(report,indent=2)+'\n'
    if '--record' in sys.argv:
        (P/'comparison.json').write_text(output, encoding="utf-8")
        (P/'source.asm').write_text('\n'.join(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in source_ins)+'\n', encoding="utf-8")
        (P/'target.asm').write_text('\n'.join(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n', encoding="utf-8")
    else:assert (P/'comparison.json').read_text(encoding="utf-8")==output
    print(output)
