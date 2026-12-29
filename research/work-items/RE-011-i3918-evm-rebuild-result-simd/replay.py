#!/usr/bin/env python3
"""Offline no-argument replay from repository root. Only authored Rust executes."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86_const import X86_OP_MEM
from elftools.elf.elffile import ELFFile
from oracle import Machine, JoinedFormatter
P=Path(__file__).resolve().parent;ROOT=P.parents[2];W=ROOT/'work/w34-simd';W.mkdir(exist_ok=True,parents=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as c
import fde_extents
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.run(args,cwd=ROOT,check=True,capture_output=True,text=True,**kw)
def save(name,text):
    (W/name).write_text(text, encoding="utf-8")
    if (P/name).exists():assert (P/name).read_text(encoding="utf-8")==text, name
manifest=P/'MANIFEST.sha256'
if manifest.exists():
    for row in manifest.read_text(encoding="utf-8").splitlines():
        digest,path=row.split('  ',1);assert sha((ROOT/path).read_bytes())==digest,path
raw=c.TARGET.read_bytes();assert sha(raw)==c.SHA115
image=c.Image(raw);start,end=0x4ef75a0,0x4ef76df
_,fdes,_=fde_extents.fde_extents(raw)
assert next(f for f in fdes if f['start']==start)['end']==end
body=image.read(start,end-start)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
ins=list(md.disasm(body,start));assert sum(i.size for i in ins)==len(body)
bounds={i.address for i in ins}
branches=[]
for i in ins:
    if i.mnemonic.startswith('j'):
        assert i.operands[0].imm in bounds
        branches.append([hex(i.address),hex(i.operands[0].imm)])
assert not any(i.mnemonic=='call' for i in ins)
assert image.read(0x4503b0,16)==bytes([15])*16
assert image.read(0x455d40,16)==b'0123456789abcdef'
owner_start,owner_end=0x58603e0,0x5860563
assert next(f for f in fdes if f['start']==owner_start)['end']==owner_end
owner=list(md.disasm(image.read(owner_start,owner_end-owner_start),owner_start))
xrefs=[i for i in owner if i.mnemonic=='call' and i.op_str==hex(start)];assert len(xrefs)==1
context=[i for i in owner if 0x5860424<=i.address<=0x5860448 or 0x5860460<=i.address<=0x586046e]
assert next(i for i in context if i.address==0x5860443).op_str=='eax, 0x200'
assert next(i for i in context if i.address==0x5860448).op_str=='0x5860460'
save('observations.txt','\n'.join(f'{i.address:08x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins+context)+'\n')
cases=[(n%16,bytes((j*73+19)&255 for j in range(n))) for n in list(range(130))+[255,256,257,1023,1024,1025]]
cases += [(b%16,bytes((b+17*j)&255 for j in range(47))) for b in range(256)]
cases += [(a,bytes((j*31+a)&255 for j in range(n))) for a in range(16) for n in [0,1,15,16,17,31,32,33,63,64,65]]
expected=[];trace=set()
for alignment,data in cases:
    m=Machine(image,ins,data,alignment);answer=m.run();trace.update(m.trace)
    assert answer.decode()==data.hex()
    expected.append(answer.decode())
assert trace==bounds
joined_expected=[];joined_trace=set();lazy_cases=0
for index,(_,data) in enumerate(cases):
    feature=0 if index%2 else 0x200
    m=JoinedFormatter(image,owner,ins,data,feature=feature);m.run()
    assert m.output().decode()=='0x'+data.hex()
    assert [e[0] for e in m.events]==([0x64df480,0x64dfa68,0x4ef75a0] if feature==0 else [0x64df480,0x4ef75a0])
    joined_trace.update(m.trace);lazy_cases+=feature==0;joined_expected.append(m.output().decode())
inputs=''.join(f'{a}:{b.hex()}\n' for a,b in cases)
def build(source,label):
    d=W/label;d.mkdir(exist_ok=True)
    lib=d/'libresult_simd.rlib';obj=d/'candidate.o';exe=d/'probe'
    flags=['rustc','--edition=2021','--crate-name=result_simd','--crate-type=rlib','-C',('opt-level=0' if label=='debug' else 'opt-level=3'),'--remap-path-prefix',str(ROOT)+'=/recovered',str(source)]
    run(flags+['-o',str(lib)])
    run(flags+['--emit=obj','-o',str(obj)])
    run(['rustc','--edition=2021','-C','opt-level=3',str(P/'probe.rs'),'--extern','result_simd='+str(lib),'-o',str(exe)])
    process=run([str(exe)],input=inputs)
    output=process.stdout.splitlines()
    if label in ['first','second','debug']:assert process.stderr.splitlines()==joined_expected
    assert len(output)==len(cases)
    return lib,obj,output
lib,obj,actual=build(P/'candidate.rs','first');lib2,obj2,again=build(P/'candidate.rs','second')
assert actual==expected==again
_,_,debug=build(P/'candidate.rs','debug');assert debug==expected
assert lib.read_bytes()==lib2.read_bytes() and obj.read_bytes()==obj2.read_bytes()
elf=ELFFile(io.BytesIO(obj.read_bytes()));sec=elf.get_section_by_name('.text.result_hex_ssse3');compiled=sec.data()
assert len(compiled)==len(body)==319
source_ins=list(md.disasm(compiled,start));assert len(source_ins)==len(ins)
relsec=elf.get_section_by_name('.rela.text.result_hex_ssse3');symtab=elf.get_section(relsec['sh_link'])
relocations=[];masked=set()
for r in relsec.iter_relocations():
    offset=r['r_offset'];assert r['r_info_type']==2 and r['r_addend']==-4
    symbol=symtab.get_symbol(r['r_info_sym']);data_sec=elf.get_section(symbol['st_shndx'])
    table=data_sec.data()[symbol['st_value']:symbol['st_value']+16]
    instruction=next(i for i in ins if i.disp_size and i.address-start+i.disp_offset==offset)
    # Capstone 5.0.7 reports disp_size=2 for prefixed movdqa disp32.
    # Validate the actual encoded disp32 and instruction end instead.
    assert instruction.address-start+instruction.size==offset+4
    operand=next(o for o in instruction.operands if o.type==X86_OP_MEM)
    assert instruction.reg_name(operand.mem.base)=='rip'
    assert int.from_bytes(body[offset:offset+4],'little',signed=True)==operand.mem.disp
    target=instruction.address+instruction.size+operand.mem.disp
    assert table==image.read(target,16)
    assert target in [0x4503b0,0x455d40]
    masked.update(range(offset,offset+4))
    relocations.append({'offset':offset,'type':'R_X86_64_PC32','addend':-4,'symbol':symbol.name,'target_data':hex(target),'data_hex':table.hex()})
assert len(relocations)==4 and len(masked)==16
assert all(a==b for j,(a,b) in enumerate(zip(compiled,body)) if j not in masked)
differences=[j for j,(a,b) in enumerate(zip(compiled,body)) if a!=b]
assert set(differences)<=masked
# No dynamic relocation mutates this body or either referenced constant.
target_elf=ELFFile(io.BytesIO(raw));dynamic=[];caller_relocations=[]
text_section=target_elf.get_section_by_name('.text')
assert text_section['sh_addr']<=start<end<=text_section['sh_addr']+text_section['sh_size'] and text_section['sh_flags']&4
for s in target_elf.iter_sections():
    if s['sh_type']=='SHT_RELA':
        for r in s.iter_relocations():
            a=r['r_offset']
            if a in [0x64df480,0x64dfa60,0x64dfa68]:
                assert r['r_info_type']==8
                caller_relocations.append([hex(a),hex(r['r_addend'])])
            if start<=a<end or 0x4503b0<=a<0x4503c0 or 0x455d40<=a<0x455d50:dynamic.append(a)
assert not dynamic
assert dict(caller_relocations)=={'0x64df480':'0x6355830','0x64dfa60':'0x6500098','0x64dfa68':'0x5cadd50'}
save('compiled.txt','\n'.join(f'{i.address-start:04x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in source_ins)+'\n')
mutations={
    'uppercase':('0123456789abcdef','0123456789ABCDEF'),
    'vector-mask':('_mm_set1_epi8(15)','_mm_set1_epi8(14)'),
    'vector-shift':('_mm_srli_epi32(bytes, 4)','_mm_srli_epi32(bytes, 3)'),
    'scalar-low':('digits[(byte & 15) as usize]','digits[(byte & 14) as usize]')}
rejected={}
for name,(old,new) in mutations.items():
    text=(P/'candidate.rs').read_text(encoding="utf-8");assert old in text
    path=W/(name+'.rs');path.write_text(text.replace(old,new), encoding="utf-8");_,_,wrong=build(path,name)
    rejected[name]=sum(a!=b for a,b in zip(expected,wrong));assert rejected[name]>0
# In-memory target mutations bypass the digest guard only for these scratch decodes.
controls=[]
for addr,old,new in [(0x4ef75dd,4,3),(0x4ef766a,15,14),(0x4ef7603,0xd4,0xd3)]:
    altered=bytearray(body);assert altered[addr-start]==old;altered[addr-start]=new
    decoded=list(md.disasm(bytes(altered),start))
    control_data=bytes((j*73+19)&255 for j in range(47))
    wrong=Machine(image,decoded,control_data).run()
    assert wrong!=control_data.hex().encode(), hex(addr);controls.append(hex(addr))
# Bounds checks reject a short input region and short writable output region.
for region in ['input_end','output_end']:
    m=Machine(image,ins,b'\xab'*17);setattr(m,region,getattr(m,region)-1)
    try:m.run()
    except AssertionError as e:assert 'bounds' in str(e)
    else:raise AssertionError('missing bounds rejection')
report={'target_sha256':c.SHA115,'source_sha256':sha((P/'candidate.rs').read_bytes()),
    'base':'d448906aa8ddf1433cf75a57e8d4757c278f0a54','extent':[hex(start),hex(end)],
    'body_sha256':sha(body),'source_body_sha256':sha(compiled),'target_bytes':len(body),'source_bytes':len(compiled),
    'raw_equal_bytes':len(body)-len(differences),'raw_difference_offsets':differences,
    'relocation_excluded_equal_bytes':len(body)-len(masked),'relocations':relocations,
    'debug_cases':len(debug),'caller_relocations':caller_relocations,'joined_cases':len(joined_expected),'joined_lazy_cases':lazy_cases,'joined_visited_instructions':len(joined_trace),'joined_output_sha256':sha(('\n'.join(joined_expected)+'\n').encode()),'instructions':len(ins),'visited_instructions':len(trace),'branches':branches,'calls':[],
    'selected_inbound_xref':hex(xrefs[0].address),'caller_body_sha256':sha(image.read(owner_start,owner_end-owner_start)),'caller_fde':[hex(owner_start),hex(owner_end)],
    'dynamic_relocations_in_body_or_tables':dynamic,'cases':len(cases),'negative_rust_controls':rejected,
    'target_mutations_rejected':controls,'bounds_controls':['short-input','short-output'],
    'two_build_object_sha256':sha(obj.read_bytes()),'two_build_rlib_sha256':sha(lib.read_bytes()),
    'output_sha256':sha(('\n'.join(expected)+'\n').encode()),'rustc':run(['rustc','--version']).stdout.strip(),
    'capstone':capstone.__version__,'imported_inputs':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in
    [ROOT/'tools/evm_call_outcome_codec_115.py',ROOT/'tools/fde_extents.py',P.parent/'RE-011-i3918-evm-rebuild-result-hex/oracle.py']}}
save('report.json',json.dumps(report,indent=2)+'\n')
save('selected.json',json.dumps([{'length':len(cases[j][1]),'alignment':cases[j][0],'input_hex':cases[j][1].hex(),'output':expected[j],'joined_output':joined_expected[j]} for j in [0,1,15,16,17,31,32,33,47,65]],indent=2)+'\n')
print(json.dumps(report,indent=2))
