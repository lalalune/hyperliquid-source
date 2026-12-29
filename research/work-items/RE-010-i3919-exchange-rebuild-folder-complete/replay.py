#!/usr/bin/env python3
"""Static #115 inspection and independently authored Rust only. No arguments required."""
import hashlib, io, json, pathlib, shutil, subprocess, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/worker20-folder-complete'
W.mkdir(parents=True, exist_ok=True)
sha = lambda b: hashlib.sha256(b).hexdigest()
def run(args):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True)
raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
e = ELFFile(io.BytesIO(raw))
def read(va,n):
    for s in e.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
            off = s['p_offset']+va-s['p_vaddr']
            return raw[off:off+n]
    raise AssertionError(hex(va))
fdes = {f['initial_location']:f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
start,end = 0x35c3610,0x35c3706
assert start+fdes[start]==end
assert 0x3ebf5a0+fdes[0x3ebf5a0]==0x3ebf866
body=read(start,end-start)
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
ins=list(md.disasm(body,start))
assert sum(i.size for i in ins)==len(body)
xref=next(md.disasm(read(0x3ebf640,5),0x3ebf640))
assert xref.mnemonic=='call' and xref.operands[0].imm==start
rels={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
syms=e.get_section_by_name('.dynsym')
def binding(i):
    op=i.operands[0]
    if op.type==X86_OP_IMM: return {'direct':hex(op.imm)}
    assert op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP
    slot=i.address+i.size+op.mem.disp;r=rels[slot]
    return {'slot':hex(slot),'type':r['r_info_type'],'addend':hex(r['r_addend']), 'symbol':syms.get_symbol(r['r_info_sym']).name}
calls=[{'site':hex(i.address),**binding(i)} for i in ins if i.mnemonic=='call']
expected_bindings = [
 {'site':'0x35c3650','slot':'0x64df480','type':8,'addend':'0x6355830','symbol':''},
 {'site':'0x35c36ba','slot':'0x64df4a0','type':8,'addend':'0x635de30','symbol':''},
 {'site':'0x35c36d5','slot':'0x64df490','type':8,'addend':'0x141e251','symbol':''},
 {'site':'0x35c36e5','direct':'0x4533d50'},
 {'site':'0x35c36ed','direct':'0x4591e30'},
 {'site':'0x35c36f5','direct':'0x63f0a50'},
 {'site':'0x35c36fa','slot':'0x64df4c0','type':8,'addend':'0x1680cab','symbol':''},
 {'site':'0x35c3700','slot':'0x64df4c0','type':8,'addend':'0x1680cab','symbol':''},
]
def check_bindings(b):
    got=[{'site':hex(i.address),**binding(i)} for i in md.disasm(b,start) if i.mnemonic=='call']
    assert got==expected_bindings
check_bindings(body)
# Redirect each external allocator/error call to another valid relocated slot.
# These controls exercise binding semantics, independently of instruction facts.
for site,slot in [(0x35c3650,0x64df4a0),(0x35c36ba,0x64df480),(0x35c36d5,0x64df4a0)]:
    b=bytearray(body);off=site-start
    b[off+2:off+6]=(slot-site-6).to_bytes(4,'little',signed=True)
    try: check_bindings(b)
    except AssertionError: pass
    else: raise AssertionError('accepted changed binding')
facts={
 0x35c362d:'cmp qword ptr [rsi + 0x10], 0',
 0x35c3632:'je 0x35c369d',
 0x35c3634:'movups xmmword ptr [rsp + 0x38], xmm0',
 0x35c364b:'mov edi, 0x28',
 0x35c3656:'test rax, rax',
 0x35c3659:'je 0x35c36cb',
 0x35c365b:'mov rcx, qword ptr [r14 + 0x10]',
 0x35c365f:'mov qword ptr [rax + 0x10], rcx',
 0x35c3667:'movups xmmword ptr [rax], xmm0',
 0x35c366d:'movups xmmword ptr [rax + 0x18], xmm0',
 0x35c3671:'mov qword ptr [rsp], rax',
 0x35c3675:'mov qword ptr [rsp + 8], rax',
 0x35c3693:'mov qword ptr [rbx + 0x10], 1',
 0x35c369d:'movups xmmword ptr [rbx], xmm0',
 0x35c36a0:'mov qword ptr [rbx + 0x10], 0',
 0x35c36ae:'je 0x35c36c0',
 0x35c36b4:'imul rsi, rax, 0x68',
 0x35c36b8:'xor edx, edx',
 0x35c36cb:'mov edi, 8',
 0x35c36d0:'mov esi, 0x28',
 0x35c36e5:'call 0x4533d50',
 0x35c36ed:'call 0x4591e30',
 0x35c36f5:'call 0x63f0a50',
}
def check_facts(b):
    actual={i.address:(i.mnemonic+' '+i.op_str).rstrip() for i in md.disasm(b,start)}
    assert all(actual.get(a)==v for a,v in facts.items()), [(hex(a),v,actual.get(a)) for a,v in facts.items() if actual.get(a)!=v]
check_facts(body)
for a in facts:
    b=bytearray(body);b[a-start]=0xcc
    try: check_facts(b)
    except AssertionError: pass
    else: raise AssertionError(hex(a))
def build(source,crate,out):
    run(['rustc','--edition=2021','--crate-type=lib','--crate-name',crate,'-O','--emit=obj',
         '--remap-path-prefix',f'{ROOT}=.',str(source),'-o',str(out)])
    obj=ELFFile(io.BytesIO(out.read_bytes()))
    name='funding_complete' if crate=='funding_complete' else 'funding_collect'
    sec=obj.get_section_by_name('.text.'+name)
    rs=obj.get_section_by_name('.rela.text.'+name);ss=obj.get_section(rs['sh_link'])
    reloc=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
            'symbol':ss.get_symbol(r['r_info_sym']).name,
            'section':obj.get_section(ss.get_symbol(r['r_info_sym'])['st_shndx']).name
            if isinstance(ss.get_symbol(r['r_info_sym'])['st_shndx'],int) else None}
           for r in rs.iter_relocations()]
    return sec.data(),reloc
compiled,relocations=build(P/'recovery.rs','funding_complete',W/'first.o')
assert (compiled,relocations)==build(P/'recovery.rs','funding_complete',W/'second.o')
assert len(compiled)==240 and len(body)==246
# Previous worker packet is absent at the refreshed base; preserve original raw
# evidence and revalidate it without rewriting that previous evidence.
prior=json.loads((P/'prior/report.json').read_text(encoding="utf-8"))
prior_body=read(int(prior['target_start'],16),prior['target_length'])
assert prior_body.hex()+'\n'==(P/'prior/target.hex').read_text(encoding="utf-8")
assert sha(prior_body)==prior['target_body_sha256']
assert sha((P/'prior/recovery.rs').read_bytes())==prior['source_sha256']
prior_compiled,_=build(P/'prior/recovery.rs','serial_folder',W/'prior.o')
assert prior_compiled.hex()+'\n'==(P/'prior/compiler.hex').read_text(encoding="utf-8")
assert sha(prior_compiled)==prior['source_body_sha256']
outputs=[]
for opt in ['0','3']:
    exe=W/f'check-{opt}'
    run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'check.rs'),'-o',str(exe)])
    outputs.append(run([str(exe)]).stdout.strip())
assert outputs==['84 ownership cases passed']*2
mutations=[
 ('empty-retention','if !rows.is_empty() {','if true {'),
 ('populated-discard','if !rows.is_empty() {','if rows.is_empty() {'),
 ('record-stride','pub words: [u64; 5]','pub words: [u64; 6]'),
 ('row-stride','pub summary: [u64; 6]','pub summary: [u64; 7]'),
]
# Stride controls adapt fixture constructors so the mutant compiles and must
# fail a runtime ABI assertion rather than merely fail type checking.
for name,old,new in mutations:
    d=W/name;d.mkdir(exist_ok=True)
    source=(P/'recovery.rs').read_text(encoding="utf-8");assert old in source
    (d/'recovery.rs').write_text(source.replace(old,new), encoding="utf-8")
    checks=(P/'check.rs').read_text(encoding="utf-8")
    if name=='record-stride': checks=checks.replace('[j as u64; 5]','[j as u64; 6]')
    if name=='row-stride': checks=checks.replace('[i as u64; 6]','[i as u64; 7]')
    (d/'check.rs').write_text(checks, encoding="utf-8")
    run(['rustc','--edition=2021','-O',str(d/'check.rs'),'-o',str(d/'check')])
    p=subprocess.run([str(d/'check')],cwd=ROOT,capture_output=True,text=True)
    assert p.returncode!=0,name
    (d/'failure.txt').write_text(p.stderr, encoding="utf-8")
report={
 'target_sha256':sha(raw),'target_range':[hex(start),hex(end)],'target_length':len(body),
 'target_body_sha256':sha(body),'source_length':len(compiled),'source_body_sha256':sha(compiled),
 'source_sha256':sha((P/'recovery.rs').read_bytes()),'comparison':'extent-mismatch',
 'normalization_masks':[],'identity_credit':0,'target_instruction_count':len(ins),
 'caller':hex(xref.address),'caller_fde':['0x3ebf5a0','0x3ebf866'],
 'target_cfg_edges':[[hex(i.address),hex(i.operands[0].imm)] for i in ins if i.mnemonic.startswith('j')],
 'target_calls':calls,'source_relocations':relocations,
 'binding_controls':3,'structural_controls':len(facts),'compiled_mutants':[m[0] for m in mutations],
 'test_outputs':outputs,'previous_packet':{'commit':'f002434a9c0becd55fc576ab4c38c84bf3766908',
 'target_and_compiler_bytes_unchanged':True,'source_length':len(prior_compiled)},
 'tools':{'rustc':run(['rustc','--version']).stdout.strip(),
 'objdump':run(['objdump','--version']).stdout.splitlines()[0]}}
artifacts={'report.json':json.dumps(report,indent=2)+'\n','target.hex':body.hex()+'\n',
 'compiler.hex':compiled.hex()+'\n','observations.tsv':'\n'.join(
 f'{i.address:08x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ins+[xref]
 if i.address in facts or i.mnemonic=='call')+'\n'}
for name,value in artifacts.items():
    (W/name).write_text(value, encoding="utf-8")
    if '--record' in sys.argv: (P/name).write_text(value, encoding="utf-8")
    else: assert (P/name).read_text(encoding="utf-8")==value,name
print('Prior serial mapper: original target and 1140-byte compiler output unchanged')
print('Finalizer: 84 ownership cases at opt-level 0 and 3; 23 structural, 3 binding and 4 compiled controls rejected')
print('Full-body comparison: target 246 bytes, Rust 240 bytes; no masks or identity credit')
