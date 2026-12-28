#!/usr/bin/env python3
"""Authenticate/inspect #115 statically; execute only independently compiled Rust."""
import hashlib, io, json, pathlib, shutil, subprocess
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/worker20-serial-folder'
W.mkdir(parents=True, exist_ok=True)
sha = lambda data: hashlib.sha256(data).hexdigest()
def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True, **kwargs)
raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
e = ELFFile(io.BytesIO(raw))
def read(va, length):
    for s in e.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va+length <= s['p_vaddr']+s['p_filesz']:
            off = s['p_offset']+va-s['p_vaddr']
            return raw[off:off+length]
    raise AssertionError(hex(va))
start, end = 0x3914040, 0x3914414
body = read(start, end-start)
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
instructions = list(md.disasm(body,start))
assert sum(i.size for i in instructions) == len(body)
rels = {r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
syms = e.get_section_by_name('.dynsym')
def binding(i):
    op=i.operands[0]
    if op.type == X86_OP_IMM: return {'direct':hex(op.imm)}
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    slot=i.address+i.size+op.mem.disp;r=rels[slot]
    return {'slot':hex(slot),'type':r['r_info_type'],'addend':hex(r['r_addend']),
            'symbol':syms.get_symbol(r['r_info_sym']).name}
calls=[{'site':hex(i.address),**binding(i)} for i in instructions if i.mnemonic=='call']
assert calls[0] == {'site':'0x391419a','direct':'0x4205370'}
assert calls[1]['addend']=='0x43bc210' and calls[1]['type']==8
assert calls[2]['symbol']=='memcmp'
assert calls[3]['addend']=='0x635de30'
assert calls[4]['direct']=='0x36da130' and calls[7]['direct']=='0x38f4f10'
xref=next(md.disasm(read(0x3ebf619,5),0x3ebf619))
assert xref.mnemonic=='call' and xref.operands[0].imm==start
# Selected semantic facts beyond the whole-file identity check. Facts include
# input/output strides, context slots, selection branches, helper arguments,
# skip sentinel, full transfer, preserved tail, and cleanup dependency edges.
facts = {
 0x3914082:'imul rax, rdx, 0x98',0x39140c4:'add r14, 0x98',
 0x3914117:'mov rdx, qword ptr [rax]',0x391411a:'mov eax, dword ptr [r14 + 0x90]',
 0x3914155:'mov rax, qword ptr [rdx + 8]',0x3914159:'cmp byte ptr [rax], 0',
 0x391415c:'je 0x39142c0',0x3914162:'mov rax, qword ptr [rdx + 0x10]',
 0x3914175:'lea r9, [r14 + 0x48]',0x3914179:'mov r8, qword ptr [rdx + 0x18]',
 0x391417d:'mov rax, qword ptr [rdx + 0x20]',0x391419a:'call 0x4205370',
 0x39141a7:'cmp r15, 2',0x39141ab:'je 0x39140b0',
 0x39141b1:'lea rax, [r14 + 0x80]',0x3914245:'imul rcx, r13, 0x68',
 0x391425c:'mov qword ptr [rax + rcx + 0x18], r12',
 0x3914261:'mov qword ptr [rax + rcx + 0x20], rbx',
 0x3914273:'mov qword ptr [rax + rcx + 0x38], r15',
 0x391429c:'inc r13',0x39142c3:'mov r12, qword ptr [rax]',
 0x39142e0:'movzx eax, word ptr [r12 + 0xe6]',0x3914319:'mov edx, 0x14',
 0x3914340:'cmp al, 1',0x3914351:'je 0x3914162',
 0x3914382:'mov r12, qword ptr [r12 + r15*8 + 0xe8]',
 0x39143b0:'movups xmmword ptr [rax + 0x18], xmm0',
 0x39143e9:'call 0x36da130',0x3914407:'call 0x38f4f10'
}
def check_facts(data):
    decoded={i.address:f'{i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(data,start)}
    assert all(decoded.get(a)==s for a,s in facts.items()), [(hex(a),s,decoded.get(a)) for a,s in facts.items() if decoded.get(a)!=s]
check_facts(body)
# Each mutation destroys one selected instruction; target digest is deliberately
# bypassed here so these controls exercise the structural checker itself.
for a in facts:
    bad=bytearray(body);bad[a-start]=0xcc
    try: check_facts(bad)
    except AssertionError: pass
    else: raise AssertionError(f'accepted mutation at {a:x}')
source=P/'recovery.rs'
def build(out):
    run(['rustc','--edition=2021','--crate-name','serial_folder','-O','--crate-type=lib','--emit=obj',
         '--remap-path-prefix',f'{ROOT}=.',str(source),'-o',str(out)])
    obj=ELFFile(io.BytesIO(out.read_bytes()));sec=obj.get_section_by_name('.text.funding_collect')
    rsec=obj.get_section_by_name('.rela.text.funding_collect');symbols=obj.get_section(rsec['sh_link'])
    rr=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
         'symbol':symbols.get_symbol(r['r_info_sym']).name} for r in rsec.iter_relocations()]
    return sec.data(),rr
compiled,relocations=build(W/'first.o')
assert (compiled,relocations)==build(W/'second.o')
assert len(compiled)!=len(body)  # Retain the complete unequal extents, no masks.
outputs=[]
for opt in ['0','3']:
    binary=W/f'check-{opt}'
    run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'check.rs'),'-o',str(binary)])
    outputs.append(run([str(binary)]).stdout.strip())
assert outputs[0]==outputs[1]
mutations=[
 ('selection','!*context.all && !context.selected.contains(&user)','!*context.all || !context.selected.contains(&user)'),
 ('cross-offset','&mut account.state[9]','&mut account.state[8]'),
 ('address-reload','user: account.user,','user,'),
 ('empty-result','result.map(|result| Row {','result.filter(|r| !r.records.is_empty()).map(|result| Row {'),
]
for name,old,new in mutations:
    folder=W/name;folder.mkdir(exist_ok=True)
    text=source.read_text(encoding="utf-8");assert old in text,(name,old)
    (folder/'recovery.rs').write_text(text.replace(old,new), encoding="utf-8")
    shutil.copyfile(P/'check.rs',folder/'check.rs')
    binary=folder/'check'
    run(['rustc','--edition=2021','-O',str(folder/'check.rs'),'-o',str(binary)])
    p=subprocess.run([str(binary)],cwd=ROOT,capture_output=True,text=True)
    assert p.returncode!=0,name
fdes = {f['initial_location']: f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
assert fdes[start] == len(body) == 980
assert 0x3ebf5a0 + fdes[0x3ebf5a0] > 0x3ebf61e
report={'target_sha256':sha(raw),'target_start':hex(start),'target_end':hex(end),
 'target_length':len(body),'target_body_sha256':sha(body),'source_length':len(compiled),
 'source_body_sha256':sha(compiled),'source_sha256':sha(source.read_bytes()),
 'comparison':'extent-mismatch','normalization_masks':[], 'aligned_byte_credit':0,
 'target_instructions':len(instructions),'caller':hex(xref.address),'caller_fde':[hex(0x3ebf5a0),hex(0x3ebf5a0+fdes[0x3ebf5a0])],'target_calls':calls,
 'target_cfg_edges':[[hex(i.address),hex(i.operands[0].imm)] for i in instructions
    if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM],
 'source_relocations':relocations,'target_semantic_facts':len(facts),
 'target_instruction_mutations_rejected':len(facts),'source_mutations_rejected':[m[0] for m in mutations],
 'test_output':outputs}
(W/'report.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
(W/'target.hex').write_text(body.hex()+'\n', encoding="utf-8")
(W/'compiler.hex').write_text(compiled.hex()+'\n', encoding="utf-8")
# Compact original observations, with original bytes and no trailing spaces.
selected=set(facts)|{i.address for i in instructions if i.mnemonic=='call'}
lines=[f'{i.address:08x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()
       for i in instructions+[xref] if i.address in selected or i.address==xref.address]
(W/'observations.tsv').write_text('\n'.join(lines)+'\n', encoding="utf-8")
print(outputs[0]+' at opt-level 0 and 3')
print(f'{len(facts)} target fact corruptions and {len(mutations)} compiled source controls rejected')
print(f'complete extent mismatch: target {len(body)} bytes, Rust {len(compiled)} bytes; zero identity credit')

for name in ['report.json','target.hex','compiler.hex','observations.tsv']:
    assert (P/name).read_bytes()==(W/name).read_bytes(), name
