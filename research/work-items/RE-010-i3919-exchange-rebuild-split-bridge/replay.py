#!/usr/bin/env python3
"""Static ELF inspection and independently compiled Rust only; no target execution."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/w20-split-bridge'
W.mkdir(parents=True, exist_ok=True)
def run(args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=True)
def sha(b):
    return hashlib.sha256(b).hexdigest()
raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = ELFFile(io.BytesIO(raw))
def read(va, n):
    for s in elf.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va+n <= s['p_vaddr']+s['p_filesz']:
            off = s['p_offset']+va-s['p_vaddr']
            return raw[off:off+n]
    raise AssertionError(hex(va))
start, end = 0x3ebf5a0, 0x3ebf866
body = read(start, end-start)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = list(md.disasm(body, start))
assert sum(i.size for i in ins) == len(body)
fdes = {f['initial_location']: f['address_range'] for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
assert fdes[start] == end-start
assert fdes[0x371d950] > 0x69
facts = {
    0x3ebf5d1:'mov qword ptr [rsp + 0xc0], r8',
    0x3ebf5d9:'shr rsi, 1', 0x3ebf5dc:'cmp rsi, r8', 0x3ebf5df:'jae 0x3ebf64a',
    0x3ebf5ea:'mov qword ptr [rsp + 0x28], 8',
    0x3ebf5fc:'mov qword ptr [rsp + 0x38], r12',
    0x3ebf601:'mov qword ptr [rsp + 0x40], r15',
    0x3ebf619:'call 0x3914040',0x3ebf640:'call 0x35c3610',
    0x3ebf64a:'test dl, dl',0x3ebf65b:'call 0x5bbd780',
    0x3ebf668:'add rax, 0x110',0x3ebf670:'test rcx, rcx',
    0x3ebf673:'je 0x3ebf5e1',0x3ebf679:'shr rcx, 1',
    0x3ebf68a:'mov rax, qword ptr [rax + 0x208]',
    0x3ebf69a:'cmovbe rcx, rax',0x3ebf6a3:'mov qword ptr [rsp + 0xb8], rcx',
    0x3ebf6b0:'sub r14, rsi',0x3ebf6b3:'jb 0x3ebf84d',
    0x3ebf6b9:'imul rax, rsi, 0x98',0x3ebf6c0:'add rax, r9',
    0x3ebf6d7:'lea rdx, [rsp + 0xb8]',0x3ebf726:'call 0x3b914c0',
    0x3ebf753:'test rsi, rsi',0x3ebf760:'test rdi, rdi',
    0x3ebf769:'mov qword ptr [rsi + 0x18], rdi',
    0x3ebf76d:'mov qword ptr [rdi + 0x20], rsi',0x3ebf771:'add rcx, rdx',
    0x3ebf7a0:'mov esi, 0x28',0x3ebf7b9:'mov r12, qword ptr [r14 + 0x18]',
    0x3ebf7c2:'mov qword ptr [r12 + 0x20], 0',
    0x3ebf7cb:'mov r13, qword ptr [r14 + 0x10]',
    0x3ebf7e0:'add rbp, 0x68',0x3ebf7e9:'mov rax, qword ptr [rbp - 8]',
    0x3ebf7f6:'shl rax, 3',0x3ebf7fa:'lea rsi, [rax + rax*8]',
    0x3ebf810:'mov rax, qword ptr [r14]',0x3ebf81c:'imul rsi, rax, 0x68',
    0x3ebf82a:'mov rax, rsi',
}
def check_facts(b):
    rows = {i.address: f'{i.mnemonic} {i.op_str}' for i in md.disasm(b,start)}
    assert all(rows.get(a)==t for a,t in facts.items()), [(hex(a),t,rows.get(a)) for a,t in facts.items() if rows.get(a)!=t]
check_facts(body)
for a in facts:
    b = bytearray(body); b[a-start] = 0xcc
    try: check_facts(b)
    except AssertionError: pass
    else: raise AssertionError(f'accepted structural corruption {a:x}')
rels = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
dynsym = elf.get_section_by_name('.dynsym')
def slot_binding(slot):
    r=rels[slot]
    return dict(slot=hex(slot),type=r['r_info_type'],addend=hex(r['r_addend']),symbol=dynsym.get_symbol(r['r_info_sym']).name)
calls=[]
for i in ins:
    if i.mnemonic!='call':continue
    o=i.operands[0];c={'site':hex(i.address)}
    if o.type==X86_OP_IMM:c['target']=hex(o.imm)
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:c.update(slot_binding(i.address+i.size+o.mem.disp))
    elif o.type==X86_OP_REG:
        assert i.op_str=='r15'
        c.update(slot_binding(0x64df4a0));c['via']='r15 loaded at 0x3ebf78d'
    else:raise AssertionError(i.op_str)
    calls.append(c)
assert slot_binding(0x64df4a0)['addend']=='0x635de30'
xref = next(md.disasm(read(0x371d9b4,5),0x371d9b4))
assert xref.mnemonic=='call' and xref.operands[0].imm==start
# The right-job consumer reads BOTH splitter words. A scalar budget is insufficient.
for addr, n, expected in [(0x371d99a,3,'mov rcx, qword ptr [rdx]'),(0x371d99d,4,'mov r8, qword ptr [rdx + 8]')]:
    i=next(md.disasm(read(addr,n),addr));assert f'{i.mnemonic} {i.op_str}'==expected
source=P/'recovery.rs'
def build(path):
    run(['rustc','--edition=2021','--crate-name','split_bridge','-C','opt-level=3',
         '--crate-type=lib','--emit=obj','--remap-path-prefix',f'{ROOT}=.',str(source),'-o',str(path)])
    e=ELFFile(io.BytesIO(path.read_bytes()));sec=e.get_section_by_name('.text.funding_bridge')
    rsec=e.get_section_by_name('.rela.text.funding_bridge');symbols=e.get_section(rsec['sh_link'])
    rr=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=symbols.get_symbol(r['r_info_sym']).name) for r in rsec.iter_relocations()]
    return sec.data(),rr
compiled, relocations=build(W/'first.o')
assert (compiled,relocations)==build(W/'second.o')
outputs=[]
for opt in [0,3]:
    exe=W/f'check-{opt}'
    run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'check.rs'),'-o',str(exe)])
    result=run([str(exe)]);assert result.stdout=='6824 boundary/ownership cases passed\n'
    outputs.append(dict(opt=opt,stdout=result.stdout))
# Each mutant is a fresh independently compiled Rust program; no target code runs.
mutations=[
    ('inclusive threshold','half < minimum','half <= minimum'),
    ('worker minimum','(budget / 2).max(workers)','(budget / 2).min(workers)'),
    ('right offset','right_rows: rows.add(half)','right_rows: rows.add(0)'),
    ('splitter minimum','minimum,\n    };','minimum: 0,\n    };'),
    ('sum lengths','left.len.wrapping_add(right.len)','left.len'),
    ('records leak','for i in 0..(*node).len','for i in 0..0'),
    ('mapper tail overwrite','Folder {\n            op,\n            extra,\n            ..mapped\n        }','mapped'),
]
mutant_results=[]
for n,(name,old,new) in enumerate(mutations):
    d=W/f'mutant-{n}';d.mkdir(exist_ok=True)
    text=source.read_text(encoding="utf-8");assert old in text,old
    (d/'recovery.rs').write_text(text.replace(old,new,1), encoding="utf-8");(d/'check.rs').write_text((P/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
    run(['rustc','--edition=2021','-C','opt-level=3',str(d/'check.rs'),'-o',str(d/'check')])
    r=subprocess.run([str(d/'check')],capture_output=True,text=True)
    assert r.returncode!=0,name
    mutant_results.append(dict(name=name,exit=r.returncode))
report=dict(target_sha256=sha(raw),fde=[hex(start),hex(end)],target_bytes=len(body),target_sha=sha(body),
    compiler_bytes=len(compiled),compiler_sha=sha(compiled),raw_equal=body==compiled,
    normalization_masks=[],identity_credit=False,comparison='Full extents; unequal lengths receive no aligned-byte credit',
    first_positional_difference=next((i for i,(a,b) in enumerate(zip(body,compiled)) if a!=b),None),
    target_instructions=len(ins),target_calls=calls,source_relocations=relocations,
    branches=[dict(site=hex(i.address),mnemonic=i.mnemonic,target=hex(i.operands[0].imm)) for i in ins if i.mnemonic.startswith('j')],
    xref=dict(site=hex(xref.address),target=hex(start),owner_fde=[hex(0x371d950),hex(0x371d950+fdes[0x371d950])]),
    structural_controls=len(facts),source_mutations=mutant_results,fixture_runs=outputs,
    rustc=run(['rustc','--version']).stdout.strip(),objdump=run(['objdump','--version']).stdout.splitlines()[0])
(W/'report.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
(W/'target.hex').write_text(body.hex()+'\n', encoding="utf-8");(W/'compiler.hex').write_text(compiled.hex()+'\n', encoding="utf-8")
(W/'observations.tsv').write_text('address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n' for i in ins if i.address in facts), encoding="utf-8")
for filename in ['report.json','target.hex','compiler.hex','observations.tsv']:
    assert (P/filename).read_bytes()==(W/filename).read_bytes(), filename
print(f'PASS: {len(body)} target / {len(compiled)} compiled bytes; {len(facts)} structural corruptions; {len(mutations)} source mutants; 6824 cases at opt 0 and 3; no identity credit')
