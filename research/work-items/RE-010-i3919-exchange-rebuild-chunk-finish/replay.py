#!/usr/bin/env python3
"""Static target inspection and owned Rust execution; no target execution."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/w20-chunk-finish'
W.mkdir(parents=True, exist_ok=True)
assert sys.argv[1:] in ([], ['--record'])
record = sys.argv[1:] == ['--record']
sha = lambda b: hashlib.sha256(b).hexdigest()
def run(args):
    return subprocess.run([str(x) for x in args], cwd=ROOT, text=True,
                          capture_output=True, check=True)
def retain(name, value):
    if record:
        (P / name).write_text(value, encoding="utf-8")
    else:
        assert (P / name).read_text(encoding="utf-8") == value, name

raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha(raw) == digest
elf = ELFFile(io.BytesIO(raw))
def read(va, size):
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= va and va+size <= seg['p_vaddr']+seg['p_filesz']:
            off = seg['p_offset']+va-seg['p_vaddr']
            return raw[off:off+size]
    raise AssertionError(hex(va))
start, end = 0x35c3610, 0x35c3706
body = read(start, end-start)
assert sha(body) == '9b06ef34f53a79e68267246e60e06b8d70e56ae5a2d43a5921d1369cbac8a2b9'
fdes = {f['initial_location']:f['address_range'] for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
assert fdes[start] == end-start
assert fdes[0x3ebf5a0] == 710
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = list(md.disasm(body,start))
assert sum(i.size for i in ins) == len(body)
xref = list(md.disasm(read(0x3ebf640,5),0x3ebf640))[0]
assert xref.mnemonic == 'call' and xref.operands[0].imm == start
facts = {
 0x35c362d:'cmp qword ptr [rsi + 0x10], 0',
 0x35c3632:'je 0x35c369d',
 0x35c364b:'mov edi, 0x28',
 0x35c3656:'test rax, rax',
 0x35c3659:'je 0x35c36cb',
 0x35c365f:'mov qword ptr [rax + 0x10], rcx',
 0x35c3667:'movups xmmword ptr [rax], xmm0',
 0x35c366d:'movups xmmword ptr [rax + 0x18], xmm0',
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
    d = {i.address:f'{i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(b,start)}
    assert all(d.get(a)==v for a,v in facts.items()), [(hex(a),v,d.get(a)) for a,v in facts.items() if d.get(a)!=v]
check_facts(body)
for a in facts:
    corrupt=bytearray(body);corrupt[a-start]=0xcc
    try: check_facts(corrupt)
    except AssertionError: pass
    else: raise AssertionError(f'accepted instruction corruption {a:x}')
rels = {r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
syms = elf.get_section_by_name('.dynsym')
calls=[]
for i in ins:
    if i.mnemonic != 'call': continue
    op=i.operands[0]
    item={'site':hex(i.address)}
    if op.type == X86_OP_IMM:
        item['direct']=hex(op.imm)
    else:
        assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
        slot=i.address+i.size+op.mem.disp;r=rels[slot]
        item.update(slot=hex(slot),type=r['r_info_type'],addend=hex(r['r_addend']),
                    symbol=syms.get_symbol(r['r_info_sym']).name)
    calls.append(item)
assert calls[0]['slot']=='0x64df480' and calls[0]['type']==8
assert calls[1]['slot']=='0x64df4a0' and calls[1]['addend']=='0x635de30'
assert calls[2]['slot']=='0x64df490'
# A separately pinned binding record prevents code-only checks hiding a changed callee.
bindings=json.loads((P/'bindings.json').read_text(encoding="utf-8"))
assert calls==bindings
for index in [0,1,2,6,7]:
    bad=json.loads(json.dumps(calls));bad[index]['addend']='0x0'
    assert bad != bindings

def build(out):
    run(['rustc','--edition=2021','--crate-name','funding_chunk_finish','-O','--crate-type=lib','--emit=obj',
         '--remap-path-prefix',f'{P}=packet',P/'recovery.rs','-o',out])
    obj=ELFFile(io.BytesIO(out.read_bytes()))
    sec=obj.get_section_by_name('.text.funding_finish')
    rel=obj.get_section_by_name('.rela.text.funding_finish')
    symbols=obj.get_section(rel['sh_link'])
    rr=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],
         'symbol':(symbols.get_symbol(r['r_info_sym']).name or obj.get_section(symbols.get_symbol(r['r_info_sym'])['st_shndx']).name)} for r in rel.iter_relocations()]
    return sec.data(),rr
compiler, source_relocations=build(W/'first.o')
assert (compiler,source_relocations)==build(W/'second.o')
outputs=[]
for opt in [0,3]:
    exe=W/f'check-{opt}'
    run(['rustc','--edition=2021','-Dwarnings','-C',f'opt-level={opt}',P/'check.rs','-o',exe])
    outputs.append(run([exe]).stdout)
    # Only the independent candidate is executed. Disable core files for the
    # deliberately failing owned allocation, without suppressing any check.
    import resource
    def no_core(): resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    oom=subprocess.run([str(exe),'oom'],cwd=ROOT,capture_output=True,preexec_fn=no_core)
    assert oom.returncode == -6 and b'memory allocation of 40 bytes failed' in oom.stderr

assert outputs[0] == outputs[1]
mutants=[
 ('keep-empty','if !rows.is_empty() {','if true {'),
 ('drop-nonempty','if !rows.is_empty() {','if rows.is_empty() {'),
 ('lose-capacity','chunks.push_back(rows);','chunks.push_back(rows.into_boxed_slice().into_vec());'),
 ('leak-empty','    chunks\n','    else { std::mem::forget(rows); }\n    chunks\n'),
]
for name,old,new in mutants:
    d=W/name;d.mkdir(exist_ok=True)
    source=(P/'recovery.rs').read_text(encoding="utf-8");assert old in source
    (d/'recovery.rs').write_text(source.replace(old,new), encoding="utf-8")
    shutil.copyfile(P/'check.rs',d/'check.rs')
    run(['rustc','--edition=2021','-O',d/'check.rs','-o',d/'check'])
    p=subprocess.run([str(d/'check')],cwd=ROOT,capture_output=True)
    assert p.returncode != 0, name
report={
 'target_sha256':digest,'target_fde':[hex(start),hex(end)],
 'caller_fde':['0x3ebf5a0','0x3ebf866'],'xref':['0x3ebf640',hex(start)],
 'target_length':len(body),'target_body_sha256':sha(body),
 'source_length':len(compiler),'source_body_sha256':sha(compiler),
 'raw_equal':body==compiler,'normalization_masks':[],
 'comparison_mode':'extent-mismatch' if len(body)!=len(compiler) else 'same-extent',
 'source_relocations':source_relocations,'target_calls':calls,
 'branches':[{'site':hex(i.address),'kind':i.mnemonic,'target':hex(i.operands[0].imm)} for i in ins if i.mnemonic.startswith('j')],
 'target_instructions':len(ins),'structural_controls':len(facts),'binding_controls':5,
 'source_mutants':[x[0] for x in mutants], 'owned_oom_abort_checks':2, 'fixture_stdout':outputs[0],
 'compiler_version':run(['rustc','--version']).stdout.strip(),
}
retain('target.hex',body.hex()+'\n')
retain('compiler.hex',compiler.hex()+'\n')
retain('report.json',json.dumps(report,indent=2,sort_keys=True)+'\n')
retain('observations.tsv','\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n')
print(outputs[0].strip())
print(f'{len(facts)} instruction controls, 5 binding controls, {len(mutants)} compiled source mutants passed')
print(f'complete target={len(body)} source={len(compiler)} bytes; raw_equal={body==compiler}; no masks')
if not record:
    for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        h,path=line.split('  ',1)
        assert sha((P/path).read_bytes())==h,path
    print('manifest passed')
