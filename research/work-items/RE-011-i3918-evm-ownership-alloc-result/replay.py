#!/usr/bin/env python3
"""MIT: static target checks and independent source execution only."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT/'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = TARGET.read_bytes()
assert sha(blob) == DIGEST
with TARGET.open('rb') as f:
    elf = ELFFile(f)
    sections = [(s['sh_addr'],s['sh_offset'],s['sh_size']) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
    rela = elf.get_section_by_name('.rela.dyn'); syms = elf.get_section(rela['sh_link'])
    reloc = {r['r_offset']: (hex(r['r_addend']) if r['r_info_type']==8 else syms.get_symbol(r['r_info_sym']).name) for r in rela.iter_relocations()}
def read(a,n):
    off = [o+a-v for v,o,z in sections if v<=a and a+n<=v+z]
    assert len(off)==1
    return blob[off[0]:off[0]+n]
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64); md.detail=True
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
_, fdes, _ = fde_extents(blob)
ranges=[(0x3ed8040,0x3ed81ec),(0x3ee1680,0x3ee1cb6),(0x3ed6d80,0x3ed6edc)]
bodies={}; records=[]
for a,b in ranges:
    fd=[x for x in fdes if x.get('start')==a]; assert len(fd)==1 and fd[0]['end']==b
    ins=list(md.disasm(read(a,b-a),a)); assert sum(i.size for i in ins)==b-a
    by={i.address:i for i in ins}; edges=[]; calls=[]
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type==cs.x86.X86_OP_IMM and i.operands[0].imm in by
            edges.append([hex(i.address),hex(i.operands[0].imm)])
        if i.mnemonic=='call':
            op=i.operands[0]
            if op.type==cs.x86.X86_OP_IMM: calls.append([hex(i.address),hex(op.imm)])
            else:
                assert op.mem.base==cs.x86.X86_REG_RIP
                slot=i.address+i.size+op.mem.disp
                calls.append([hex(i.address),hex(slot),reloc[slot]])
    records.append(dict(fde=fd[0],sha256=sha(read(a,b-a)),instructions=len(ins),edges=edges,calls=calls))
    bodies[a]=by
allins={a:i for body in bodies.values() for a,i in body.items()}
def text(a):
    i=allins[a]; return (i.mnemonic+' '+i.op_str).rstrip()
facts={
0x3ed8051:'cmp rdx, 0xf',0x3ed8060:'cmp rdx, 4',0x3ed8073:'shr rax, 0x3d',
0x3ed8081:'movabs rcx, 0x2492492492492493',0x3ed80a4:'bsr rcx, rdi',
0x3ed80ba:'mul r13',0x3ed80bd:'jo 0x3ed80ee',0x3ed80bf:'cmp rax, -0x10',
0x3ed80c5:'add rax, 0xf',0x3ed80c9:'and rax, 0xfffffffffffffff0',
0x3ed80cd:'lea r14, [r13 + 0x10]',0x3ed80da:'movabs rdx, 0x7ffffffffffffff0',
0x3ed80f9:'mov qword ptr [rbx + 8], rax',0x3ed80fd:'mov qword ptr [rbx + 0x10], r15',
0x3ed8101:'mov qword ptr [rbx], 0',0x3ed8177:'mov esi, 0xff',
0x3ed8185:'mov qword ptr [rbx], r12',0x3ed8188:'mov qword ptr [rbx + 8], r15',
0x3ed818c:'mov qword ptr [rbx + 0x10], rbp',0x3ed8190:'mov qword ptr [rbx + 0x18], 0',
0x3ed81ae:'mov eax, 0x10',0x3ed81c0:'movups xmmword ptr [rbx], xmm0',
0x3ed81de:'mov edi, 0x10',0x3ed81e3:'mov rsi, r15',
0x3ee1692:'add rsi, r13',0x3ee1695:'jb 0x3ee1c8b',0x3ee16cb:'jbe 0x3ee189c',
0x3ee16de:'lea rdi, [rsp + 0x18]',0x3ee16e3:'mov esi, 0x68',0x3ee16eb:'call 0x3ed8040',
0x3ee16f0:'mov r8, qword ptr [rsp + 0x18]',0x3ee16f5:'mov rsi, qword ptr [rsp + 0x20]',
0x3ee16fa:'mov rdx, qword ptr [rsp + 0x28]',0x3ee1702:'je 0x3ee18d1',
0x3ee18d1:'mov rax, rsi',0x3ee18d4:'jmp 0x3ee1c27',
0x3ee1c8b:'test cl, cl',0x3ee1c8f:'xor eax, eax',
0x3ed6ec9:'mov ecx, 1',0x3ed6ed4:'mov rdx, r12',0x3ed6eda:'jmp 0x3ed6e89',
}
for a,s in facts.items(): assert text(a)==s,(hex(a),text(a),s)
assert reloc[0x64e7028]=='0x3ee1680'
assert reloc[0x64df750]=='memset'
# Failure continuation consists only of ABI moves/epilogue: no caller memory write,
# no call, and no path to publication/free. Calls into the helper use stack result.
reserve=bodies[0x3ee1680]
def reachable(start):
    seen=set(); todo=[start]
    while todo:
        a=todo.pop()
        if a in seen: continue
        seen.add(a); i=reserve[a]
        if i.mnemonic=='ret': continue
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
            if i.mnemonic=='jmp': continue
        todo.append(a+i.size)
    return seen
failure=reachable(0x3ee18d1)
assert not any(reserve[a].mnemonic=='call' for a in failure)
assert not any(o.type==cs.x86.X86_OP_MEM and o.access & cs.CS_AC_WRITE for a in failure for o in reserve[a].operands)
assert failure.isdisjoint({0x3ee1c46,0x3ee1c49,0x3ee1c4d,0x3ee1c80})
assert not any(o.type==cs.x86.X86_OP_MEM and o.access & cs.CS_AC_WRITE for a,i in reserve.items() if 0x3ee168e<=a<0x3ee1708 for o in i.operands)
# Source caller does not consume result registers: only successful return is legal
# with mode=1. Reject a changed branch to success publication as a CFG control.
assert 0x3ee1c46 in reachable(0x3ee1c36)
selected=[(0x3ed8040,0x3ed81ec),(0x3ee168e,0x3ee1711),(0x3ee18d1,0x3ee18d9),(0x3ee1c8b,0x3ee1cac),(0x3ed6eb4,0x3ed6edc)]
raw='\n'.join(f'{i.address:08x} {i.bytes.hex():32s} {i.mnemonic} {i.op_str}'.rstrip() for a,b in selected for p,i in sorted(allins.items()) if a<=p<b)+'\n'
obs=dict(target_sha256=DIGEST,bodies=records,pinned_facts={hex(a):s for a,s in facts.items()},failure_reachable=[hex(a) for a in sorted(failure)])
record='--record' in sys.argv
for name,content in [('observations.json',json.dumps(obs,sort_keys=True,indent=2)+'\n'),('selected-disassembly.txt',raw)]:
    if record: (HERE/name).write_text(content, encoding="utf-8")
    else: assert (HERE/name).read_text(encoding="utf-8")==content,name
print('PASS static: 3 complete FDEs,',len(facts),'ABI/arithmetic facts, error CFG excludes publication and free')
# Independent arbitrary-precision reference for the complete valid-input helper.
M=(1<<64)-1; LIMIT=(1<<63)-16
caps=set(range(40))|{M,M-1,7<<53,(7<<53)+1}
for k in range(2,64):
    for c in [1<<k,7*(1<<k)//8]:
        caps.update(x for x in range(max(0,c-2),min(M,c+2)+1))
sizes=[0,1,7,8,15,16,32,64,103,104,105,255,1<<56,1<<61,M-15,M]
cases=[(c,s,mode,null) for c in sorted(caps) for s in sizes for mode in [0,1] for null in [0,1]]
def reference(c,s,mode,null):
    b=4 if c<4 else 8 if c<8 else 16 if c<15 else 1<<((c*8//7-1).bit_length())
    off=((b*s+15)//16)*16; total=off+b+16
    if c>=1<<61 or b*s>M-15 or total>LIMIT:
        return f'{"panic" if mode else "overflow"} 0 0 0 0 0 0'
    if null: return f'{"alloc_handler" if mode else "alloc_error"} 16 {total} 0 0 0 1'
    full=b-1 if b<=8 else b//8*7
    return f'ok {b-1} {off} {total} {full} {b+16} 2'
expected=''.join(reference(*c)+'\n' for c in cases)
inputs=''.join(' '.join(map(str,c))+'\n' for c in cases)
# Test reciprocal multiply/divide and round-up formulas read in the full helper;
# integer computations only, never instructions/control-flow emulation.
for c in caps:
    if 15<=c<1<<61:
        n=c*8; hi=(n*0x2492492492492493)>>64
        quotient=(((n-hi)>>1)+hi)>>2
        assert quotient==n//7
        assert ((M >> ((~((quotient-1).bit_length()-1))&63))+1)==1<<((quotient-1).bit_length())
version=subprocess.check_output(['rustc','--version'],text=True).strip()
assert version.startswith('rustc 1.95.0 '),version
(ROOT/'work').mkdir(exist_ok=True)
source=(HERE/'helper.rs').read_text(encoding="utf-8")
with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='alloc-result-') as td:
    td=Path(td); hashes=[]
    for n in range(2):
        exe=td/f'helper{n}'
        subprocess.run(['rustc','--edition=2024','-O','-C','codegen-units=1',str(HERE/'helper.rs'),'-o',str(exe)],check=True)
        output=subprocess.check_output([str(exe)],input=inputs,text=True)
        assert output==expected
        hashes.append(sha(exe.read_bytes()))
    assert hashes[0]==hashes[1]
    test=td/'tests'
    subprocess.run(['rustc','--edition=2024','--test',str(HERE/'helper.rs'),'-o',str(test)],check=True)
    subprocess.run([str(test),'--test-threads=1'],check=True)
    mutations=[('cap < 4','cap < 3'),('cap < 15','cap < 16'),('i64::MAX as u64 - 15','u64::MAX - 15'),('p.buckets + 16','p.buckets + 15'),('"alloc_error"','"overflow"')]
    for old,new in mutations:
        assert old in source
        path=td/'mutant.rs'; path.write_text(source.replace(old,new), encoding="utf-8")
        exe=td/'mutant'
        subprocess.run(['rustc','--edition=2024','-O',str(path),'-o',str(exe)],check=True)
        assert subprocess.check_output([str(exe)],input=inputs,text=True)!=expected,(old,new)
result=dict(cases=len(cases),source_sha256=sha(source.encode()),input_sha256=sha(inputs.encode()),output_sha256=sha(expected.encode()),two_builds_equal=hashes[0]==hashes[1],model_mutations_rejected=len(mutations),storage_max_capacity=7<<53,storage_max_buckets=1<<56,storage_max_layout=105*(1<<56)+16)
encoded=json.dumps(result,sort_keys=True,indent=2)+'\n'
if record: (HERE/'results.json').write_text(encoded, encoding="utf-8")
else: assert (HERE/'results.json').read_text(encoding="utf-8")==encoded
print(encoded,end=''); print(version,'Capstone',cs.__version__)
