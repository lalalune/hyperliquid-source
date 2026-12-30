#!/usr/bin/env python3
"""MIT. Static byte-provenance checks; never executes/emulates captured control flow."""
import hashlib, json, subprocess, sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3ee1680, 0x3ee1cb6
MOVES = [(0x3ee1808, 0x3ee1856, 'grow'),
         (0x3ee1a3e, 0x3ee1b0a, 'swap'),
         (0x3ee1ba9, 0x3ee1bef, 'move')]

def sha(b): return hashlib.sha256(b).hexdigest()
blob = TARGET.read_bytes()
assert sha(blob) == DIGEST
with TARGET.open('rb') as f:
    elf = ELFFile(f)
    sections = [(s['sh_addr'], s['sh_offset'], s['sh_size']) for s in elf.iter_sections()
                if s['sh_type'] != 'SHT_NOBITS']
    rels = {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type'] == 8:
            rels[r['r_offset']] = r['r_addend']

def read(a, n):
    matches = [(off+a-va) for va,off,size in sections if va <= a and a+n <= va+size]
    assert len(matches) == 1, (hex(a), n)
    return blob[matches[0]:matches[0]+n]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64); md.detail = True
ins = list(md.disasm(read(START, END-START), START))
assert sum(i.size for i in ins) == END-START
by = {i.address:i for i in ins}

def fact(a, text):
    i = by[a]
    assert i.mnemonic+' '+i.op_str == text, (hex(a), i.mnemonic, i.op_str)
    return {'va':hex(a), 'bytes':i.bytes.hex(), 'asm':text}

facts = [fact(a,t) for a,t in [
 (0x3ee168e,'mov r13, qword ptr [rdi + 0x18]'),
 (0x3ee1692,'add rsi, r13'), (0x3ee1695,'jb 0x3ee1c8b'),
 (0x3ee16cb,'jbe 0x3ee189c'), (0x3ee16e3,'mov esi, 0x68'),
 (0x3ee16eb,'call 0x3ed8040'), (0x3ee1702,'je 0x3ee18d1'),
 (0x3ee177a,'imul r15, rax, 0x68'),
 (0x3ee17fd,'imul rcx, rcx, 0x68'), (0x3ee1804,'imul rdx, r15, 0x68'),
 (0x3ee1a04,'jb 0x3ee1b50'), (0x3ee1a34,'cmp bpl, 0xff'),
 (0x3ee1a38,'je 0x3ee1b96'), (0x3ee1b0d,'jmp 0x3ee1990'),
 (0x3ee1b9e,'mov byte ptr [r15 + rdi], 0xff'),
 (0x3ee1ba3,'mov byte ptr [r15 + rax + 0x10], 0xff'),
 (0x3ee1bef,'jmp 0x3ee1b67'),
 (0x3ee1c23,'mov qword ptr [rbx + 0x10], rcx'),
 (0x3ee1c46,'mov qword ptr [rbx], r8'),
 (0x3ee1c49,'mov qword ptr [rbx + 8], rsi'),
 (0x3ee1c4d,'mov qword ptr [rbx + 0x10], rdx'),
 (0x3ee1c56,'imul rcx, r14, 0x68'), (0x3ee1c5a,'add rcx, 0x77'),
 (0x3ee1c5e,'and rcx, 0xfffffffffffffff0'),
 (0x3ee1c65,'add r14, 0x11'), (0x3ee1c6b,'sub rdi, rcx')]]

# Structural CFG: every direct intra-body branch lands at a decoded instruction.
branches=[]; calls=[]
for i in ins:
    if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
        dest=i.operands[0].imm
        assert dest in by
        branches.append((hex(i.address),hex(dest)))
    if i.mnemonic == 'call':
        o=i.operands[0]
        if o.type == X86_OP_IMM: calls.append((hex(i.address),'direct',hex(o.imm)))
        else:
            assert o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP
            slot=i.address+i.size+o.mem.disp
            calls.append((hex(i.address),hex(slot),hex(rels[slot]) if slot in rels else 'external'))
assert len(calls)==4, calls
# Dominance over the decoded intraprocedural CFG; calls model normal returns.
def reachable_without(blocked, start=START):
    todo=[start]; seen=set()
    while todo:
        a=todo.pop()
        if a in seen or a==blocked: continue
        seen.add(a); i=by[a]
        if i.mnemonic=='ret': continue
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
            if i.mnemonic=='jmp': continue
        n=a+i.size
        if n in by: todo.append(n)
    return seen
assert 0x3ee1c80 in reachable_without(None)
for publication in (0x3ee1c46,0x3ee1c49,0x3ee1c4d):
    assert 0x3ee1c80 not in reachable_without(publication)
header_writes=[]
for i in ins:
    if i.mnemonic=='mov' and i.operands[0].type==X86_OP_MEM:
        m=i.operands[0].mem
        if i.reg_name(m.base)=='rbx': header_writes.append((i.address,m.disp))
assert header_writes==[(0x3ee1c23,16),(0x3ee1c46,0),(0x3ee1c49,8),(0x3ee1c4d,16)]
assert 0x3ee1c80 not in reachable_without(None,0x3ee189c)
assert not set(a for a,_ in header_writes) & reachable_without(None,0x3ee18d1)


assert rels[0x64e7028]==START
assert rels[0x64df4a0]==0x635de30
assert rels[0x64dfa78]==0x64ffe90
caller=list(md.disasm(read(0x3ed6eb4,0x28),0x3ed6eb4))
call=next(i for i in caller if i.address==0x3ed6ece)
assert call.address+call.size+call.operands[0].mem.disp==0x64e7028

# Byte-labelled abstract transfer, not an instruction/control-flow emulator.
# The slices contain only loads/stores. Each input byte has a distinct symbol.
def transfer(a,b,kind,mutant=None):
    src,dst=0x1000,0x2000
    addr={'rdi':src+104,'rcx':-104,'r8':dst+104,'rdx':-104} if kind=='grow' else {'r9':src,'r11':dst}
    mem={p:('guard',p) for p in range(src-16,src+120)}
    mem.update({p:('guard',p) for p in range(dst-16,dst+120)})
    for k in range(104): mem[src+k]=('source',k); mem[dst+k]=('destination',k)
    before=mem.copy(); regs={}; written=[]
    for i in md.disasm(read(a,b-a),a):
        assert i.mnemonic in ('mov','movups','movdqu')
        d,s=i.operands
        def address(o):
            m=o.mem
            return addr.get(i.reg_name(m.base),0)+addr.get(i.reg_name(m.index),0)*m.scale+m.disp
        if s.type==X86_OP_MEM:
            p=address(s); value=[mem[p+k] for k in range(s.size)]
        else:
            assert s.type==X86_OP_REG
            value=regs[i.reg_name(s.reg)]
        assert len(value)==d.size
        if d.type==X86_OP_REG: regs[i.reg_name(d.reg)]=value
        else:
            assert d.type==X86_OP_MEM
            p=address(d)+(1 if mutant==i.address else 0)
            for k,v in enumerate(value): mem[p+k]=v; written.append(p+k)
    for k in range(104):
        assert mem[dst+k]==('source',k)
        assert mem[src+k]==(('destination',k) if kind=='swap' else ('source',k))
    for p,v in before.items():
        if not (src<=p<src+104 or dst<=p<dst+104): assert mem[p]==v
    assert len(written)==(208 if kind=='swap' else 104)
    return len(written)

transfers=[]; controls=0
for a,b,kind in MOVES:
    writes=transfer(a,b,kind)
    stores=[i for i in md.disasm(read(a,b-a),a) if i.operands[0].type==X86_OP_MEM]
    for i in stores:
        try: transfer(a,b,kind,i.address)
        except AssertionError: controls+=1
        else: raise AssertionError(('accepted altered destination',hex(i.address)))
    transfers.append({'path':kind,'range':[hex(a),hex(b)],'sha256':sha(read(a,b-a)),
                      'provenance_bytes':writes,'store_displacement_controls':len(stores)})
# Arithmetic boundary witnesses for the independently derived old-allocation layout.
layouts=[]
for buckets in [4,8,16,32,64,128,256,1024]:
    mask=buckets-1
    native_offset=(mask*104+119)&~15
    layout_offset=(buckets*104+15)&~15
    assert native_offset==layout_offset
    native_size=mask+native_offset+17
    assert native_size==layout_offset+buckets+16
    layouts.append([buckets,native_offset,native_size])

fde_data=fde_extents(blob)
# The parser's return schema is kept explicit in the report below.
_, rows, _ = fde_data
matches=[r for r in rows if r.get('start')==START]
assert len(matches)==1 and matches[0]['end']==END, matches
out={'target_sha256':DIGEST,'capstone':cs.__version__,
     'fde':matches[0], 'body_sha256':sha(read(START,END-START)),
     'instructions':len(ins),'calls':calls,
     'header_writes':[[hex(a),d] for a,d in header_writes],
     'release_dominated_by_publication':True,'internal_branch_edges':branches,
     'caller':[[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in caller],
     'facts':facts,'transfers':transfers,'negative_controls_rejected':controls,
     'allocation_layout_boundaries':layouts,
     'limits':'Static transfer slices only; allocator, probe completeness, runtime seeds and whole-node identity unproved.'}
encoded=json.dumps(out,indent=2,sort_keys=True)+'\n'
if '--record' in sys.argv:
    (HERE/'observations.json').write_text(encoded, encoding="utf-8")
    ranges=MOVES+[(0x3ee1c36,0x3ee1c8b,'publish-release')]
    (HERE/'selected-disassembly.txt').write_text('\n'.join(
        f'{i.address:08x} {i.bytes.hex():32s} {i.mnemonic} {i.op_str}'
        for a,b,_ in ranges for i in md.disasm(read(a,b-a),a))+'\n', encoding="utf-8")
else: assert (HERE/'observations.json').read_text(encoding="utf-8")==encoded, 'retained observations drift'
print(f'PASS: FDE {START:#x}..{END:#x}; {len(ins)} instructions; 3 transfers / 416 byte labels; {controls} rejected displacement controls; 8 layout boundaries')
