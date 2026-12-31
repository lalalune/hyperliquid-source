#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target reads and execution of independently compiled Rust tests only."""
from pathlib import Path
import bisect, hashlib, io, json, struct, subprocess, tempfile
import capstone
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = Path(__file__).resolve().parent
ROOT = next(p for p in P.parents if (p/'artifacts/node/115/hl-node').is_file())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(x): return hashlib.sha256(x).hexdigest()
def run(*args): return subprocess.check_output(list(map(str,args)),text=True)
blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert digest(blob)==SHA, 'wrong target'
elf=ELFFile(io.BytesIO(blob)); sec=elf.get_section_by_name('.text'); text=sec.data(); base=sec['sh_addr']
def body(a,b): return text[a-base:b-base]
fdes={f['initial_location']:f['initial_location']+f['address_range'] for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
for r in json.loads((P/'extents.json').read_text()):
    assert fdes[r['start']]==r['end']
    assert digest(body(r['start'],r['end']))==r['sha256']
for r in json.loads((P/'registry-subset.json').read_text()):
    assert fdes[r['start']]==r['end']
    assert digest(body(r['start'],r['end']))==r['target_body_sha256']
a,b=0x2941740,0x29417b7
target=body(a,b)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
ins=list(md.disasm(target,a));assert sum(i.size for i in ins)==len(target)
# Traverse the entire leaf CFG, excluding out-of-line calls.
lookup={i.address:i for i in ins};todo=[a];seen=set()
while todo:
    pc=todo.pop()
    if pc in seen:continue
    assert pc in lookup
    seen.add(pc);i=lookup[pc]
    if i.mnemonic=='ret':continue
    if i.group(capstone.CS_GRP_JUMP):
        assert i.operands[0].type==X86_OP_IMM
        todo.append(i.operands[0].imm)
        if i.mnemonic=='jmp':continue
    todo.append(pc+i.size)
assert seen==set(lookup)
assert a+0x56+struct.unpack_from('<i',target,0x52)[0]==0x2e3b250
assert a+0x2d+struct.unpack_from('<i',target,0x29)[0]==0x64df9f8
rel=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df9f8)
assert rel['r_info_type']==6
assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name=='bcmp'
# Scan rel32 call/jmp candidates, then require instruction boundaries from their FDE.
starts=sorted(fdes);incoming=[]
for opcode in [b'\xe8',b'\xe9']:
    at=-1
    while True:
        at=text.find(opcode,at+1)
        if at<0 or at+5>len(text):break
        dest=base+at+5+struct.unpack_from('<i',text,at+1)[0]
        if dest not in [a,0x293a3a0]:continue
        pc=base+at;idx=bisect.bisect_right(starts,pc)-1
        if idx<0:continue
        start=starts[idx];end=fdes[start]
        if pc>=end:continue
        decoded=list(md.disasm(body(start,end),start))
        if any(i.address==pc and i.mnemonic in ['call','jmp'] for i in decoded):
            incoming.append({'source':hex(pc),'function':hex(start),'destination':hex(dest)})
assert [r['source'] for r in incoming if r['destination']==hex(a)]==['0x293a782']
print('target',SHA,'FDE and complete leaf CFG verified; xrefs',json.dumps(incoming,sort_keys=True), flush=True)
version=run('rustc','--version').strip()
assert version.startswith('rustc 1.95.0 (59807616e '), version
print(version, 'capstone',capstone.__version__, flush=True)
with tempfile.TemporaryDirectory(dir=ROOT/'work' if (ROOT/'work').is_dir() else ROOT) as tmp:
    tmp=Path(tmp);objects=[]
    for n in ['a','b']:
        out=tmp/(n+'.o')
        run('rustc','--edition=2024','--emit=obj','-C','opt-level=3','-C','panic=abort',P/'candidate.rs','-o',out)
        objects.append(out.read_bytes())
    assert objects[0]==objects[1], 'nondeterministic object'
    obj=ELFFile(io.BytesIO(objects[0]));s=obj.get_section_by_name('.text.named_map_slice_eq');actual=s.data()
    rels=list(obj.get_section_by_name('.rela.text.named_map_slice_eq').iter_relocations())
    syms=obj.get_section_by_name('.symtab')
    assert [(r['r_offset'],r['r_info_type'],r['r_addend']) for r in rels]==[(0x29,9,-4),(0x52,4,-4)]
    assert syms.get_symbol(rels[0]['r_info_sym']).name=='bcmp'
    helper=syms.get_symbol(rels[1]['r_info_sym'])
    helper_section=obj.get_section(helper['st_shndx'])
    assert 'L1Map' in helper_section.name and 'PartialEq' in helper_section.name
    print('helper gap: candidate map comparator', len(helper_section.data()), 'bytes; target map comparator 425 bytes; no helper equivalence claimed', flush=True)
    masks=set(range(0x29,0x2d))|set(range(0x52,0x56))
    def equal(x,y):return len(x)==len(y) and all(x[k]==y[k] for k in range(len(x)) if k not in masks)
    assert equal(actual,target)
    rejected=0
    for k in range(len(target)):
        if k in masks:continue
        bad=bytearray(actual);bad[k]^=1
        assert not equal(bad,target);rejected+=1
    assert not equal(actual[:-1],target)
    # Relocations are masked only for byte comparison, separately checked above.
    for off,expected,nextpc in [(0x29,0x64df9f8,a+0x2d),(0x52,0x2e3b250,a+0x56)]:
        bad=bytearray(target);bad[off]^=1
        assert nextpc+struct.unpack_from('<i',bad,off)[0]!=expected
    print('object body',actual.hex(), flush=True)
    print('comparison: complete 119-byte extent; 111 unmasked bytes equal; two verified relocation fields', flush=True)
    print('controls:',rejected,'nonrelocation byte mutations, truncation, 2 destination mutations rejected', flush=True)
    print(run('objdump','-dr','-Mintel','-j','.text.named_map_slice_eq',tmp/'a.o'), flush=True)
    test=tmp/'tests'
    run('rustc','--edition=2024','--test','-C','opt-level=3',P/'candidate.rs','-o',test)
    print(run(test,'--nocapture'), flush=True)
print('PASS; original type/source owner unresolved; no target code executed', flush=True)
