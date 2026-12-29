#!/usr/bin/env python3
"""Static node #115 connector extent/operand audit. No target execution."""
import hashlib, json, pathlib, struct, subprocess, sys
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P = pathlib.Path(__file__).resolve().parent
R = P.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(R / 'tools'))
from fde_extents import fde_extents
T = R / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENDS = {0x15aeae0:0x15af9cc, 0x16f6f90:0x16f7eb6, 0x17457f0:0x17480df, 0x2b11c60:0x2b12b4c}
def digest(b): return hashlib.sha256(b).hexdigest()
data = T.read_bytes()
assert digest(data) == SHA, 'wrong target'
with T.open('rb') as f:
    elf = ELFFile(f)
    secs = [dict(s.header) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
def read(va, size):
    for s in secs:
        if s['sh_addr'] <= va and va + size <= s['sh_addr'] + s['sh_size']:
            off = s['sh_offset'] + va - s['sh_addr']
            return data[off:off+size]
    raise ValueError(hex(va))
_, fdes, _ = fde_extents(data)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
bodies, decoded, rows, evidence = {}, {}, [], []
for start, end in ENDS.items():
    fs = [f for f in fdes if f['start'] == start]
    assert len(fs) == 1 and fs[0]['end'] == end
    body = read(start, end-start); ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    bodies[start], decoded[start] = body, ins
    refs, calls = [], []
    for i in ins:
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                dest = i.address+i.size+o.mem.disp
                refs.append({'site':hex(i.address),'offset':i.address-start,'target':hex(dest),'instruction':i.mnemonic+' '+i.op_str})
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            calls.append({'site':hex(i.address),'target':hex(i.operands[0].imm)})
    anchor = [r for r in refs if r['target'] == '0x44e4d0']
    assert len(anchor) == 1
    a = int(anchor[0]['site'],16)
    # Preserve complete instructions around the override, plus direct connector calls.
    evidence.append('\nFDE '+hex(start)+'..'+hex(end))
    for i in ins:
        if a-90 <= i.address <= a+90 or (i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm in ENDS):
            evidence.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    rows.append({'start':hex(start),'end':hex(end),'length':len(body),'sha256':digest(body),'fde':hex(fs[0]['fde']),'instruction_count':len(ins),'override_format_xref':anchor[0],'direct_calls':calls,'rip_reference_count':len(refs)})
# Same-length target-to-target comparison only. These are NOT source comparisons.
a,b = 0x15aeae0,0x2b11c60
assert len(bodies[a]) == len(bodies[b])
x,y = bytearray(bodies[a]),bytearray(bodies[b]); masks=[]; mismatched_targets=[]
assert [(i.address-a,i.size) for i in decoded[a]] == [(i.address-b,i.size) for i in decoded[b]]
for i,j in zip(decoded[a],decoded[b]):
    ri=[o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
    rj=[o for o in j.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
    kind=None
    if ri and rj:
        off,size=i.disp_offset,i.disp_size
        left,right=i.address+i.size+ri[0].mem.disp,j.address+j.size+rj[0].mem.disp
        kind='rip displacement'
    elif i.mnemonic=='call' and j.mnemonic=='call' and i.operands[0].type==j.operands[0].type==X86_OP_IMM:
        off,size=i.imm_offset,i.imm_size; left,right=i.operands[0].imm,j.operands[0].imm; kind='direct call displacement'
    if kind:
        assert (off,size) == ((j.disp_offset,j.disp_size) if ri and rj else (j.imm_offset,j.imm_size))
        pos=i.address-a+off
        masks.append({'offset':pos,'size':size,'kind':kind,'left_target':hex(left),'right_target':hex(right)})
        if left!=right: mismatched_targets.append(masks[-1])
        x[pos:pos+size]=bytes(size); y[pos:pos+size]=bytes(size)
raw_equal=sum(u==v for u,v in zip(bodies[a],bodies[b]))
normalized_equal=sum(u==v for u,v in zip(x,y))
assert x == y, 'target twin normalized mismatch'
# Controls: opcode corruption must remain visible; masked retargeting must fail target agreement.
mut=bytearray(y); mut[0]^=1
assert mut != x
assert any(m['left_target'] != m['right_target'] for m in masks)
common = next(m for m in masks if m['left_target']==m['right_target'] and m['kind']=='rip displacement')
pos,size=common['offset'],common['size']
retargeted=bytearray(bodies[b]); retargeted[pos]^=1
original_i=next(i for i in decoded[b] if i.address-b+i.disp_offset==pos)
changed_i=next(md.disasm(bytes(retargeted[original_i.address-b:original_i.address-b+original_i.size]), original_i.address))
assert changed_i.disp != original_i.disp
for m in masks: retargeted[m['offset']:m['offset']+m['size']]=bytes(m['size'])
assert retargeted==y, 'masked comparison should hide operand corruption'
# Three formatter adapters reached by override formatting: compare code and terminal GOT slot.
helpers=[]
for va in (0x1598e40,0x17457d0,0x2a5e310):
    fs=[f for f in fdes if f['start']==va]
    assert len(fs)==1 and fs[0]['end']==va+20
    h=read(va,20); hi=list(md.disasm(h,va)); tail=hi[-1]
    assert tail.mnemonic=='jmp' and tail.operands[0].mem.base==X86_REG_RIP
    slot=tail.address+tail.size+tail.operands[0].mem.disp
    assert slot==0x64df720
    helpers.append({'start':hex(va),'length':20,'bytes':h.hex(),'terminal_slot':hex(slot),'slot_contents':read(slot,8).hex(),'prefix_sha256':digest(h[:16])})
assert len({h['prefix_sha256'] for h in helpers})==1

metrics={'target_sha256':SHA,'coordinate_system':'ELF virtual addresses','tools':{'python':sys.version.split()[0],'capstone':capstone.__version__,'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]},'extents':rows,'target_twin_comparison':{'left':hex(a),'right':hex(b),'length':len(x),'raw_equal_bytes':raw_equal,'normalized_equal_bytes':normalized_equal,'normalized_sha256_left':digest(x),'normalized_sha256_right':digest(y),'masks':masks,'different_referents':mismatched_targets,'unmasked_mismatch_offsets':[k for k,(u,v) in enumerate(zip(x,y)) if u!=v]},'formatter_adapters':helpers,'controls':{'opcode_mutation_detected':True,'different_referents_retained':True,'masked_retargeting_hidden_by_bytes_but_detected_by_operand_audit':True},'source_compiled_comparison':'blocked: hyper 0.14.16 source/archive absent within assigned repository; external caches/downloads not accessed'}
outputs={'measurements.json':json.dumps(metrics,indent=2)+'\n','anchors.txt':'\n'.join(evidence)+'\n'}
if '--record' in sys.argv:
    for name,text in outputs.items(): (P/name).write_text(text, encoding="utf-8")
else:
    for name,text in outputs.items(): assert (P/name).read_text(encoding="utf-8")==text, name+' differs'
print(json.dumps({'extents':[(r['start'],r['length']) for r in rows],'twin_raw_equal':raw_equal,'twin_normalized_equal':normalized_equal,'denominator':len(x),'different_referents':len(mismatched_targets),'controls':'pass'}))
