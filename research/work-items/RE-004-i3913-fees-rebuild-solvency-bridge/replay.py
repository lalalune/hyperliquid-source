#!/usr/bin/env python3
"""Static straight-line transfer analysis. No captured or candidate execution."""
from pathlib import Path
import hashlib, io, json, struct, subprocess, sys
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
OUT = ROOT / 'work/worker28/solvency-bridge'
OUT.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
sha = lambda b: hashlib.sha256(b).hexdigest()
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha(blob) == SHA
elf = ELFFile(io.BytesIO(blob))
def read(va, n):
    for s in elf.iter_sections():
        a = s['sh_addr']
        if s['sh_type'] != 'SHT_NOBITS' and a <= va and va+n <= a+s['sh_size']:
            return s.data()[va-a:va-a+n]
    raise AssertionError(hex(va))
_, frames, _ = fde_extents(blob)
frames = {r['start']: r for r in frames}
def frame(va):
    r = frames[va].copy()
    for k in ['fde', 'cie']:
        a = r[k]
        r[k+'_raw'] = read(a, 4+int.from_bytes(read(a,4),'little')).hex()
    return r
start, end = 0x457cbf0, 0x457ccac
assert frames[start]['end'] == end
original = read(start, end-start)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True

def build(i):
    obj = OUT / f'build{i}.o'
    flags = ['--edition','2024','--crate-type','lib','--emit=obj','-C','opt-level=3',
             '-C','panic=abort','-C','relocation-model=static']
    subprocess.run(['rustc','+1.95.0',*flags,str(P/'bridge.rs'),'-o',str(obj)], check=True)
    e = ELFFile(io.BytesIO(obj.read_bytes()))
    sym = e.get_section_by_name('.symtab').get_symbol_by_name('fee_bridge')[0]
    sec = e.get_section(sym['st_shndx'])
    b = sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    rs = e.get_section_by_name('.rela'+sec.name)
    sy = e.get_section(rs['sh_link'])
    rel = [dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],
                symbol=sy.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
    return b, rel, flags
raw, rels, flags = build(1)
assert (raw, rels, flags) == build(2)
assert len(raw) == 180 and len(original) == 188
assert len(rels) == 1 and rels[0] == dict(offset=164,type=4,addend=-4,symbol='drive')
# Independent callee anchor: replay prior compiler proof, then locate that full
# bound body uniquely. Do not infer its location from this owner's call operand.
prior = ROOT/'research/work-items/RE-004-i3913-fees-rebuild-traversal-abi'
subprocess.run([sys.executable,str(prior/'check.py')],check=True,stdout=subprocess.PIPE)
driver = (ROOT/'work/worker28/traversal-abi/bound.bin').read_bytes()
text = elf.get_section_by_name('.text')
positions = []
pos = 0
while True:
    pos = text.data().find(driver, pos)
    if pos < 0: break
    positions.append(text['sh_addr']+pos)
    pos += 1
assert positions == [0x3ddba40]
destination = positions[0]
bound = bytearray(raw)
r = rels[0]
bound[r['offset']:r['offset']+4] = struct.pack('<i',destination+r['addend']-(start+r['offset']))
restored = bytearray(bound)
restored[r['offset']:r['offset']+4] = raw[r['offset']:r['offset']+4]
assert restored == raw

# Abstract bytes retain identity (including arbitrary NaNs), not numeric values.
# Pointers are opaque symbolic bytes. No concrete address space or executable
# memory is created. The only allowed instructions are this straight-line body.
def integer(n, size=8): return list((n % (1 << (8*size))).to_bytes(size,'little'))
def ptr(space, offset): return [('pointer',space,offset,i) for i in range(8)]
def address(v):
    assert len(v)==8 and all(isinstance(x,tuple) and x[0]=='pointer' for x in v)
    assert v == ptr(v[0][1],v[0][2])
    return v[0][1], v[0][2]

def transfer(body):
    ins = list(cs.disasm(body,start))
    assert sum(i.size for i in ins)==len(body) and ins[-1].mnemonic=='ret'
    assert sum(i.mnemonic=='call' for i in ins)==1
    regs = {r:[('entry',r,i) for i in range(8)] for r in ['rax','rbx','rcx','rdx','rdi','rsi','rbp','r8','r9','r10','r11','r12','r13','r14','r15']}
    entry = {k:list(v) for k,v in regs.items()}
    regs.update(rsp=ptr('stack',0),rdi=ptr('output',0),rsi=ptr('input',0))
    mem = {}; snapshot = None; saved = None; allocated = None
    def reg_name(i, op):
        name = i.reg_name(op.reg)
        return {'ecx':'rcx','eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)
    def loc(i, op):
        assert op.mem.index == 0 and op.mem.segment == 0
        space, off = address(regs[i.reg_name(op.mem.base)])
        return space,off+op.mem.disp
    def load(space, off, n):
        if space=='input':
            assert 48 <= off and off+n <= 96
            return [('input',j) for j in range(off,off+n)]
        assert space=='stack'
        return [mem.get(j,('uninitialized',j)) for j in range(off,off+n)]
    def value(i, op):
        if op.type==X86_OP_REG: return regs[reg_name(i,op)][:op.size]
        if op.type==X86_OP_IMM: return integer(op.imm,op.size)
        assert op.type==X86_OP_MEM
        return load(*loc(i,op),op.size)
    def write(i, op, v):
        assert len(v)==op.size
        if op.type==X86_OP_REG:
            regs[reg_name(i,op)] = v+[0]*4 if op.size==4 else list(v)
        else:
            assert op.type==X86_OP_MEM
            space,off=loc(i,op)
            assert space=='stack' and allocated <= off and off+len(v)<=0
            mem.update({off+j:x for j,x in enumerate(v)})
    for i in ins:
        ops=i.operands
        if i.mnemonic=='push':
            assert i.reg_name(ops[0].reg)=='rbx' and allocated is None
            regs['rsp']=ptr('stack',-8)
            mem.update({-8+j:x for j,x in enumerate(regs['rbx'])})
        elif i.mnemonic in ['sub','add']:
            assert i.reg_name(ops[0].reg)=='rsp' and ops[1].type==X86_OP_IMM
            space,off=address(regs['rsp'])
            off += ops[1].imm * (1 if i.mnemonic=='add' else -1)
            regs['rsp']=ptr(space,off)
            if i.mnemonic=='sub': allocated=off
        elif i.mnemonic in ['mov','movups','movaps']:
            if i.mnemonic=='movaps':
                for op in ops:
                    if op.type==X86_OP_MEM:
                        space,off=loc(i,op)
                        assert space=='stack' and (8+off)%16==0
            write(i,ops[0],value(i,ops[1]))
        elif i.mnemonic=='lea':
            write(i,ops[0],ptr(*loc(i,ops[1])))
        elif i.mnemonic=='call':
            assert ops[0].type==X86_OP_IMM and ops[0].imm==destination
            assert allocated==-184
            t=address(regs['rsi']); s=address(regs['rdx'])
            assert t==('stack',-168) and s==('stack',-56)
            fields={name:load('stack',t[1]+off,size) for name,off,size in [
                ('count',0,8),('scales_pointer',8,8),('inputs',16,8),
                ('scratch_pointer',24,8),('bound_pointer',32,8),
                ('left',40,8),('right',48,8),('direction',56,1),('owned_scales',64,48)]}
            snapshot=dict(arguments=[regs[k] for k in ['rdi','rsi','rdx','rcx']],
                          fields=fields,scales=load(*s,48),
                          bound=load(*address(fields['bound_pointer']),8),
                          scratch=load(*address(fields['scratch_pointer']),1),
                          padding=load('stack',t[1]+57,7),
                          initialized_stack_offsets=sorted(mem))
            saved={k:list(v) for k,v in regs.items() if k in ['rbx','rbp','r12','r13','r14','r15']}
            # Opaque normal-return ABI summary, not a helper implementation.
            for k in ['rax','rcx','rdx','rdi','rsi','r8','r9','r10','r11']:
                regs[k]=[('call_clobber',k,j) for j in range(8)]
        elif i.mnemonic=='pop':
            assert i.reg_name(ops[0].reg)=='rbx'
            space,off=address(regs['rsp']); assert (space,off)==('stack',-8)
            regs['rbx']=load(space,off,8);regs['rsp']=ptr('stack',0)
        elif i.mnemonic=='ret':
            assert regs['rsp']==ptr('stack',0) and regs['rax']==ptr('output',0)
            assert all(regs[k]==entry[k] for k in ['rbx','rbp','r12','r13','r14','r15'])
        else: raise AssertionError((hex(i.address),i.mnemonic))
    assert snapshot is not None and saved is not None
    return snapshot, ins

target, instructions = transfer(original)
candidate, compiled_instructions = transfer(bytes(bound))
assert target == candidate
f=target['fields']
assert f['count']==integer(6) and f['left']==integer(0) and f['right']==integer(-1)
assert f['direction']==[0] and target['bound']==integer(-1)
assert f['inputs']==ptr('input',0) and f['scratch_pointer']==ptr('stack',-177)
assert f['bound_pointer']==ptr('stack',-176) and f['scales_pointer']==ptr('stack',-56)
assert f['owned_scales']==target['scales']==[('input',i) for i in range(48,96)]
assert target['arguments'][0]==ptr('output',0) and target['arguments'][3]==integer(6)
assert all(x[0]=='uninitialized' for x in target['scratch']+target['padding'])
# Mutations operate on actual decoded operands, not expected-result fixtures.
controls=[]
for name, va, offset, replacement in [
    ('wrong_stack_extent',0x457cbf1,3,b'\xa0'),
    ('bound_not_max',0x457cbfb,5,b'\xfe'),
    ('owned_scale_wrong_source',0x457cc04,3,b'\x38'),
    ('second_scale_wrong_source',0x457cc27,3,b'\x38'),
    ('count_five',0x457cc4b,5,b'\x05'),
    ('scratch_aliases_bound',0x457cc5e,4,b'\x08'),
    ('left_one',0x457cc72,5,b'\x01'),
    ('right_not_max',0x457cc7b,5,b'\xfe'),
    ('reverse_direction',0x457cc84,4,b'\x01'),
    ('driver_length_five',0x457cc96,1,b'\x05'),
    ('wrong_callee',0x457cc9b,1,b'\xa8'),
    ('wrong_return_pointer',0x457cca0,2,b'\xf0'),
]:
    changed=bytearray(original); pos=va-start+offset
    changed[pos:pos+len(replacement)]=replacement
    assert changed!=original
    try: different=transfer(bytes(changed))[0]!=candidate
    except AssertionError: different=True
    assert different,name
    controls.append(name)
for changed in [original[:-1],original+b'\x90']:
    try: transfer(changed)
    except AssertionError: pass
    else: raise AssertionError('extent mutation accepted')
# Two semantically equivalent compiler schedules are the positive control.
# Reversed vector stores do not change the resulting call-state bytes.
assert len(instructions)==len(compiled_instructions)+1
site=0x36a5cb2
xref=read(site,5)
assert xref[0]==0xe8 and site+5+int.from_bytes(xref[1:],'little',signed=True)==start
record=dict(target_sha256=SHA,source_sha256=sha((P/'bridge.rs').read_bytes()),
    rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),
    tools=dict(capstone=capstone.__version__,objdump=subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]),
    build_flags=flags,two_builds_identical=True,range=[hex(start),hex(end)],fde=frame(start),
    compiler_length=len(raw),target_length=len(original),comparison='extent-mismatch',
    compiler_sha256=sha(raw),target_body_sha256=sha(original),bound_sha256=sha(bound),
    relocations=rels,independent_callee=dict(address=hex(destination),unique_full_body_matches=len(positions),
        sha256=sha(driver),fde=frame(destination),prior_packet=prior.name),
    caller=dict(site=hex(site),bytes=xref.hex(),destination=hex(start)),
    transfer=dict(target_instructions=len(instructions),compiler_instructions=len(compiled_instructions),
        call_states_equal=True,checked_scale_bytes=96,initialized_traversal_bytes=105,
        scratch_uninitialized=True,padding_uninitialized=True,return_pointer_preserved=True,
        callee_saved_preserved=True),controls=controls+['truncated_body','extended_body'],
    captured_execution=False,candidate_execution=False,helper_semantics_proven=False)
encoded=json.dumps(record,indent=2)+'\n'
if (P/'comparison.json').exists(): assert json.loads((P/'comparison.json').read_text(encoding="utf-8"))==record
(OUT/'comparison.json').write_text(encoded, encoding="utf-8")
(OUT/'call-state.json').write_text(json.dumps(target,indent=2)+'\n', encoding="utf-8")
(OUT/'observations.txt').write_text('\n'.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in instructions)+'\n', encoding="utf-8")
(OUT/'compiler.txt').write_text('\n'.join(f'{i.address-start:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in compiled_instructions)+'\n', encoding="utf-8")
(OUT/'compiler.bin').write_bytes(raw)
print(json.dumps(record['transfer']|dict(controls=len(record['controls']),lengths=[len(raw),len(original)])))
