#!/usr/bin/env python3
"""Offline static instruction/LSDA interpretation versus authored Rust only."""
import hashlib, io, itertools, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM
from elftools.elf.elffile import ELFFile
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
assert sys.argv[1:] in ([], ['--record'])
record_mode = bool(sys.argv[1:])
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from re010_tagged_content_visitor_115 import Image, fde_of
START, END = 0x2caaf60, 0x2cab071
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
fde = fde_of(image.data, START)
assert fde['end'] == END
sites = image.call_sites(fde['lsda'], START)
raw = image.read(START, END-START)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); cs.detail = True
ops = {x.address:x for x in cs.disasm(raw, START)}
assert sum(x.size for x in ops.values()) == len(raw)
# The parent adjusts its object by 0x188 before tail-calling this helper.
assert image.read(0x2ca40ba,7).hex() == '4881c388010000'
assert image.read(0x2ca40cb,5).hex() == 'e9906e0000'
assert image.plt_symbol(0x63f0a50) == '_Unwind_Resume'
elf=ELFFile(io.BytesIO(image.data)); rel=elf.get_section_by_name('.rela.dyn')
syms=elf.get_section(rel['sh_link'])
close_reloc=[r for r in rel.iter_relocations() if r['r_offset']==0x64dfe78]
assert len(close_reloc)==1
r=close_reloc[0]
assert r['r_info_type']==6 and syms.get_symbol(r['r_info_sym']).name=='close'
ROLES={0x2c96c90:'E',0x26ead80:'D',0x2c9f690:'R',
       image.relative[0x64df4c0]:'!',0x63f0a50:'U',0x64dfe78:'C'}
BASE, MASK = 0x100000000, (1<<64)-1
coverage, edges = set(), set()
def interpret(case, instructions=ops, table_sites=sites):
    suspended,stage,socket_stage,kind,saved,raw_fd,fd,fault,replacement = case
    memory={}; regs={'rdi':BASE,'rsp':0x300000000}
    def put(a,v,n):
        for k in range(n): memory[a+k]=(v>>(8*k))&255
    def get(a,n):
        if a in image.relative and n==8: return image.relative[a]
        if a==0x64dfe78 and n==8: return a  # symbolic imported close
        assert all(a+k in memory for k in range(n)),hex(a)
        return sum(memory[a+k]<<(8*k) for k in range(n))
    for offset,v in [(0xe8,suspended),(0x60,stage),(0xc0,socket_stage),(0xbc,kind),(0x61,171),(0x62,205)]:put(BASE+offset,v,1)
    put(BASE+0x68,saved,8);put(BASE+0xb8,raw_fd,4);put(BASE+0xa8,fd,4)
    def reg(name):return {'eax':'rax','edi':'rdi'}.get(name,name)
    def addr(o,ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def val(o,ins):
        if o.type==X86_OP_IMM:return o.imm&((1<<(8*o.size))-1)
        if o.type==X86_OP_REG:return regs[reg(ins.reg_name(o.reg))]&((1<<(8*o.size))-1)
        return get(addr(o,ins),o.size)
    def write(o,v,ins):
        v&=(1<<(8*o.size))-1
        if o.type==X86_OP_REG:regs[reg(ins.reg_name(o.reg))]=v
        else:put(addr(o,ins),v,o.size)
    pc=START;trace='';z=False;outcome=0
    for _ in range(100):
        ins=instructions[pc];coverage.add(pc);regs['rip']=pc+ins.size;nxt=pc+ins.size
        a=ins.operands;op=ins.mnemonic
        if op in ('push','pop'):pass
        elif op in ('mov','movzx'):write(a[0],val(a[1],ins),ins)
        elif op=='lea':write(a[0],addr(a[1],ins),ins)
        elif op in ('cmp','test'):
            x,y=val(a[0],ins),val(a[1],ins)
            z=((x-y if op=='cmp' else x&y)&((1<<(8*a[0].size))-1))==0
        elif op in ('je','jne'):
            if z==(op=='je'):nxt=val(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=val(a[0],ins)
            if op=='jmp':
                assert START<=dest<END;nxt=dest
            else:
                role=ROLES[dest]
                if role=='U':outcome=regs['rdi'];break
                if role=='!':outcome=999;break
                if role=='C':
                    assert regs['rdi']<=0xffffffff
                    trace+=f'C{regs["rdi"]},'
                else:
                    if role=='D':
                        assert regs['rdi']==BASE+0x90
                        if replacement<=0xffffffff:put(BASE+0xa8,replacement,4)
                    elif role=='R':assert regs['rdi']==BASE+0x90
                    elif role=='E':
                        assert regs['rdi'] in (BASE+0x68,BASE+0x70)
                        if regs['rdi']==BASE+0x70:role='P'
                    trace+=role
                    if fault&(1<<(ord(role)%32)):
                        landing=[row[2] for row in table_sites if row[0]<=pc<row[1]]
                        if not landing or landing==[0]:outcome=ord(role);break
                        nxt,=landing;regs['rax']=ord(role)
        elif op=='ret':break
        else:raise AssertionError((hex(pc),op))
        pc=nxt
    else:raise AssertionError('unterminated')
    return f'{trace or "-"} {get(BASE+0xa8,4)} {get(BASE+0x61,1)} {get(BASE+0x62,1)} {outcome}'

def cases():
    baseline=[3,4,3,3,1,17,23,0,1<<32]
    for field in range(4):
        for v in range(256):
            c=baseline.copy();c[field]=v;yield tuple(c)
    faults=[sum(1<<(ord(c)%32) for c,b in zip('DREP',bits) if b) for bits in itertools.product([0,1],repeat=4)]
    # Raw descriptors are u32 bit patterns; no OS calls occur. Noncanonical
    # union discriminants/upper bits are branch controls, not live objects.
    yield from itertools.product([2,3],[2,3,4],[2,3],[0,1,3],
        [0,1,3,0x10000,0x10003,MASK],[0,0xffffffff],
        [0,1,0x7fffffff,0x80000000,0xffffffff],faults,[1<<32,0xffffffff,42])

all_cases=list(cases()); expected=[interpret(c) for c in all_cases]
covered=len(coverage);edge_count=len(edges)
assert covered==len(ops),(covered,len(ops),[hex(x) for x in ops.keys()-coverage])
work=ROOT/'work/re012-worker12/connect-cancel';work.mkdir(parents=True,exist_ok=True)
inputs=''.join(' '.join(map(str,c))+'\n' for c in all_cases)
checks=[]
for opt in ['0','3']:
    exe=work/('probe'+opt)
    subprocess.run(['rustc','--edition=2021','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(exe)],check=True)
    output=subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
    assert len(output)==len(expected)
    for c,a,b in zip(all_cases,output,expected):assert a==b,(c,a,b)
    checks.append({'opt_level':opt,'cases':len(output),'trace_sha256':hashlib.sha256(('\n'.join(output)+'\n').encode()).hexdigest()})
mutations=[]
for address in [0x2caaf65,0x2caaf79,0x2caaf7e,0x2caaf83,0x2caaf95,0x2caafa5,0x2caafd1,0x2caafe4,0x2caaff4,0x2caaff8,0x2cab033,0x2cab037]:
    changed=bytearray(ops[address].bytes);changed[-1]^=1
    decoded=list(cs.disasm(changed,address));assert len(decoded)==1
    mutant={**ops,address:decoded[0]}
    witness=next((c for c,e in zip(all_cases,expected) if interpret(c,mutant)!=e),None)
    assert witness is not None,hex(address)
    mutations.append({'site':hex(address),'witness':witness})
# Width and live-descriptor-read controls, beyond changing branch immediates.
for address, byte_offset, value in [(0x2caaf83,0,0x48),
        (0x2caafcb,ops[0x2caafcb].disp_offset,0xb8),
        (0x2cab00a,ops[0x2cab00a].disp_offset,0xb8)]:
    changed=bytearray(ops[address].bytes);changed[byte_offset]=value
    decoded=list(cs.disasm(changed,address));assert len(decoded)==1
    mutant={**ops,address:decoded[0]}
    witness=next((c for c,e in zip(all_cases,expected) if interpret(c,mutant)!=e),None)
    assert witness is not None,hex(address)
    mutations.append({'site':hex(address),'witness':witness})
lsda_controls=[]
for pad in sorted({p for a,b,p,k in sites if p}):
    changed=[(a,b,0 if p==pad else p,k) for a,b,p,k in sites]
    witness=next((c for c,e in zip(all_cases,expected) if interpret(c,table_sites=changed)!=e),None)
    assert witness is not None,hex(pad)
    lsda_controls.append({'removed_landing_pad':hex(pad),'witness':witness})
# Authentication and extent controls do not run or modify the captured ELF.
bad=bytearray(image.data);bad[image.off(START)]^=1
try:Image(bytes(bad))
except ValueError:pass
else:raise AssertionError('corrupt ELF accepted')
assert sum(x.size for x in cs.disasm(raw[:-1],START))!=len(raw)
record={'target_sha256':DIGEST,'source_base':'15837a707dbc509b17204705ca7ae8df55d13240',
 'fde':fde,'body_sha256':hashlib.sha256(raw).hexdigest(),'lsda_call_sites':sites,
 'helper_targets':{hex(k):v for k,v in ROLES.items()},
 'helper_fdes':[{**f,'sha256':hashlib.sha256(image.read(f['start'],f['end']-f['start'])).hexdigest()} for f in [fde_of(image.data,a) for a in [0x2c96c90,0x26ead80,0x2c9f690]]],
 'relocations':{'close':{'slot':'0x64dfe78','type':6,'symbol':'close'},'terminate':{'slot':'0x64df4c0','type':8,'target':hex(image.relative[0x64df4c0])}},
 'caller':{'site':'0x2ca40cb','bytes':image.read(0x2ca40cb,5).hex(),'object_offset':'0x188'},
 'checks':checks,'covered_instructions':covered,'total_instructions':len(ops),'conditional_edges':edge_count,
 'instruction_mutations':mutations,'lsda_mutations':lsda_controls,
 'source_sha256':hashlib.sha256((ROOT/'src/node115-peer-queue/cancel_connect.rs').read_bytes()).hexdigest(),
 'probe_sha256':hashlib.sha256((HERE/'probe.rs').read_bytes()).hexdigest(),
 'tools':{'rustc':subprocess.check_output(['rustc','-V'],text=True).strip(),'capstone':capstone.__version__}}
for name,content in [('results.json',json.dumps(record,indent=2)+'\n'),('instructions.txt','\n'.join(f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in ops.values())+'\n')]:
    (work/name).write_text(content, encoding="utf-8")
    if record_mode: (HERE/name).write_text(content, encoding="utf-8")
    else: assert (HERE/name).read_text(encoding="utf-8")==content,name+' differs'
print(json.dumps({'checks':checks,'instructions':covered,'edges':edge_count,'instruction_controls':len(mutations),'lsda_controls':len(lsda_controls)},indent=2))
