#!/usr/bin/env python3
"""Static instruction/LSDA interpretation; only independently compiled Rust executes."""
import hashlib, itertools, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
ROOT=Path.cwd(); HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from re010_tagged_content_visitor_115 import Image, fde_of
from fde_extents import eh_frame_records
START,END=0x2ca4090,0x2ca427d
image=Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
fde=fde_of(image.data,START)
assert fde['end']==END
sites=image.call_sites(fde['lsda'],START)
raw=image.read(START,END-START)
assert image.read(0x2c870bb,5)==bytes.fromhex('e8d0cf0100')
_,frames=eh_frame_records(image.data)
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); cs.detail=True
ops={x.address:x for x in cs.disasm(raw,START)}
assert sum(x.size for x in ops.values())==len(raw)
ROLES={0x2caaf60:'C',0x2ca5820:'S',0x2c92940:'H',0x2c91ef0:'B',0x2c9d280:'X',
       0x2ca0790:'T',image.relative[0x64dfdc8]:'D',image.relative[0x64dfdb8]:'A',
       image.relative[0x64df4a0]:'F',image.relative[0x64df4c0]:'!',0x63f0a50:'R'}
assert image.plt_symbol(0x63f0a50)=='_Unwind_Resume'
BASE,REF=0x100000000,0x200000000
MASK=(1<<64)-1
coverage=set(); edges=set()
def interpret(case, instructions=ops, table_sites=sites):
    tag,suspended,nested,driver,refs,capacity,fault=case
    memory={}; regs={'rdi':BASE,'rsp':0x300000000,'rip':START}
    def put(a,v,n):
        for k in range(n): memory[a+k]=(v>>(8*k))&255
    def get(a,n):
        if a in image.relative and n==8: return image.relative[a]
        if a < BASE: return int.from_bytes(image.read(a,n),'little')
        return sum(memory.get(a+k,0)<<(k*8) for k in range(n))
    put(BASE+0x17e,tag,1);put(BASE+0x17c,171,1);put(BASE+0x201,205,1);put(REF,refs,8)
    if tag==4:
        put(BASE+0x4d8,suspended,1);put(BASE+0x198,capacity,8);put(BASE+0x1a0,0x12345678,8)
    elif tag==5:
        put(BASE+0x401,suspended,1);put(BASE+0x200,nested,1)
        put(BASE+0x218,capacity,8);put(BASE+0x220,0x12345678,8)
    elif tag==6:
        put(BASE+0x218,suspended,1);put(BASE+0x210,nested,1)
        put(BASE+0x1a0,driver,1);put(BASE+0x1a8,REF,8)
    def reg(name):
        return {'eax':'rax','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)
    def addr(o,ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def value(o,ins):
        if o.type==X86_OP_IMM:return o.imm & ((1<<(8*o.size))-1)
        if o.type==X86_OP_REG:return regs.get(reg(ins.reg_name(o.reg)),0)&((1<<(8*o.size))-1)
        return get(addr(o,ins),o.size)
    def write(o,v,ins):
        v &= (1<<(o.size*8))-1
        if o.type==X86_OP_REG:regs[reg(ins.reg_name(o.reg))]=v
        else:put(addr(o,ins),v,o.size)
    pc=START; trace=''; z=False; carry=False; outcome=0
    for _ in range(150):
        ins=instructions[pc]; coverage.add(pc); regs['rip']=pc+ins.size; nxt=pc+ins.size
        a=ins.operands; op=ins.mnemonic
        if op in ('push','pop'): pass # saved registers are irrelevant after final return
        elif op in ('mov','movzx','movsxd'):
            v=value(a[1],ins)
            if op=='movsxd' and v&(1<<31):v-=1<<32
            write(a[0],v,ins)
        elif op=='lea':write(a[0],addr(a[1],ins),ins)
        elif op in ('add','xor','lock dec'):
            x=value(a[0],ins); y=1 if op=='lock dec' else value(a[1],ins)
            v=x-y if op=='lock dec' else x+y if op=='add' else x^y
            write(a[0],v,ins); z=(v&((1<<(a[0].size*8))-1))==0
        elif op in ('cmp','test'):
            x,y=value(a[0],ins),value(a[1],ins)
            z=(x==y) if op=='cmp' else (x&y)==0; carry=x<y
        elif op in ('je','jne','ja'):
            take=z if op=='je' else not z if op=='jne' else not carry and not z
            if take:nxt=value(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=value(a[0],ins)
            if op=='jmp' and START<=dest<END:nxt=dest
            else:
                role=ROLES[dest]
                if role=='R':outcome=regs['rdi'];break
                if role=='!':outcome=999;break
                trace+=role
                if role=='F':assert (regs['rdi'],regs['rsi'],regs['rdx'])==(0x12345678,capacity,0)
                if fault & (1<<(ord(role)%32)):
                    landing=[r[2] for r in table_sites if r[0]<=pc<r[1]]
                    if not landing or landing==[0]:outcome=ord(role);break
                    nxt,=landing;regs['rax']=ord(role)
                elif op=='jmp':break
        elif op=='ret':break
        else:raise AssertionError((hex(pc),op))
        pc=nxt
    else:raise AssertionError('unterminated')
    return f'{trace or "-"} {get(REF,8)} {get(BASE+0x17c,1)} {get(BASE+0x201,1)} {outcome}'

def cases():
    # All byte discriminants; inactive union contents, zero/nonzero capacity,
    # reference decrement boundaries and first/second unwind combinations.
    for tag in range(256):
        yield (tag,3,3,0,1,1,0)
    faults=[0]+[1<<(ord(c)%32) for c in 'CSHBXADT']
    faults += [(1<<(ord(c)%32))|(1<<(ord(d)%32)) for c,d in [('S','X'),('H','X'),('B','X'),('A','T'),('D','T')]]
    for tag,s,n,d,r,c,f in itertools.product([3,4,5,6],[0,2,3,4,255],[0,3,5,255],[0,1,255],[0,1,2,MASK],[0,1,4096],faults):
        yield(tag,s,n,d,r,c,f)

all_cases=list(cases()); expected=[interpret(c) for c in all_cases]
work=ROOT/'work/re012-worker12/cancel';work.mkdir(parents=True,exist_ok=True)
inputs=''.join(' '.join(map(str,c))+'\n' for c in all_cases)
results=[]
for opt in ['0','3']:
    exe=work/('probe'+opt)
    command=['rustc','--edition=2021','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(exe)]
    subprocess.run(command,check=True)
    output=subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
    assert len(output)==len(expected)
    for i,(a,b) in enumerate(zip(output,expected)):
        assert a==b,(all_cases[i],a,b)
    results.append({'opt_level':opt,'cases':len(output),'trace_sha256':hashlib.sha256(('\n'.join(output)+'\n').encode()).hexdigest()})
baseline_coverage=len(coverage); baseline_edges=len(edges)
assert baseline_coverage==len(ops)
# Semantic corruption controls bypass the artifact digest deliberately.
mutations=[]
for address in [0x2ca409e,0x2ca40d0,0x2ca40e4,0x2ca40ed,0x2ca4107,0x2ca4114,0x2ca414d,0x2ca41b9,0x2ca41a6]:
    changed=bytearray(ops[address].bytes);changed[-1]^=1
    decoded=list(cs.disasm(changed,address)); assert len(decoded)==1
    mutant={**ops,address:decoded[0]}
    witness=next((i for i,c in enumerate(all_cases) if interpret(c,mutant)!=expected[i]),None)
    assert witness is not None,hex(address)
    mutations.append({'site':hex(address),'witness':all_cases[witness]})
mutant_sites=[(a,b,0 if p==0x2ca420d else p,k) for a,b,p,k in sites]
assert any(interpret(c,table_sites=mutant_sites)!=e for c,e in zip(all_cases,expected))
# Raw comparison of the independently compiled projection is explicitly not claimed.
record={'target_sha256':hashlib.sha256(image.data).hexdigest(),'fde':fde,
 'body_sha256':hashlib.sha256(raw).hexdigest(),'jump_table':image.table(0x60b9c0,4),
 'lsda_call_sites':sites,'helpers':{hex(k):v for k,v in ROLES.items()},
 'checks':results,'instruction_mutations':mutations,'lsda_mutations_rejected':1,
 'source_sha256':hashlib.sha256((ROOT/'src/node115-peer-queue/cancel.rs').read_bytes()).hexdigest(),
 'tools':{'rustc':subprocess.check_output(['rustc','-V'],text=True).strip(),'capstone':capstone.__version__},
 'covered_instructions':baseline_coverage,'total_instructions':len(ops),'conditional_edges':baseline_edges,
 'caller':{'site':hex(0x2c870bb),'bytes':image.read(0x2c870bb,5).hex()},
 'helper_fdes':[{**f,'sha256':hashlib.sha256(image.read(f['start'],f['end']-f['start'])).hexdigest()} for f in frames if f['start'] in ROLES],
 'probe_sha256':hashlib.sha256((HERE/'probe.rs').read_bytes()).hexdigest()}
(work/'results.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
(work/'instructions.txt').write_text('\n'.join(f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}' for x in ops.values())+'\n', encoding="utf-8")
print(json.dumps(record,indent=2))

for name in ('results.json','instructions.txt'):
    if (HERE/name).exists():
        assert (HERE/name).read_bytes()==(work/name).read_bytes(), name+' differs from retained evidence'
