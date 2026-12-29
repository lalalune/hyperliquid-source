#!/usr/bin/env python3
"""Static #115 instruction/LSDA interpretation versus independently authored Rust."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from re010_tagged_content_visitor_115 import Image, fde_of
START, END = 0x5a55220, 0x5a5531e
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK = (1 << 64) - 1
image = Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
assert hashlib.sha256(image.data).hexdigest() == DIGEST
fde = fde_of(image.data, START)
assert fde['end'] == END
sites = image.call_sites(fde['lsda'], START)
raw = image.read(START, END - START)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ops = {i.address: i for i in cs.disasm(raw, START)}
assert sum(i.size for i in ops.values()) == END - START
roles = {0x5b1e430:'B', 0x5b1f0d0:'E', 0x635de30:'F', 0x1680cab:'!', 0x63f0a50:'R'}
assert image.relative[0x64df4a0] == 0x635de30
assert image.relative[0x64df4c0] == 0x1680cab
assert image.plt_symbol(0x63f0a50) == '_Unwind_Resume'
caller = 0x5a3b560
caller_fde = fde_of(image.data, caller)
assert caller_fde['end'] == caller + 313
call = image.read(caller + 0xd6, 5)
assert call[0] == 0xe8
assert caller + 0xdb + int.from_bytes(call[1:], 'little', signed=True) == START
coverage, edges = set(), set()

def interpret(case, instructions=ops, lsda=sites):
    capacity, base, fault, second, *chunks = case
    memory = {}
    regs = {'rdi': 0x100000000, 'rsp': 0x300000000}
    def put(address, value, size):
        for n in range(size): memory[(address+n)&MASK] = (value >> (n*8)) & 255
    def get(address, size):
        if address in image.relative and size == 8: return image.relative[address]
        # Unexpected accesses fail instead of silently furnishing zero storage.
        return sum(memory[(address+n)&MASK] << (n*8) for n in range(size))
    for offset, value in [(0,capacity),(8,base),(16,len(chunks))]: put(regs['rdi']+offset,value,8)
    for index, value in enumerate(chunks):
        put((base+296*index+168)&MASK,value,8)
        put((base+296*index+176)&MASK,0x200000000+4096*index,8)
    def reg(name): return {'eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)
    def address(o, ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def val(o, ins):
        mask=(1<<(8*o.size))-1
        if o.type == X86_OP_IMM: return o.imm&mask
        if o.type == X86_OP_REG: return regs.get(reg(ins.reg_name(o.reg)),0)&mask
        return get(address(o,ins),o.size)
    def write(o,v,ins):
        v &= (1<<(8*o.size))-1
        if o.type == X86_OP_REG: regs[reg(ins.reg_name(o.reg))]=v
        else: put(address(o,ins),v,o.size)
    pc=START; trace=[]; z=sign=False; outcome=0
    for _ in range(2000):
        ins=instructions[pc]; coverage.add(pc); regs['rip']=pc+ins.size; nxt=pc+ins.size
        a=ins.operands; op=ins.mnemonic
        if op in ('push','pop','nop'): pass
        elif op in ('mov','movabs'): write(a[0],val(a[1],ins),ins)
        elif op=='lea': write(a[0],address(a[1],ins),ins)
        elif op in ('add','xor','inc','dec','shl','imul'):
            x=val(a[0],ins)
            if op=='add': v=x+val(a[1],ins)
            elif op=='xor': v=x^val(a[1],ins)
            elif op=='inc': v=x+1
            elif op=='dec': v=x-1
            elif op=='shl': v=x<<val(a[1],ins)
            else: v=val(a[1],ins)*val(a[2],ins)
            write(a[0],v,ins); z=(v&((1<<(8*a[0].size))-1))==0; sign=bool(v&(1<<(8*a[0].size-1)))
        elif op in ('test','cmp'):
            x,y=val(a[0],ins),val(a[1],ins)
            v=x&y if op=='test' else x-y
            z=(v&((1<<(8*a[0].size))-1))==0; sign=bool(v&(1<<(8*a[0].size-1)))
        elif op in ('je','jne','js','jns'):
            take={'je':z,'jne':not z,'js':sign,'jns':not sign}[op]
            if take: nxt=val(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=val(a[0],ins)
            if op=='jmp' and START<=dest<END: nxt=dest
            else:
                role=roles[dest]
                if role=='R': outcome=regs['rdi']; break
                if role=='!': outcome=999; break
                pointer=regs['rdi']; token=None
                if role=='F':
                    assert regs['rdx']==0
                    trace.append(f'F:{pointer}:{regs["rsi"]}')
                else:
                    trace.append(f'{role}:{pointer}')
                    index=((pointer-base)&MASK)//296
                    assert (pointer-base)&MASK == index*296 and index<len(chunks)
                    if role=='B' and index==fault: token=100+index
                    if role=='E' and index==second: token=200+index
                for register in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11'):
                    regs[register]=0xdead000000000000
                if token is not None:
                    pads=[r[2] for r in lsda if r[0]<=pc<r[1]]
                    if not pads or pads==[0]: outcome=token; break
                    nxt,=pads; regs['rax']=token
                elif op=='jmp': break
        elif op=='ret': break
        else: raise AssertionError((hex(pc),op))
        pc=nxt
    else: raise AssertionError('unterminated')
    return f'{",".join(trace) or "-"} {outcome}'

def cases():
    caps=[0,1,4,(1<<63)-1,1<<63,(1<<63)+1,MASK]
    chunks=[0,1,7,(1<<59)-1,1<<59,(1<<63)-1,1<<63,(1<<63)+1,MASK]
    for n in range(5):
        patterns=[tuple([x]*n) for x in chunks]
        if n: patterns += [tuple(chunks[(i+j)%len(chunks)] for j in range(n)) for i in range(len(chunks))]
        for cap,base,pattern in itertools.product(caps,[0x400000000,MASK-511],patterns):
            for fault,second in itertools.product(range(n+1),repeat=2):
                yield (cap,base,fault,second,*pattern)

all_cases=list(cases())
expected=[interpret(c) for c in all_cases]
# Padding is unreachable but decoded and retained; every executable instruction
# and both sides of every conditional branch must be exercised.
unvisited=[hex(a) for a,i in ops.items() if a not in coverage and i.mnemonic!='nop']
assert not unvisited,unvisited
for a,i in ops.items():
    if i.mnemonic in ('je','jne','js'):
        assert (a,a+i.size) in edges and (a,i.operands[0].imm) in edges,hex(a)
inputs=''.join(' '.join(map(str,c))+'\n' for c in all_cases)
checks=[]
work=ROOT/'work/re012-round8'; work.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(prefix='writer-pending-',dir=work) as tmp:
    for opt in ('0','3'):
        exe=Path(tmp)/('probe'+opt)
        command=['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(exe)]
        subprocess.run(command,check=True)
        output=subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
        assert len(output)==len(expected)
        for c,x,y in zip(all_cases,output,expected): assert x==y,(c,x,y)
        checks.append(dict(opt_level=opt,cases=len(output),trace_sha256=hashlib.sha256(('\n'.join(output)+'\n').encode()).hexdigest()))
mutations=[]
# Sign gate, inner sentinel, optional allocation zero gate, element stride,
# chunk scaling and both outer-allocation sizes.
for pc,byte in [(START+0x11,1),(START+0x17,2),(START+0x67,0),
                (START+0x40,3),(START+0x70,3),(START+0x88,3),(START+0xde,3),(START+0xc5,3)]:
    original=ops[pc]
    altered=bytearray(original.bytes); altered[byte]^=1
    decoded=list(cs.disasm(altered,pc)); assert len(decoded)==1
    changed={**ops,pc:decoded[0]}
    witness=None
    for c,e in zip(all_cases,expected):
        try: actual=interpret(c,changed)
        except (AssertionError,KeyError): actual='invalid access/control'
        if actual!=e: witness=c; break
    assert witness is not None,hex(pc)
    mutations.append(dict(site=hex(pc),original=original.bytes.hex(),mutant=altered.hex(),witness=witness))
# Remove normal-loop cleanup continuation: loses the remaining-entry release.
changed_sites=[(a,b,0,action) if a<=START+0x4a<b else (a,b,lp,action) for a,b,lp,action in sites]
witness=next((c for c,e in zip(all_cases,expected) if interpret(c,lsda=changed_sites)!=e),None)
assert witness is not None
mutations.append(dict(lsda='remove Branch unwind landing',witness=witness))
changed_sites=[(a,b,0,action) if a<=START+0xcf<b else (a,b,lp,action) for a,b,lp,action in sites]
witness=next((c for c,e in zip(all_cases,expected) if interpret(c,lsda=changed_sites)!=e),None)
assert witness is not None
mutations.append(dict(lsda='remove Entry double-unwind termination',witness=witness))
prefix=image.read(fde['lsda'],3)
assert prefix[:2]==b'\xff\x9b' and prefix[2]<128
lsda_raw=image.read(fde['lsda'],3+prefix[2])
def helper_record(address,role):
    frame=fde_of(image.data,address)
    return dict(role=role,fde=frame,body_sha256=hashlib.sha256(image.read(address,frame['end']-address)).hexdigest())
records=dict(implementation_sha256=hashlib.sha256((ROOT/'src/node-runtime/src/writer_pending.rs').read_bytes()).hexdigest(),target_sha256=DIGEST,start=START,end=END,body_sha256=hashlib.sha256(raw).hexdigest(),
             fde=fde,lsda=sites,lsda_hex=lsda_raw.hex(),caller=dict(fde=caller_fde,site=caller+0xd6,bytes=call.hex()),
             got={hex(a):hex(image.relative[a]) for a in [0x64df4a0,0x64df4c0]},
             callees={hex(a):helper_record(a,r) for a,r in roles.items() if r not in ('R','!')},
             decoded_instructions=len(ops),covered_executable_instructions=len([a for a,i in ops.items() if i.mnemonic!='nop']),
             conditional_edges=len({(a,b) for a,b in edges if a in ops and ops[a].mnemonic in ('je','jne','js')}),
             checks=checks,mutations=mutations,tools=dict(rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),capstone=capstone.__version__))
# Normal replay verifies committed observations; development capture writes only
# ignored work output, never rewrites tracked evidence.
text=json.dumps(records,indent=2)+'\n'
(work/'results.json').write_text(text, encoding="utf-8")
disasm='\n'.join(f'{i.address:#x} {i.bytes.hex():<30} {i.mnemonic} {i.op_str}'.rstrip() for i in ops.values())+'\n'
(work/'instructions.txt').write_text(disasm, encoding="utf-8")
if (HERE/'results.json').exists(): assert json.loads((HERE/'results.json').read_text(encoding="utf-8"))==json.loads(text)
if (HERE/'instructions.txt').exists(): assert (HERE/'instructions.txt').read_text(encoding="utf-8")==disasm
print(json.dumps(dict(cases_per_profile=len(all_cases),checks=checks,negative_controls=len(mutations),executable_instructions=records['covered_executable_instructions']),indent=2))
