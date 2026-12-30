#!/usr/bin/env python3
"""Interpret authenticated static instructions; execute only authored Rust."""
import hashlib, itertools, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG, X86_OP_IMM
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from re010_tagged_content_visitor_115 import Image, fde_of
START, END = 0x2ca5820, 0x2ca5958
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
assert hashlib.sha256(image.data).hexdigest() == DIGEST
fde = fde_of(image.data, START)
assert fde['end'] == END
sites = image.call_sites(fde['lsda'], START)
raw = image.read(START, END - START)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ops = {x.address: x for x in cs.disasm(raw, START)}
assert sum(x.size for x in ops.values()) == len(raw)
assert image.read(0x2ca4156, 7) == bytes.fromhex('488dbbb0010000')
assert image.read(0x2ca415d, 5) == bytes.fromhex('e8be160000')
ROLES = {image.relative[0x64dfdc8]: 'D', image.relative[0x64dfdb8]: 'A',
         image.relative[0x64df4a0]: 'F', image.relative[0x64df4c0]: '!',
         0x2ca0790: 'T', 0x63f0a50: 'R'}
assert image.plt_symbol(0x63f0a50) == '_Unwind_Resume'
BASE, REF, MASK = 0x100000000, 0x200000000, (1 << 64) - 1
coverage, edges = set(), set()
def interpret(case, instructions=ops, table_sites=sites):
    outer, middle, inner, timer, driver, refs, first, second, fault = case
    memory = {}; regs = {'rdi': BASE, 'rsp': 0x300000000}
    def put(a, v, n):
        for k in range(n): memory[a + k] = (v >> (8*k)) & 255
    def get(a, n):
        if a in image.relative and n == 8: return image.relative[a]
        return sum(memory.get(a+k, 0) << (8*k) for k in range(n))
    for offset, v in [(0x310, outer), (0x309, middle), (0x300, inner),
                      (0x2fa, timer), (0x168, driver), (0x2f9, 171)]: put(BASE+offset,v,1)
    for offset, v in [(0x170,REF),(0x80,first),(0x88,0x11111111),
                      (0x68,second),(0x70,0x22222222)]: put(BASE+offset,v,8)
    put(REF, refs, 8)
    def reg(name): return {'eax':'rax','edx':'rdx','esi':'rsi','edi':'rdi'}.get(name,name)
    def addr(o, ins):
        m=o.mem
        return (regs.get(reg(ins.reg_name(m.base)),0)+regs.get(reg(ins.reg_name(m.index)),0)*m.scale+m.disp)&MASK
    def val(o, ins):
        if o.type == X86_OP_IMM: return o.imm & ((1 << (8*o.size))-1)
        if o.type == X86_OP_REG: return regs.get(reg(ins.reg_name(o.reg)),0)&((1 << (8*o.size))-1)
        return get(addr(o,ins),o.size)
    def write(o,v,ins):
        v &= (1 << (8*o.size))-1
        if o.type == X86_OP_REG: regs[reg(ins.reg_name(o.reg))]=v
        else: put(addr(o,ins),v,o.size)
    pc=START; trace=''; z=carry=overflow=sign=False; outcome=0
    for _ in range(100):
        ins=instructions[pc]; coverage.add(pc); regs['rip']=pc+ins.size; nxt=pc+ins.size
        a=ins.operands; op=ins.mnemonic
        if op in ('push','pop'): pass
        elif op=='mov': write(a[0],val(a[1],ins),ins)
        elif op=='lea': write(a[0],addr(a[1],ins),ins)
        elif op in ('add','xor','lock dec','neg'):
            x=val(a[0],ins); bits=8*a[0].size
            if op=='neg':
                v=-x; carry=x!=0; overflow=x==(1 << (bits-1))
            elif op=='lock dec': v=x-1
            elif op=='add': v=x+val(a[1],ins)
            else: v=x^val(a[1],ins)
            write(a[0],v,ins); z=(v&((1<<bits)-1))==0; sign=bool(v&(1<<(bits-1)))
        elif op in ('cmp','test'):
            x,y=val(a[0],ins),val(a[1],ins); bits=8*a[0].size
            v=x-y if op=='cmp' else x&y
            z=(v&((1<<bits)-1))==0; sign=bool(v&(1<<(bits-1))); carry=x<y if op=='cmp' else False
            overflow=bool(((x^y)&(x^v))&(1<<(bits-1))) if op=='cmp' else False
        elif op in ('je','jne','jo','jae','jg','jle','jno','jge'):
            take={'je':z,'jne':not z,'jo':overflow,'jae':not carry,
                  'jg':not z and sign==overflow,'jle':z or sign!=overflow,'jno':not overflow,'jge':sign==overflow}[op]
            if take: nxt=val(a[0],ins)
            edges.add((pc,nxt))
        elif op in ('call','jmp'):
            dest=val(a[0],ins)
            if op=='jmp' and START<=dest<END: nxt=dest
            else:
                role=ROLES[dest]
                if role=='R': outcome=regs['rdi']; break
                if role=='!': outcome=999; break
                if role=='F':
                    pointer=regs['rdi']; assert regs['rdx']==0
                    if pointer==0x11111111: assert regs['rsi']==first
                    else:
                        assert pointer==0x22222222 and regs['rsi']==second
                        role='G'
                elif role=='T': assert regs['rdi']==BASE+0x178
                else: assert regs['rdi']==BASE+0x170
                trace+=role
                if fault & (1<<(ord(role)%32)):
                    landing=[r[2] for r in table_sites if r[0]<=pc<r[1]]
                    if not landing or landing==[0]: outcome=ord(role); break
                    nxt,=landing; regs['rax']=ord(role)
                elif op=='jmp': break
        elif op=='ret': break
        else: raise AssertionError((hex(pc),op))
        pc=nxt
    else: raise AssertionError('unterminated')
    return f'{trace or "-"} {get(REF,8)} {get(BASE+0x2f9,1)} {outcome}'

def cases():
    baseline=[3,3,3,3,0,1,1,1,0]
    for field in range(5):
        for value in range(256):
            row=baseline.copy(); row[field]=value; yield tuple(row)
    faults=[0]+[1<<(ord(c)%32) for c in 'ADT']+[(1<<(ord(c)%32))|(1<<(ord('T')%32)) for c in 'AD']
    caps=[0,1,4096,(1<<63)-1,1<<63,(1<<63)+1,MASK]
    # Every predicate boundary, both driver variants, reference wrap, signed
    # buffer sentinels, every single/double helper unwind. No native objects.
    yield from itertools.product([2,3],[2,3],[2,3],[2,3],[0,1,255],[0,1,2,MASK],caps,caps,faults)

all_cases=list(cases()); expected=[interpret(c) for c in all_cases]
covered=len(coverage); edge_count=len(edges)
assert covered==len(ops), (covered,len(ops),[hex(x) for x in ops.keys()-coverage])
work=ROOT/'work/re012-worker12/send-cancel'; work.mkdir(parents=True,exist_ok=True)
inputs=''.join(' '.join(map(str,c))+'\n' for c in all_cases)
checks=[]
for opt in ['0','3']:
    exe=work/('probe'+opt)
    command=['rustc','--edition=2021','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(exe)]
    subprocess.run(command,check=True)
    output=subprocess.check_output([str(exe)],input=inputs,text=True).splitlines()
    assert len(output)==len(expected)
    for c,a,b in zip(all_cases,output,expected): assert a==b,(c,a,b)
    checks.append({'opt_level':opt,'cases':len(output),'trace_sha256':hashlib.sha256(('\n'.join(output)+'\n').encode()).hexdigest()})
mutations=[]
# Change each suspension gate, driver choice, ownership write and both capacity
# predicates. Instructions are re-decoded after mutation, bypassing digest only
# for these deliberate negative controls.
for address in [0x2ca5824,0x2ca5831,0x2ca583e,0x2ca5847,0x2ca585a,0x2ca5898,0x2ca5907]:
    changed=bytearray(ops[address].bytes); changed[-1]^=1
    decoded=list(cs.disasm(changed,address)); assert len(decoded)==1
    mutant={**ops,address:decoded[0]}
    witness=next((c for c,e in zip(all_cases,expected) if interpret(c,mutant)!=e),None)
    assert witness is not None,hex(address)
    mutations.append({'site':hex(address),'witness':witness})
for address, replacement in [(0x2ca58ce,bytes.fromhex('7115')),(0x2ca5922,bytes.fromhex('7d20'))]:
    decoded=list(cs.disasm(replacement,address))
    mutant={**ops,address:decoded[0]}
    witness=next((c for c,e in zip(all_cases,expected) if interpret(c,mutant)!=e),None)
    assert witness is not None
    mutations.append({'site':hex(address),'witness':witness})
mutant_sites=[(a,b,0 if p==0x2ca58ed else p,k) for a,b,p,k in sites]
witness=next((c for c,e in zip(all_cases,expected) if interpret(c,table_sites=mutant_sites)!=e),None)
assert witness is not None
record={'target_sha256':DIGEST,'source_base':'43824a1ac56deeff2756c6f8b1ad7f61cef483ba',
 'fde':fde,'body_sha256':hashlib.sha256(raw).hexdigest(),'lsda_call_sites':sites,
 'helpers':{hex(k):v for k,v in ROLES.items()},
 'helper_fdes':[{**f,'sha256':hashlib.sha256(image.read(f['start'],f['end']-f['start'])).hexdigest()} for f in [fde_of(image.data,a) for a in ROLES if a != 0x63f0a50]],
 'got_relocations':{hex(k):hex(image.relative[k]) for k in [0x64dfdc8,0x64dfdb8,0x64df4a0,0x64df4c0]},
 'caller':{'site':'0x2ca415d','bytes':image.read(0x2ca415d,5).hex(),'argument_offset':'0x1b0','argument_instruction':image.read(0x2ca4156,7).hex()},
 'checks':checks,'covered_instructions':covered,'total_instructions':len(ops),'conditional_edges':edge_count,
 'instruction_mutations':mutations,'lsda_mutation_witness':witness,
 'source_sha256':hashlib.sha256((ROOT/'src/node115-peer-queue/cancel_send.rs').read_bytes()).hexdigest(),
 'probe_sha256':hashlib.sha256((HERE/'probe.rs').read_bytes()).hexdigest(),
 'tools':{'rustc':subprocess.check_output(['rustc','-V'],text=True).strip(),'capstone':capstone.__version__}}
for name,content in [('results.json',json.dumps(record,indent=2)+'\n'),('instructions.txt','\n'.join(f'{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in ops.values())+'\n')]:
    (work/name).write_text(content, encoding="utf-8")
    if (HERE/name).exists(): assert (HERE/name).read_text(encoding="utf-8")==content,name+' differs'
print(json.dumps(record,indent=2))
