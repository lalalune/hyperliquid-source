#!/usr/bin/env python3
"""MIT. Static decision-slice evaluator; captured code is never loaded/executed."""
import hashlib, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(raw).hexdigest()==SHA
secs=sections(raw)
def read(a,n):
    s=next(s for s in secs if s['address']<=a and a+n<=s['address']+s['size'] and s['name']!='.bss')
    o=s['offset']+a-s['address'];return raw[o:o+n]
def offset(a):
    s=next(s for s in secs if s['address']<=a<s['address']+s['size']);return s['offset']+a-s['address']
fdes={x['start']:x for x in fde_extents(raw)[1]}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def decode(a,b):
    data=read(a,b-a);ins=list(md.disasm(data,a));assert sum(i.size for i in ins)==len(data);return ins
FUNCS=[(0x6379270,0x637930b,0x64de040,0x64de060),(0x6379810,0x63798ee,0x64da890,0x64da8a0),(0x63798f0,0x63799ce,0x64db8a0,0x64db8c0)]
rel={};rela=next(s for s in secs if s['name']=='.rela.dyn')
for o in range(rela['offset'],rela['offset']+rela['size'],24):
    a,t,v=struct.unpack_from('<QQq',raw,o)
    if t==8:rel[a]=[v,o,raw[o:o+24].hex()]
PARENTS={0x64de040:0x64da640,0x64da890:0x64da770,0x64db8a0:0x64dac08}
records=[]
for a,b,d,node in FUNCS:
    assert fdes[a]['end']==b
    parent=PARENTS[d]
    assert rel[parent+24][0]==d
    assert struct.unpack('<Q',read(parent+16,8))[0]==1
    assert struct.unpack('<Q',read(d,8))[0]==0 and rel[d+8][0]==a
    assert struct.unpack('<Q',read(node,8))[0]==1
    ins=decode(a,b);sites={i.address for i in ins};calls=[];branches=[];refs=[]
    for i in ins:
        if i.group(capstone.CS_GRP_CALL):calls.append([hex(i.address),hex(i.operands[0].imm)])
        if i.group(capstone.CS_GRP_JUMP):
            t=i.operands[0].imm;assert t in sites;branches.append([hex(i.address),i.mnemonic,hex(t)])
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                refs.append([hex(i.address),hex(i.address+i.size+op.mem.disp)])
    assert {int(x[1],16) for x in calls}=={0x63f17b0,0x63f0b70,0x63bf680}
    assert sum(i.mnemonic=='ret' for i in ins)==1
    assert read(b, (16-b%16)%16)==b'\xcc'*((16-b%16)%16)
    records.append(dict(start=hex(a),end=hex(b),file_offset=hex(offset(a)),fde_file_offset=hex(fdes[a]['fde']),sha256=hashlib.sha256(read(a,b-a)).hexdigest(),bytes=read(a,b-a).hex(),parent=hex(parent),parent_bytes=read(parent,40).hex(),parent_relocation=rel[parent+24],descriptor=hex(d),relocation=rel[d+8],returned_node=hex(node),node_bytes=read(node,40).hex(),calls=calls,branches=branches,rip_refs=refs))
# Caller instruction slices establish RCX index and descriptor +8 dispatch.
caller_ranges=[(0x636e668,0x636e68f),(0x63a8b59,0x63a8b7d)]
callers=[]
for a,b in caller_ranges:
    owner=next(f for f in fdes.values() if f['start']<=a and b<=f['end'])
    callers.append(dict(start=hex(a),end=hex(b),file_offset=hex(offset(a)),fde_start=hex(owner['start']),fde_end=hex(owner['end']),fde_file_offset=hex(owner['fde']),bytes=read(a,b-a).hex(),instructions=[[hex(i.address),i.mnemonic,i.op_str] for i in decode(a,b)]))
# Only evaluate the pure decision slices. Synthetic state, no calls, host pointers,
# target memory writes, mutex execution, or captured native execution are possible.
# Unknown opcodes, memory addresses and out-of-slice edges fail closed.
MASK=(1<<64)-1
ALIASES={'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx','esi':'rsi','edi':'rdi','ebp':'rbp','r8d':'r8'}
def decision(start,stop,index,count,flag,patch=None):
    f=FUNCS[0] if start==0x63792b1 else FUNCS[1] if start==0x6379855 else FUNCS[2]
    code=bytearray(read(f[0],f[1]-f[0]))
    if patch:
        site,data=patch;code[site-f[0]:site-f[0]+len(data)]=data
    inst={i.address:i for i in md.disasm(bytes(code),f[0])}
    reg={'rbp':index,'rbx':index};cf=zf=False;pc=start;selected=None;visited=[]
    def r(name):return reg.get(ALIASES.get(name,name),0)&(0xffffffff if name in ALIASES else MASK)
    def setr(op,v):
        name=md.reg_name(op.reg);reg[ALIASES.get(name,name)]=v&((1<<(8*op.size))-1)
    def addr(op,i):
        m=op.mem
        base=i.address+i.size if m.base==X86_REG_RIP else r(md.reg_name(m.base)) if m.base else 0
        return (base+(r(md.reg_name(m.index))*m.scale if m.index else 0)+m.disp)&MASK
    def value(op,i):
        nonlocal selected
        if op.type==X86_OP_IMM:return op.imm&MASK
        if op.type==X86_OP_REG:return r(md.reg_name(op.reg))
        assert op.type==X86_OP_MEM
        a=addr(op,i)
        if a==0x6712130:return 0x10000000000
        if a==0x10000000008:return count
        if i.address in (0x6379873,0x6379953):
            selected=r('rsi');assert a==0x10000000018+8*selected;return 0x20000000000
        if a==0x20000000004:return flag
        raise AssertionError(('unmodeled read',hex(a),hex(i.address)))
    for _ in range(40):
        if pc==stop:return (reg['rbx'] if start==0x63792b1 else reg['rbp']),selected,visited
        i=inst[pc];visited.append(pc);ops=i.operands;nextpc=pc+i.size;m=i.mnemonic
        if m=='mov':assert ops[0].type==X86_OP_REG;setr(ops[0],value(ops[1],i))
        elif m=='lea':setr(ops[0],addr(ops[1],i))
        elif m=='xor':setr(ops[0],value(ops[0],i)^value(ops[1],i));cf=False;zf=True
        elif m=='cmp':
            x,y=value(ops[0],i),value(ops[1],i);cf=x<y;zf=x==y
        elif m in ('cmovb','cmovbe','cmove','cmovne'):
            if {'cmovb':cf,'cmovbe':cf or zf,'cmove':zf,'cmovne':not zf}[m]:setr(ops[0],value(ops[1],i))
        elif m=='nop':pass
        elif m in ('jmp','je','jne','jbe','jae'):
            take={'jmp':True,'je':zf,'jne':not zf,'jbe':cf or zf,'jae':not cf}[m]
            if take:nextpc=ops[0].imm
        else:raise AssertionError(('unsupported',hex(pc),m))
        pc=nextpc
    raise AssertionError('decision did not terminate')
SLICES=[(0x63792b1,0x63792db),(0x6379855,0x637988d),(0x6379935,0x637996d)]
counts=[0,1,2,35,4095,4096,4097,4098,0xfffffffd,0xfffffffe,0xffffffff]
fixtures=[];coverage=[set(),set(),set()];edge_coverage=[set(),set(),set()]
for n in counts:
    indices=sorted({0,1,2,4095,4096,4097,4098,0xfffffffc,0xfffffffd,0xfffffffe,0xffffffff,0x100000000,1<<63,MASK,n,max(0,n-1),n+1})
    for i in indices:
        for flag in [0,1,255]:
            outs=[]
            for k,(start,end) in enumerate(SLICES):
                p,s,path=decision(start,end,i,n,flag);assert p in (0,FUNCS[k][3]);outs.append((int(p!=0),s))
                coverage[k].update(path);edge_coverage[k].update(zip(path,path[1:]+[end]))
            assert outs[1]==outs[2]
            fixtures.append([i,n,flag,outs[0][0],outs[1][1] if outs[1][1] is not None else -1,outs[1][0]])
# Semantic controls change branches/arithmetic, not just expected hashes.
controls=[]
for name,patch in [
    ('reject count equality',(0x63792d7,bytes.fromhex('480f46de'))),
    ('reject second special index',(0x63792bf,bytes.fromhex('4883f800'))),
    ('remove count alias',(0x63798ae,bytes.fromhex('9090'))),
    ('reverse slot flag',(0x6379889,bytes.fromhex('490f45e8'))),
    ('wrong ordinary slot displacement',(0x63798b7,bytes.fromhex('8d7301'))),
    ('remove UINT32_MAX exclusion',(0x63798c2,bytes.fromhex('9090'))),
]:
    k=0 if patch[0]<0x6379800 else 1;start,end=SLICES[k];diff=0
    for row in fixtures:
        p,s,_=decision(start,end,*row[:3],patch=patch)
        expected=(row[3],None) if k==0 else (row[5],None if row[4]<0 else row[4])
        if (int(p!=0),s)!=expected:diff+=1
    assert diff;controls.append([name,diff])
# Ensure all conditional edges in each decision slice occur among fixtures.
for k,(start,end) in enumerate(SLICES):
    inst={i.address:i for i in decode(FUNCS[k][0],FUNCS[k][1])}
    for a in coverage[k]:
        i=inst[a]
        if i.mnemonic in ('je','jne','jbe','jae'):
            assert (a,i.operands[0].imm) in edge_coverage[k] and (a,a+i.size) in edge_coverage[k]
out=dict(target_sha256=SHA,functions=records,caller_slices=callers,fixtures=len(fixtures),decision_instruction_coverage=[len(s) for s in coverage],decision_edges=[[[hex(a),hex(b)] for a,b in sorted(s)] for s in edge_coverage],corruption_controls=controls)
if '--write' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
    (HERE/'cases.tsv').write_text('\n'.join(' '.join(map(str,x)) for x in fixtures)+'\n', encoding="utf-8")
else:
    assert out==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    assert fixtures==[list(map(int,x.split())) for x in (HERE/'cases.tsv').read_text(encoding="utf-8").splitlines()]
if '--rust' in sys.argv:
    work=ROOT/'work/worker46-followup';work.mkdir(parents=True,exist_ok=True)
    binary=work/'arena-index-model'
    subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'model.rs'),'-o',str(binary)],check=True)
    inputs='\n'.join(' '.join(map(str,x[:3])) for x in fixtures)+'\n'
    got=subprocess.run([str(binary)],input=inputs,text=True,capture_output=True,check=True).stdout
    assert [list(map(int,x.split())) for x in got.splitlines()]==[x[3:] for x in fixtures]
print(json.dumps(dict(status='PASS',sha256=SHA,functions=3,bytes=sum(b-a for a,b,_,_ in FUNCS),cases=len(fixtures),decision_instruction_coverage=out['decision_instruction_coverage'],controls=controls,rust_compared='--rust' in sys.argv),indent=2))
