#!/usr/bin/env python3
"""Offline static contract; never executes or emulates captured instructions."""
import hashlib,json,struct,sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE={0x5a11970:0x5a11b7a,0x5a11b80:0x5a11d8a,0x4ddcd70:0x4ddd0af,0x4ddbc50:0x4ddbf8f}
FACTS={
0x5a11985:('add','rsi, 0x38'),
0x5a11991:('call','0x4dc6530'),
0x5a11996:('cmp','dword ptr [rsp + 0x88], 1'),
0x5a1199e:('jne','0x5a119eb'),
0x5a119ca:('shl','rbx, 5'),
0x5a119da:('call','0x4ddcd70'),
0x5a119df:('cmp','qword ptr [rbx + 0x18], 0'),
0x5a119e4:('jne','0x5a119f0'),
0x5a119eb:('mov','byte ptr [r14 + 8], 2'),
0x5a119ff:('cmp','rbx, qword ptr [r12 + 0x18]'),
0x5a11a04:('jae','0x5a11b48'),
0x5a11a1b:('cmovae','rdx, rcx'),
0x5a11a27:('imul','rax, rax, 0x38'),
0x5a11a2f:('add','rsi, 0x18'),
0x5a11a39:('call','0x4ddcd70'),
0x5a11a43:('jae','0x5a11b61'),
0x5a11a57:('cmovae','rcx, rax'),
0x5a11a6f:('cmp','qword ptr [rbx + 0x18], 0'),
0x5a11a74:('jne','0x5a119f0'),
0x5a11a98:('call','0x4da8570'),
0x4ddcd97:('call','0x51d56a0'),
0x4ddcdab:('call','0x57f4350'),
0x4ddcdb0:('cmp','rax, 1'),
0x4ddcdb6:('mov','byte ptr [rbx + 8], 2'),
0x4ddcdc9:('jbe','0x4ddce92'),
0x4ddcdea:('lea','rax, [rcx + rcx*2]'),
0x4ddcdee:('shl','rax, 5'),
0x4ddcdf2:('mov','r12, qword ptr [rsi + rax + 8]'),
0x4ddcdf7:('movzx','ebp, byte ptr [rsi + rax + 0x10]'),
0x4ddce49:('jae','0x4ddce63'),
0x4ddce80:('call','0x580d190'),
0x4ddce85:('dec','r15'),
0x4ddce88:('mov','qword ptr [r14 + 0x18], r15'),
0x4ddce8c:('cmp','bpl, 2'),
0x4ddceea:('movabs','rax, 0x8000000000000000'),
0x4ddcefa:('cmp','r15, 0x20'),
0x4ddcefe:('setb','cl'),
0x4ddd045:('mov','qword ptr [rbx + 0x50], rax'),
0x4ddd078:('movups','xmmword ptr [rbx], xmm0'),
}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def decode(body,base):
    ins=list(md.disasm(body,base));assert sum(i.size for i in ins)==len(body)
    addresses={i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in addresses
    return ins
def contract(bodies):
    ins={i.address:i for base,b in bodies.items() for i in decode(b,base)}
    for va,want in FACTS.items():
        i=ins[va];assert (i.mnemonic,i.op_str)==want,(hex(va),i.op_str,want)
    return ins
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(data).hexdigest()==PIN
    secs=sections(data)
    def read(va,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size'])
        off=s['offset']+va-s['address'];return data[off:off+n]
    _,fs=eh_frame_records(data,secs);bounds={f['start']:f['end'] for f in fs}
    for a,z in FDE.items():assert bounds[a]==z,(hex(a),hex(bounds[a]),hex(z))
    bodies={a:read(a,z-a) for a,z in FDE.items()};ins=contract(bodies)
    rs=next(s for s in secs if s['name']=='.rela.dyn')
    relocs={slot:(info&0xffffffff,addend) for slot,info,addend in struct.iter_unpack('<QQq',data[rs['offset']:rs['offset']+rs['size']])}
    def canonical(i,base,end):
        operands=[]
        for o in i.operands:
            if o.type==X86_OP_IMM and (i.group(capstone.CS_GRP_JUMP) or i.mnemonic=='call'):
                operands.append(['internal',o.imm-base] if base<=o.imm<end else ['external',o.imm])
            elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
                operands.append(['rip_target',i.address+i.size+o.mem.disp])
            else:
                operands.append([o.type,o.size,o.reg] if o.type==1 else [o.type,o.size,o.imm] if o.type==X86_OP_IMM else [o.type,o.size,o.mem.segment,o.mem.base,o.mem.index,o.mem.scale,o.mem.disp])
        return [i.mnemonic,operands]
    twins=[]
    for a,b in [(0x5a11970,0x5a11b80),(0x4ddcd70,0x4ddbc50)]:
        aa=decode(bodies[a],a);bb=decode(bodies[b],b);assert len(aa)==len(bb)
        diffs=[]
        for i,j in zip(aa,bb):
            assert i.address-a==j.address-b and i.size==j.size
            if canonical(i,a,FDE[a])!=canonical(j,b,FDE[b]):
                assert i.mnemonic==j.mnemonic=='call' and i.operands[0].type==j.operands[0].type==X86_OP_IMM
                diffs.append([hex(i.address),i.op_str,hex(j.address),j.op_str])
        twins.append({'pair':[hex(a),hex(b)],'instructions_each':len(aa),'different_calls':diffs})
    calls=[]
    for i in ins.values():
        if i.mnemonic!='call':continue
        o=i.operands[0];r={'va':hex(i.address),'bytes':i.bytes.hex(),'operand':i.op_str}
        if o.type==X86_OP_IMM:
            r['callee_fde']=[hex(o.imm),hex(bounds[o.imm])] if o.imm in bounds else None
        elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
            slot=i.address+i.size+o.mem.disp;r.update(slot=hex(slot),relocation=relocs.get(slot))
        calls.append(r)
    xrefs=[]
    for va,target in [(0x5a105a1,0x5a11970),(0x5a10291,0x5a11b80)]:
        i=next(md.disasm(read(va,5),va));assert i.mnemonic=='call' and i.operands[0].imm==target
        owner=next(f for f in fs if f['start']<=va<f['end'])
        xrefs.append({'va':hex(va),'bytes':i.bytes.hex(),'target':hex(target),'owner':[hex(owner['start']),hex(owner['end'])]})
    # Exact caller hit branch and complete opaque 0x58-byte copy, no target execution.
    caller=list(md.disasm(read(0x5a105a6,11),0x5a105a6))+list(md.disasm(read(0x5a1068c,0x41),0x5a1068c))
    assert [(i.mnemonic,i.op_str) for i in caller[:2]]==[('cmp','byte ptr [rsp + 0x30], 2'),('jne','0x5a1068c')]
    assert any(i.address==0x5a106c5 and i.op_str=='xmmword ptr [rbx], xmm0' for i in caller)
    controls=[]
    for va in [0x5a11985,0x5a119eb,0x5a119e4,0x5a11a74,0x4ddcdb6,0x4ddce88,0x4ddcefa,0x4ddcefe]:
        base=next(a for a,z in FDE.items() if a<=va<z);bad=dict(bodies);body=bytearray(bad[base]);body[va-base+ins[va].size-1]^=1;bad[base]=bytes(body)
        try:contract(bad)
        except (AssertionError,KeyError):controls.append(hex(va))
        else:raise AssertionError('survived corruption')
    out={'target_sha256':PIN,'capstone':capstone.__version__,'fdes':[{'start':hex(a),'end':hex(z),'sha256':hashlib.sha256(bodies[a]).hexdigest()} for a,z in FDE.items()],
         'twins':twins,'facts':[{'va':hex(a),'bytes':ins[a].bytes.hex(),'instruction':' '.join(w)} for a,w in FACTS.items()],
         'calls':calls,'xrefs':xrefs,'caller_copy':[{'va':hex(i.address),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str} for i in caller],
         'corruptions_rejected':controls,'claim':'static target-to-target equality apart from listed calls; no compiled Rust equality claim'}
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
