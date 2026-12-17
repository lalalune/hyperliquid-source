#!/usr/bin/env python3
"""Static only: authenticated FDE, instruction/CFG contract and relocation bindings."""
import hashlib,json,struct,sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE,END=0x5a124d0,0x5a12b49
FACTS={
0x5a129fa:('mov','rsi, 0xffffffffffffffff'),
0x5a12a50:('mov','rsi, 0xffffffffffffffff'),
0x5a12a90:('mov','rax, 0xffffffffffffffff'),
0x5a12ab2:('mov','rax, 0xffffffffffffffff'),
0x5a125f9:('movzx','eax, word ptr [r13]'),
0x5a125fe:('cmp','eax, 0xc8'),
0x5a12603:('jne','0x5a126bb'),
0x5a12609:('movabs','rcx, 0x8000000000000000'),
0x5a12613:('mov','rax, qword ptr [r13 + 8]'),
0x5a1261b:('xor','rcx, rax'),
0x5a1261e:('test','rax, rax'),
0x5a12621:('mov','eax, 2'),
0x5a12626:('cmovs','rax, rcx'),
0x5a1262a:('mov','ecx, 0x7fc02f9'),
0x5a1262f:('bt','rcx, rax'),
0x5a12633:('jae','0x5a12736'),
0x5a126bb:('cmp','eax, 0x1a2'),
0x5a126c0:('jne','0x5a12757'),
0x5a126cb:('mov','rax, qword ptr [r13 + 0x18]'),
0x5a126cf:('test','rax, rax'),
0x5a126d2:('je','0x5a12704'),
0x5a126d4:('mov','rcx, qword ptr [r13 + 0x10]'),
0x5a126d8:('mov','r13, qword ptr [rcx + 0x260]'),
0x5a126df:('mov','r12, qword ptr [rcx + 0x268]'),
0x5a126ea:('jne','0x5a1295b'),
0x5a126f6:('cmp','r14, rbx'),
0x5a126f9:('ja','0x5a12704'),
0x5a126fb:('lea','rax, [r14 - 1]'),
0x5a126ff:('cmp','rax, rbx'),
0x5a12702:('jb','0x5a12709'),
0x5a12704:('xor','ebx, ebx'),
0x5a12706:('xor','r14d, r14d'),
0x5a12709:('mov','r15, qword ptr [rbp + 0x30]'),
0x5a12710:('add','rax, r14'),
0x5a12713:('jb','0x5a12a7e'),
0x5a12719:('mov','qword ptr [rbp + 0x30], rax'),
0x5a1271d:('mov','r14, qword ptr [rbp + 0x38]'),
0x5a12724:('add','rax, rbx'),
0x5a12727:('jb','0x5a12aa0'),
0x5a1272d:('mov','qword ptr [rbp + 0x38], rax'),
0x5a1274d:('call','0x5a13f70'),
0x5a12764:('call','0x4e4c690'),
0x5a12798:('call','0x5182640'),
0x5a1286b:('mov','qword ptr [rsp + 0xe0], 4'),
0x5a1288e:('imul','rdi, rbx, 0x2c8'),
0x5a128af:('mov','qword ptr [r14 + 0x10], rbx'),
0x5a128c6:('call','0x5a10560'),
0x5a1295b:('imul','rax, rax, 0x288'),
0x5a12962:('mov','rdx, qword ptr [rcx + 0x258]'),
0x5a12980:('mov','rdi, qword ptr [rcx + r15 + 0x4e0]'),
0x5a12988:('mov','rbx, qword ptr [rcx + r15 + 0x4e8]'),
0x5a12990:('mov','r9, qword ptr [rcx + r15 + 0x4f0]'),
0x5a1299b:('add','r14, r13'),
0x5a1299e:('jb','0x5a129c8'),
0x5a129a3:('add','rbx, r12'),
0x5a129a6:('jb','0x5a12a25'),
0x5a129a8:('cmp','rdi, rdx'),
0x5a129ab:('jne','0x5a12704'),
0x5a129b1:('add','r15, 0x288'),
0x5a129c1:('jne','0x5a12980'),
0x5a129c3:('jmp','0x5a126f6'),
0x5a12a16:('cmovb','rbx, rsi'),
0x5a12a6c:('cmovb','rbx, rsi'),
0x5a12a97:('cmovae','rax, r15'),
0x5a12a9b:('jmp','0x5a12719'),
0x5a12ab9:('cmovae','rax, r14'),
0x5a12abd:('jmp','0x5a1272d'),
}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def check(body):
    ins={i.address:i for i in md.disasm(body,BASE)}
    assert sum(i.size for i in ins.values())==END-BASE
    for va,want in FACTS.items():
        i=ins.get(va)
        assert i and (i.mnemonic,i.op_str)==want,(hex(va),want,None if not i else (i.mnemonic,i.op_str))
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            assert i.operands[0].imm in ins
    return ins
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==PIN
    secs=sections(data)
    def read(va,n):
        s=next(s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size'])
        return data[s['offset']+va-s['address']:s['offset']+va-s['address']+n]
    _,fs=eh_frame_records(data,secs);bounds={r['start']:r['end'] for r in fs}
    assert bounds[BASE]==END
    body=read(BASE,END-BASE);ins=check(body)
    relsec=next(s for s in secs if s['name']=='.rela.dyn')
    relocs={}
    for off in range(relsec['offset'],relsec['offset']+relsec['size'],24):
        slot,info,addend=struct.unpack_from('<QQq',data,off)
        relocs[slot]=(info&0xffffffff,addend)
    calls=[]
    for i in ins.values():
        if i.mnemonic!='call':continue
        o=i.operands[0];r={'va':hex(i.address),'instruction':i.op_str}
        if o.type==X86_OP_IMM:
            if o.imm in bounds:
                r['callee_fde']=[hex(o.imm),hex(bounds[o.imm])]
            else:
                sec=next(s for s in secs if s['address']<=o.imm<s['address']+s['size'])
                assert sec['name']=='.plt'
                r['plt_target']=hex(o.imm)
        elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
            slot=i.address+i.size+o.mem.disp
            r.update(slot=hex(slot),relocation=relocs.get(slot))
        else:r['unresolved_register_call']=True
        calls.append(r)
    # register r8 is loaded from this relocation before both fold overflow calls.
    assert relocs[0x64e4ea8]==(8,0x4524e40)
    assert read(0x5a12972,7).hex()=='4c8b052f25ad00'
    # Caller directly passes a result row to this consumer, then flushes events.
    xrefs={}
    for va,target in [(0x54bbafc,BASE),(0x54bbb29,0x593cad0),(0x5a15b6d,0x5b2fd20),(0x54bb9c3,0x5a15720)]:
        i=next(md.disasm(read(va,5),va))
        assert i.mnemonic=='call' and i.operands[0].imm==target
        owner=next(f for f in fs if f['start']<=va<f['end'])
        xrefs[hex(va)]={'target':hex(target),'owner':[hex(owner['start']),hex(owner['end'])],'bytes':i.bytes.hex()}
    # In-memory corruption controls deliberately bypass file/FDE authentication.
    mutants={'inclusive_final_guard':(0x5a126fa,b'\x73'),
      'skip_zero_guard':(0x5a12703,b'\x00'),
      'accept_wrong_key':(0x5a129ac,b'\x84'),
      'wrong_stride':(0x5a129b4,b'\x80'),
      'wrong_error_mask':(0x5a1262b,b'\xf8'),
      'wrong_total_field':(0x5a1271c,b'\x38'),
      'wrong_advance':(0x5a1274e,b'\x1f'),
      'wrong_event_tag':(0x5a12873,b'\x05')}
    for name,(va,repl) in mutants.items():
        b=bytearray(body);b[va-BASE:va-BASE+len(repl)]=repl
        try:check(b)
        except AssertionError:pass
        else:raise AssertionError('survived '+name)
    print(json.dumps({'target_sha256':PIN,'capstone':capstone.__version__,
      'fde':[hex(BASE),hex(END)],'body_sha256':hashlib.sha256(body).hexdigest(),
      'instructions':len(ins),'facts':[{'va':hex(va),'bytes':ins[va].bytes.hex(),'instruction':' '.join(w)} for va,w in FACTS.items()],
      'direct_xrefs':xrefs,'calls':calls,'fold_overflow_slot':hex(0x64e4ea8),'fold_overflow_relocation':relocs[0x64e4ea8],
      'controls_rejected':list(mutants),'execution':'static only; no captured instructions executed'},indent=2))
if __name__=='__main__':main()
