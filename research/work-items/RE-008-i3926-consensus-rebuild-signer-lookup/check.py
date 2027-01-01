#!/usr/bin/env python3
"""Authenticate static signer lookup evidence. Never execute or emulate target."""
import hashlib
import importlib.util
import json
import struct
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BOUNDS = [(0x4dff980,0x4dffb62),(0x451f060,0x451f264),
          (0x37bf830,0x37bfc8e),(0x4554cb0,0x4554e77),
          (0x436ebb0,0x436ec9e),(0x3595c90,0x3596341)]
# Selected independently reviewed facts, rather than assertions generated from
# the input at replay time. Full FDE hashes and the call/branch graph are retained.
FACTS = {
0x3595e8b: "pcmpeqb xmm2, xmm1",
0x3595e8f: "pcmpeqb xmm0, xmmword ptr [rsp]",
0x3595e94: "pand xmm0, xmm2",
0x3595e9f: "cmp edi, 0xffff",
0x3595ea5: "jne 0x3595f37",
0x3595ef4: "cmp edx, 0xffff",
0x3595efa: "jne 0x3595f28",
0x3595efc: "lea rdx, [rcx + 0x14]",
0x3595dd5: "inc qword ptr [r13]",

0x4dffa40: "mov rax, qword ptr [r15 + 0x30]",
0x4dffa44: "mov rcx, qword ptr [r15 + 0x38]",
0x4dffa55: "mov rsi, qword ptr [r15 + 0x40]",
0x4dffa8e: "mov qword ptr [rsp + 0x50], r14",
0x4dffa9d: "call 0x451f060",
0x4dffb25: "movups xmmword ptr [rbx + 0x20], xmm0",
0x4dffb31: "mov qword ptr [rbx + 0x30], rax",
0x451f06b: "mov r14, qword ptr [rsi + 0x40]",
0x451f06f: "mov ecx, 0x14",
0x451f0f5: "call 0x37bf830",
0x451f10c: "je 0x451f19f",
0x451f112: "cmp r15, 1",
0x451f187: "call 0x3595c90",
0x451f1d5: "cmp r15, 0x15",
0x451f1d9: "jae 0x451f215",
0x451f1eb: "call 0x436ebb0",
0x37bf841: "mov rbp, qword ptr [rdi + 0x40]",
0x37bf854: "je 0x37bfc34",
0x37bf866: "mov r12, qword ptr [rdi + 0x48]",
0x37bf876: "lea rdi, [r12 + 0xd0]",
0x37bf890: "xor r14d, r14d",
0x37bf893: "dec rbp",
0x37bf896: "lea rax, [r14 + 0x3c]",
0x37bf89a: "test r14, r14",
0x37bf89d: "lea rcx, [rsp + 0x30]",
0x37bf8a2: "cmove rax, rcx",
0x37bf8a6: "mov ecx, dword ptr [rax + 0x10]",
0x37bf8b0: "movups xmm0, xmmword ptr [rax]",
0x37bf8c2: "mov dword ptr [rdx + rax*4 + 0x10], ecx",
0x37bf8c6: "movups xmmword ptr [rdx + rax*4], xmm0",
0x37bfabb: "jno 0x37bfbb0",
0x37bfac1: "mov rbx, qword ptr [r12 + 0xd8]",
0x37bfacc: "je 0x37bf890",
0x37bfadc: "mov rax, qword ptr [r12 + 0xe0]",
0x37bfae9: "lea rsi, [rbx + 0x3d0]",
0x37bfaf0: "movzx eax, word ptr [rbx + 0x4ae]",
0x37bfaf7: "lea r14, [rbx - 0x50]",
0x37bfb29: "mov edx, 0x14",
0x37bfb46: "add r14, 0x58",
0x37bfb4a: "inc r12",
0x37bfb54: "cmp al, 1",
0x37bfb56: "je 0x37bfb20",
0x37bfb67: "je 0x37bf893",
0x37bfb72: "sub rax, 1",
0x37bfb76: "jae 0x37bfb9e",
0x37bfb98: "jb 0x37bf890",
0x37bfba3: "mov rbx, qword ptr [rbx + r12*8 + 0x4b0]",
0x37bfbab: "jmp 0x37bfae9",
0x37bfbb5: "call 0x4554cb0",
0x37bfbba: "test al, 1",
0x37bfbbc: "jne 0x37bf890",
0x37bfbc8: "cmp rdx, qword ptr [r12 + 0xe8]",
0x37bfbd0: "jae 0x37bf893",
0x37bfbdb: "add rdx, qword ptr [rcx + 0xe0]",
0x37bfbea: "cmovae rax, rbx",
0x37bfbee: "sub rdx, rax",
0x37bfbf8: "imul rcx, rdx, 0x70",
0x37bfc00: "add r14, 0x18",
0x4554cbb: "mov rax, qword ptr [rdi + 0x18]",
0x4554cc5: "je 0x4554d33",
0x4554cd3: "cmovae rcx, r14",
0x4554cd7: "sub rbp, rcx",
0x4554ce3: "jbe 0x4554d3a",
0x4554ce9: "mov edx, 0x14",
0x4554d0a: "je 0x4554e65",
0x4554d10: "cmp eax, 0xff",
0x4554d15: "jne 0x4554ddf",
0x4554d7c: "imul rdi, r13, 0x70",
0x4554d9c: "cmovg r13, r12",
0x4554dc0: "je 0x4554dd5",
0x4554dd5: "xor eax, eax",
0x4554e2a: "cmovg rbp, rbx",
0x4554e5f: "setne al",
0x4554e62: "add r14, rbp",
0x4554e65: "mov rdx, r14",
0x436ebeb: "mov rbp, qword ptr [rip + 0x2170f5e]",
0x436ec2a: "mov edx, 0x14",
0x436ec36: "jns 0x436ec19",
0x436ec73: "mov edx, 0x14",
0x436ec83: "js 0x436ec50",
}
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==PIN
    assert capstone.__version__=='5.0.7'
    spec=importlib.util.spec_from_file_location('elf',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    helper=importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
    image=helper.Image(data)
    _,fdes=helper.eh_frame_records(data,image.sections)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    relocs=image.relocs(); sections={s['name']:s for s in image.sections}
    def relocation(slot):
        info,addend,_=relocs[slot]
        result={'slot':hex(slot),'type':info&0xffffffff,'addend':hex(addend)}
        if info&0xffffffff==6:
            sym=sections['.dynsym']['address']+(info>>32)*24
            off=struct.unpack('<I',image.get(sym,4))[0]
            result['symbol']=image.get(sections['.dynstr']['address']+off,100).split(b'\0')[0].decode()
        return result
    decoded={}; functions=[]; calls=[]; branches=[]
    for start,end in BOUNDS:
        f=next(f for f in fdes if f['start']==start and f['end']==end)
        body=image.get(start,end-start); rows=list(md.disasm(body,start))
        assert sum(x.size for x in rows)==len(body)
        functions.append({'start':hex(start),'end':hex(end),'fde':hex(f['fde']),'sha256':hashlib.sha256(body).hexdigest()})
        decoded.update({r.address:r for r in rows})
        boundaries={r.address for r in rows}
        for r in rows:
            if r.mnemonic.startswith('j'):
                op=r.operands[0]
                if op.type==X86_OP_IMM:
                    assert op.imm in boundaries,hex(r.address)
                    branches.append([hex(r.address),r.mnemonic,hex(op.imm)])
            if r.mnemonic!='call':continue
            op=r.operands[0]; c={'address':hex(r.address),'instruction':r.mnemonic+' '+r.op_str}
            if op.type==X86_OP_IMM:c['target']=hex(op.imm)
            elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:c.update(relocation(r.address+r.size+op.mem.disp))
            else:
                assert start==0x436ebb0 and r.op_str=='rbp'
                c.update(relocation(0x64dfb50))
                c['binding']='load at 0x436ebeb'
            calls.append(c)
    facts=[]
    def decode(b,a):
        r=list(md.disasm(b,a,count=1))
        return (r[0].mnemonic+' '+r[0].op_str).strip() if r else None
    for a,want in FACTS.items():
        r=decoded[a]; assert decode(bytes(r.bytes),a)==want,hex(a)
        bad=bytearray(r.bytes);bad[-1]^=1
        assert decode(bytes(bad),a)!=want,hex(a)
        facts.append([hex(a),r.bytes.hex(),want])
    assert relocation(0x64dfb50)['symbol']=='memcmp'
    assert relocation(0x64e74f0)['addend']=='0x4dff980'
    print(json.dumps({'target_sha256':PIN,'capstone':capstone.__version__,'functions':functions,
        'facts':facts,'calls':calls,'local_cfg_edges':branches,
        'producer_slot':relocation(0x64e74f0),
        'instruction_corruptions_rejected':len(facts),
        'scope':'Static instruction pins and local CFG; no execution or emulation; no code identity claim.'},indent=2, sort_keys=True))
if __name__=='__main__':main()
