#!/usr/bin/env python3
"""Static target verification; no captured code execution or emulation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Original link-time VAs. Exact decoded facts independently selected for this
# projection, including both iterator arms, joins, field reads and exhaustion.
FACTS = {
 0x2e35350: 'movabs rax, 0x8000000000000000',
 0x2e3535a: 'mov rcx, qword ptr [rdi]',
 0x2e35363: 'jno 0x2e3538a',
 0x2e35365: 'mov rcx, qword ptr [rdi + 8]',
 0x2e35377: 'mov r9, qword ptr [rdi + 0x18]',
 0x2e3537b: 'mov rdi, qword ptr [rdi + 0x10]',
 0x2e3538a: 'mov r9, qword ptr [rdi + 0x18]',
 0x2e35391: 'je 0x2e353bb',
 0x2e35393: 'mov r8, qword ptr [rdi + 0x10]',
 0x2e35399: 'cmp r8, rcx',
 0x2e3539c: 'cmovae rdx, rcx',
 0x2e353a0: 'sub r8, rdx',
 0x2e353a6: 'sub r10, r8',
 0x2e353ac: 'sub rdx, r10',
 0x2e353af: 'ja 0x2e353c2',
 0x2e353c2: 'mov rdi, qword ptr [rdi + 8]',
 0x2e353c6: 'shl r8, 5',
 0x2e353cd: 'shl rcx, 5',
 0x2e353d4: 'shl rdx, 5',
 0x2e353db: 'mov r10d, 2',
 0x2e354dd: 'call 0x26c1f40',
 0x26c1fc1: 'cmp rcx, 2',
 0x26c1fc7: 'cmp rbx, r13',
 0x26c1fca: 'jne 0x26c2030',
 0x26c1fcc: 'cmp qword ptr [rsp + 0x18], rbp',
 0x26c1fd1: 'je 0x26c24d5',
 0x26c2042: 'lea rbx, [rdi + 0x20]',
 0x26c2046: 'lea rax, [rdi + 0x18]',
 0x26c228c: 'lea r12, [rsi + 0x20]',
 0x26c2290: 'lea rax, [rsi + 0x18]',
 0x26c200b: 'movzx eax, word ptr [rbx + 0x13e]',
 0x26c2080: 'mov rbx, qword ptr [rbx + 0x140]',
 0x26c2110: 'mov rax, qword ptr [rbx]',
 0x26c211c: 'inc r13',
 0x26c211f: 'movzx ebp, word ptr [rbx + 0x13c]',
 0x26c2129: 'cmp bp, word ptr [rax + 0x13e]',
 0x26c2130: 'jae 0x26c2110',
 0x26c213f: 'add rcx, 0x148',
 0x26c21c5: 'lea rcx, [rbp + 1]',
 0x26c21cc: 'dec qword ptr [rsp + 0x20]',
 0x26c21d1: 'lea rdx, [rbp*4]',
 0x26c21d9: 'add rdx, rbp',
 0x26c21dc: 'lea rdi, [rax + rdx*4 + 0x60]',
 0x26c21e1: 'lea rax, [rax + rbp*8]',
 0x26c21e5: 'add rax, 8',
 0x26c21f4: 'mov r9, qword ptr [rax]',
 0x26c2442: 'lea rdx, [r15 + r15*4]',
 0x26c244a: 'add rsi, 0x60',
 0x26c244e: 'lea rax, [rax + r15*8 + 8]',
 0x26c246b: 'mov edx, 0x14',
 0x26c2478: 'je 0x26c1fa0',
 0x26c1fa5: 'cmp qword ptr [rsp + 0x40], rax',
 0x26c1faa: 'seta al',
 0x26c1fad: 'sbb al, 0',
 0x26c24ec: 'neg al',
 0x26c24f0: 'mov al, 1',
 0x26a78af: 'call 0x2e35350',
}
BOUNDS = [(0x2e35350,0x2e354ea), (0x26c1f40,0x26c2634), (0x26a7880,0x26a79d4)]

def decode(md, data, address):
    rows = list(md.disasm(data, address, count=1))
    return (rows[0].mnemonic + ' ' + rows[0].op_str).strip() if rows else None

def main():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest() == PIN
    assert capstone.__version__ == '5.0.7'
    path = ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py'
    spec = importlib.util.spec_from_file_location('elf_support', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    image = helper.Image(data)
    _, fdes = helper.eh_frame_records(data, image.sections)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    decoded, functions, calls = {}, [], []
    relocs = image.relocs()
    sections = {s['name']:s for s in image.sections}
    for start,end in BOUNDS:
        assert any(f['start']==start and f['end']==end for f in fdes)
        body = image.get(start,end-start)
        rows = list(md.disasm(body,start))
        assert sum(r.size for r in rows)==len(body)
        functions.append({'start':hex(start),'end':hex(end),'bytes':len(body),
                          'sha256':hashlib.sha256(body).hexdigest()})
        decoded.update({r.address:r for r in rows})
        for r in rows:
            if r.mnemonic != 'call': continue
            call = {'address':hex(r.address),'instruction':r.mnemonic+' '+r.op_str}
            op = r.operands[0]
            if op.type == X86_OP_IMM:
                call['direct_target']=hex(op.imm)
            elif op.type == X86_OP_MEM and op.mem.base==X86_REG_RIP:
                slot=r.address+r.size+op.mem.disp
                relocation=relocs.get(slot)
                assert relocation is not None
                call.update(slot=hex(slot), info=hex(relocation[0]), addend=hex(relocation[1]))
                if relocation[0]&0xffffffff==6:
                    import struct
                    sym=sections['.dynsym']['address']+(relocation[0]>>32)*24
                    off=struct.unpack('<I',image.get(sym,4))[0]
                    name=image.get(sections['.dynstr']['address']+off,100).split(b'\0')[0].decode()
                    call['symbol']=name
            else:
                call['unresolved']='register indirect; memcmp binding checked by prior packet'
            calls.append(call)
    facts=[]
    for address,expected in FACTS.items():
        r=decoded[address]
        assert decode(md,bytes(r.bytes),address)==expected, hex(address)
        # Bypass whole-file hashes for the instruction-pin corruption check.
        bad=bytearray(r.bytes); bad[-1]^=1
        assert decode(md,bytes(bad),address)!=expected, hex(address)
        facts.append([hex(address),r.bytes.hex(),expected])
    assert any(c.get('symbol')=='memcmp' and c['address']=='0x26c2470' for c in calls)
    print(json.dumps({'target_sha256':PIN,'platform':platform.machine(),
        'capstone':capstone.__version__,'functions':functions,'facts':facts,
        'instruction_corruptions_rejected':len(facts),'calls':calls,
        'scope':'static physical-map projection premises; no native execution'},indent=2))

if __name__=='__main__': main()
