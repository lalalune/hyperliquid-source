#!/usr/bin/env python3
"""Static #115 spot quantity contract. Never executes captured instructions."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE, END = 0x5a31640, 0x5a321b9
TWIN = 0x5a32be0
# Selected contract: unsigned threshold including overflow, ceil minimum,
# bound ordering, terminal rounding bypass and defined output stores.
FACTS = {
 0x5a31a2e: ('mov', 'rcx, qword ptr [rax + 0x30]'),
 0x5a31a37: ('mov', 'rcx, qword ptr [rax + 0x40]'),
 0x5a31a43: ('mov', 'rcx, qword ptr [rax + 8]'),
 0x5a31e21: ('sub', 'r12, rax'),
 0x5a31e24: ('jb', '0x5a32175'),
 0x5a31e2a: ('sub', 'rbp, rax'),
 0x5a31e5b: ('mul', 'rbp'),
 0x5a31e5e: ('seto', 'cl'),
 0x5a31e61: ('mov', 'edx, 0xb2d05e00'),
 0x5a31e66: ('cmp', 'rax, rdx'),
 0x5a31e69: ('seta', 'al'),
 0x5a31e6c: ('or', 'al, cl'),
 0x5a31e6e: ('je', '0x5a3211a'),
 0x5a31e74: ('cmp', 'rdi, 0x47868c00'),
 0x5a31e7b: ('ja', '0x5a31e8a'),
 0x5a31e7d: ('mov', 'eax, 0x47868c00'),
 0x5a31e84: ('div', 'edi'),
 0x5a31e8a: ('mov', 'edx, 0x47868c00'),
 0x5a31e8f: ('xor', 'ecx, ecx'),
 0x5a31e96: ('cmp', 'rdx, 1'),
 0x5a31e9a: ('sbb', 'rcx, -1'),
 0x5a31f1d: ('mov', 'edx, 3'),
 0x5a31f22: ('mul', 'rdx'),
 0x5a31f25: ('jo', '0x5a31f2a'),
 0x5a31f5d: ('inc', 'rsi'),
 0x5a31f67: ('cmovne', 'rbp, rsi'),
 0x5a31f6e: ('cmovae', 'rbp, r12'),
 0x5a31f75: ('cmova', 'rbp, rcx'),
 0x5a31f7c: ('cmovb', 'rbp, r8'),
 0x5a31f85: ('jae', '0x5a320af'),
 0x5a32103: ('div', 'rcx'),
 0x5a3210e: ('mul', 'rcx'),
 0x5a3211a: ('test', 'rbp, rbp'),
 0x5a3211d: ('je', '0x5a32175'),
 0x5a32137: ('mov', 'qword ptr [rcx], 1'),
 0x5a3213e: ('mov', 'qword ptr [rcx + 8], rbp'),
 0x5a3214a: ('mov', 'qword ptr [rcx + 0x20], rdi'),
 0x5a3218a: ('call', '0x5a13f70'),
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def selected(body):
    ins = {i.address: i for i in md.disasm(body, BASE)}
    for va, expected in FACTS.items():
        i = ins.get(va)
        assert i and (i.mnemonic, i.op_str) == expected, (hex(va), expected, None if i is None else (i.mnemonic, i.op_str))
    return ins

def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest() == PIN
    secs = sections(data)
    def read(va, n):
        s = next(s for s in secs if s['type'] != 8 and s['address'] <= va and va+n <= s['address']+s['size'])
        off = s['offset'] + va - s['address']
        return data[off:off+n]
    _, fdes = eh_frame_records(data, secs)
    bounds = {r['start']: r['end'] for r in fdes}
    assert bounds[BASE] == END and bounds[TWIN] == TWIN + END-BASE
    body = read(BASE, END-BASE)
    ins = selected(body)
    assert sum(i.size for i in ins.values()) == len(body)
    # Comparing decoded twins resolves every RIP data/indirect-call operand
    # and every branch target; only the explicitly different advance target varies.
    def normalized(base):
        result=[]
        for i in md.disasm(read(base, END-BASE),base):
            ops=[]
            for o in i.operands:
                if o.type == X86_OP_IMM and (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)):
                    dest=o.imm
                    ops.append(('target', dest-base if base<=dest<base+END-BASE else dest))
                elif o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                    ops.append(('rip', i.address+i.size+o.mem.disp, o.size))
                else:
                    ops.append(('operand', o.type, o.size, o.reg if o.type == 1 else o.imm if o.type == 2 else (o.mem.base,o.mem.index,o.mem.scale,o.mem.disp)))
            result.append((i.mnemonic,ops))
        return result
    a,b=normalized(BASE),normalized(TWIN)
    assert len(a)==len(b)==666
    diffs=[(n,x,y) for n,(x,y) in enumerate(zip(a,b)) if x!=y]
    assert len(diffs)==1 and diffs[0][1]==('call',[('target',0x5a13f70)]) and diffs[0][2]==('call',[('target',0x5a14c30)])
    # Semantic controls bypass the authenticated-file digest and FDE checks.
    mutants={
        'perp_threshold': (0x5a31e62, struct.pack('<I',30_000_000)),
        'perp_minimum': (0x5a31e7e, struct.pack('<I',12_000_000)),
        'inclusive_threshold': (0x5a31e6a,b'\x93'),
        'ignore_product_overflow': (0x5a31e6c,b'\x30\xc8'),
        'floor_minimum': (0x5a31e9a,b'\x90'*4),
        'round_terminal': (0x5a31f86,b'\x87'),
        'wrong_advance': (0x5a3218b,struct.pack('<i',0x5a145d0-0x5a3218f)),
    }
    for label,(va,replacement) in mutants.items():
        changed=bytearray(body); changed[va-BASE:va-BASE+len(replacement)]=replacement
        try: selected(changed)
        except AssertionError: pass
        else: raise AssertionError('undetected '+label)
    relsec=next(s for s in secs if s['name']=='.rela.dyn')
    relocs={}
    for off in range(relsec['offset'],relsec['offset']+relsec['size'],24):
        slot,info,addend=struct.unpack_from('<QQq',data,off)
        relocs[slot]=(info&0xffffffff,addend)
    calls=[]
    for i in ins.values():
        if i.mnemonic=='call':
            if i.operands[0].type==X86_OP_IMM:
                calls.append({'site':hex(i.address),'direct':hex(i.operands[0].imm)})
            elif i.operands[0].mem.base==X86_REG_RIP:
                slot=i.address+i.size+i.operands[0].mem.disp
                calls.append({'site':hex(i.address),'slot':hex(slot),'relocation':relocs.get(slot)})
    assert all(int(c['direct'],16) in bounds for c in calls if 'direct' in c)
    assert relocs[0x64e8680]==(8,0x63effe0)
    assert relocs[0x64e0fd0]==(8,0x63f0210)
    result={'target_sha256':PIN,'capstone':capstone.__version__,
        'ranges':[{'start':hex(x),'end':hex(x+len(body)),'sha256':hashlib.sha256(read(x,len(body))).hexdigest()} for x in (BASE,TWIN)],
        'raw_twin_equal_bytes':sum(x==y for x,y in zip(body,read(TWIN,len(body)))),
        'raw_twin_total_bytes':len(body),'selected_facts':len(FACTS),'twin_instructions':len(a),'twin_differences':diffs,
        'rejected_controls':list(mutants),'calls':calls,
        'facts':[{'va':hex(va),'bytes':ins[va].bytes.hex(),'instruction':' '.join(expected)} for va,expected in FACTS.items()]}
    print(json.dumps(result,indent=2))
if __name__=='__main__': main()
