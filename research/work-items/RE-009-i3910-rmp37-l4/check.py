#!/usr/bin/env python3
"""Static #115 FileSnapshotRequest witnesses and optional frozen report check."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs

here = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
parser.add_argument('--root', type=Path, default=here.parents[2])
parser.add_argument('--export', type=Path)
args = parser.parse_args()
root = args.root.resolve()
sys.dont_write_bytecode = True
sys.path.insert(0, str(root / 'tools'))
import unwind_compare_115 as u
from unwind_compare_115 import require

target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
require(u.SHA256 == target, 'target digest')
image = u.load_target()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
result = {'node115': target, 'frames': {}, 'branches': {}, 'operands': {}, 'literals': {}}
seen = {}


def section(key, a, n):
    i = image._offset(key, a)
    return image.data[i:i+n]


sec = image.secs['.rela.dyn']
dynamic = {k: v for k, kind, v in struct.iter_unpack(
    '<QQq', section('.rela.dyn', sec['address'], sec['size'])) if kind == 8}


def decode(start):
    if start not in seen:
        end = image.fdes[start]['end']
        body = image.body(start, end-start)
        ins = list(decoder.disasm(body, start))
        require(ins[-1].address+ins[-1].size == end, 'complete FDE')
        result['frames'][hex(start)] = [hex(end), hashlib.sha256(body).hexdigest()]
        seen[start] = {i.address-start: i for i in ins}
    return seen[start]


def field(start, off):
    matches = []
    for i in decode(start).values():
        for op in i.operands:
            if (op.type == cs.CS_OP_IMM and i.mnemonic == 'call' and
                    i.address+i.imm_offset == start+off):
                matches.append((i, op.imm))
            if (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP and
                    i.address+i.disp_offset == start+off):
                matches.append((i, i.address+i.size+op.mem.disp))
    (i, dest), = matches
    result['operands'][hex(start+off)] = [i.bytes.hex(), hex(dest)]
    return dest


def literal(addr, message):
    require(section('.rodata', addr, len(message)) == message, 'literal')
    result['literals'][hex(addr)] = message.hex()


entry, variant, l4 = 0x273ebc0, 0x1fb58f0, 0x1fba100
require(field(entry, 159) == variant and field(variant, 1893) == field(variant, 2568) == l4,
        'nested request caller')
literal(field(entry, 34), b'internally tagged enum NodeInfoRequest')
literal(field(variant, 1759), b'internally tagged enum FileSnapshotRequest')
literal(field(variant, 2269), b'FileSnapshotRequestreferrerStatesl4Snapshots')
packet = root/'research/work-items/RE-009-i3910-archive-decoders'
body = image.body(l4, image.fdes[l4]['end']-l4)
require(len(body) == 4576 and body == (packet/'placed.bin').read_bytes()[14238:18814],
        'complete previously linked L4 decoder')
ins = decode(l4)
for k, expr in {
    131: 'mov rbx, qword ptr [rsi + 0x10]', 135: 'mov r14, qword ptr [rsi + 0x18]',
    139: 'mov r12, r14', 142: 'shl r12, 5', 146: 'add r12, rbx',
    178: 'test r14, r14', 181: 'je 0x1fba1cb', 220: 'xor edi, edi',
    2369: 'cmp r14, 1', 2373: 'je 0x1fbaa5c', 2375: 'lea r13, [rbx + 0x40]',
    2410: 'mov edi, 1', 3005: 'movabs rcx, 0x8000000000000002',
    3023: 'lea rdx, [rcx - 2]', 3038: 'cmp r14, 2', 3042: 'je 0x1fbacf9',
    3044: 'lea r13, [rbx + 0x60]', 3065: 'cmp r13, r12', 3068: 'je 0x1fbaf65',
    3676: 'cmp r13, r12', 3679: 'jne 0x1fbad02', 3690: 'xor eax, eax',
    3695: 'mov qword ptr [r15], rdx', 3706: 'mov byte ptr [r15 + 0x18], bpl',
    3710: 'mov byte ptr [r15 + 0x19], sil', 3714: 'mov byte ptr [r15 + 0x1a], al',
    3728: 'sub r12, r13', 3734: 'je 0x1fbaf16', 3740: 'shr r12, 5',
    3749: 'add r12, rax', 3769: 'mov rdi, r12',
}.items():
    i = ins[k]
    require(i.mnemonic+' '+i.op_str == expr, f'control path {k}')
    result['branches'][hex(i.address)] = [i.bytes.hex(), expr]
require(field(l4, 1801) == field(l4, 3461) == 0x2009c20, 'map and sequence coin')
require(field(l4, 223) == field(l4, 2416) == field(l4, 3773) == 0x2cf1300, 'length paths')
desc = field(l4, 209)
require(desc == field(l4, 2399) and field(l4, 216) == field(l4, 2406), 'length diagnostics')
message = b'struct variant FileSnapshotRequest::L4Snapshots with 4 elements'
require(struct.unpack('<Q', section('.data.rel.ro', desc+8, 8))[0] == len(message), 'descriptor length')
literal(dynamic[desc], message)
fmt = dynamic[field(l4, 3760)+24]
literal(field(fmt, 62), b'\xc0\x15 elements in sequence\0')
require(fmt == 0x5c4ef80, 'sequence expected formatter')
for k, text in [(2171, b'includeUsers'), (2474, b'includeTriggerOrders'),
                (3900, b'includeL4Details'), (3914, b'coin'),
                (3983, b'\x11duplicate field ')]:
    literal(field(l4, k), text)
require(field(l4, 2214) == field(l4, 2517), 'missing field template')
require(field(l4, 2224) == field(l4, 2527) == field(l4, 3993), 'JSON custom error')
summary = (json.dumps(result, indent=1, sort_keys=True)+'\n').encode()
if args.export:
    args.export.write_bytes(summary)
else:
    require(summary == (here/'target.json').read_bytes(), 'target evidence drift')
print('PASS', target, 'full 4576-byte L4 caller, both nested calls and three length failures')
print('PASS', len(result['branches']), 'control instructions', len(result['operands']), 'operand checks',
      len(result['literals']), 'literals')
print('SHA256', hashlib.sha256(summary).hexdigest())
