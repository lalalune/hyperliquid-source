#!/usr/bin/env python3
"""RE-012 node #115: element type of the startup root vector, and whether the model must build it as RootNodeIp.

Re-derives from the pinned ELF, read as data and never executed:

1. Root arm 0x2addf90..0x2ade011. With a gossip configuration present ([state+0x88] non-null) the guard
   from slot 0x64e73a8 is dereferenced through slot 0x64e73b0, `add rax, 0x10` selects root_node_ips (the
   offset recorded by RE-012-node115-gossip-config-field-types, pinned by digest) and 0x2323340 copies it
   to stack+0xe0. The guard release follows the copy.
2. 0x2323340 (exact FDE) copies four-byte elements with capacity equal to length. Empty input gives
   (0, 1, 0). The failed allocation reports alignment 1 and size 4*len.
3. The root arm logs (0x6059d3, 0x27): "using root node ips", length 19 in the 19 << 1 | 1 encoding.
   Template 0x43099f contains "[root_node_ips: ". Its fourth argument is the copy, formatted by 0x2600010.
4. 0x2600010 -> 0x22f4960 writes "[" and "]" around entries of stride 4 through vtable 0x6433240 (a
   reference: size 8, align 8, fmt relocated to 0x26a0fe0). 0x26a0fe0 writes "Ip", "(" or "(\n", the field
   through 0x25eade0, then ",\n" and ")". 0x25eade0 dereferences and jumps through slot 0x64e1068, a
   relative slot for 0x16885f0, the Ipv4Addr Display qualified by RE-002-node115-address-display-source.
5. Validator arm 0x2ade2d0..0x2ade44f. Collector 0x3d6dc40 writes stack+0xe0. The message is
   (0x605a0b, 0x31): "using validator node ips". Template 0x43460d has no root_node_ips text, and the
   argument list has three entries, none formatted by 0x2600010.
6. Shared tail 0x2ade44f..0x2ade482 stores stack+0xe0..0xf8 to rbx. rbx = state+0x98 is set at 0x2addf9c
   before the arms split, and no instruction in either arm's linear range writes rbx.
7. Stale copy 0x2add838..0x2add884 is an exact-length four-byte copy of state+0xa0/+0xa8 (the +0x98
   vector), with pointer 1 when empty. 0x2add884..0x2add8e6 writes the result as (len, copy, len): the
   capacity word is the spilled +0xa8 length, whatever the source capacity is. The source capacity
   [rbx] (rbx = state+0x98 from 0x2add754) is read once, at 0x2add8a0, to size the source release
   through slot 0x64df4a0. Added after review: the first version pinned only the allocation size.
8. Explicit roots at startup 0x5644fd0 (slot 0x64e74d0): NEG/JNO on the first word, then the
   (cap, ptr, len) words are copied into the configuration at stack+0x128+0x10 without a call or loop.
9. UseLocal 0x2b42262..0x2b422a3 calls the same collector into stack+0x430 and moves its three words.

Linear ranges only: branches that leave a range (0x2ade00b, 0x2ade3b5) are not followed. The shared +0x98
slot is also recorded by RE-012-node115-local-status-round. Corruption controls rerun the checks on
mutated copies of the image and require each to be rejected by the named check.

    python3 research/work-items/RE-012-node115-startup-root-entry-type/verify.py
"""
import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import capstone
from capstone import x86_const

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402  shared #115 image reader, used read-only

FIELDS = ROOT / 'research/work-items/RE-012-node115-gossip-config-field-types/records.json'
FIELDS_SHA256 = 'aafb659ec0f79b8938da7384e3a136a19ce70b4ebd92d6fa56024281b77f6110'


class Reject(Exception):
    pass


def require(ok, check, detail=''):
    if not ok:
        raise Reject(f'{check}: {detail}' if detail else check)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
RIP = re.compile(r'rip ([+-]) (0x[0-9a-f]+)')
RBX = {x86_const.X86_REG_RBX, x86_const.X86_REG_EBX, x86_const.X86_REG_BX, x86_const.X86_REG_BL,
       x86_const.X86_REG_BH}
R15 = {x86_const.X86_REG_R15, x86_const.X86_REG_R15D, x86_const.X86_REG_R15W, x86_const.X86_REG_R15B}
R14 = {x86_const.X86_REG_R14, x86_const.X86_REG_R14D, x86_const.X86_REG_R14W, x86_const.X86_REG_R14B}
RBP = {x86_const.X86_REG_RBP, x86_const.X86_REG_EBP, x86_const.X86_REG_BP, x86_const.X86_REG_BPL}
MEMORY = re.compile(r'\w+ ptr \[([^\]]+)\]')


def decode(image, start, end):
    """Instructions of [start, end) as {va: text}, rip-relative operands made absolute, and their written registers."""
    at = image.offset(start)
    rows, stop, writes = {}, start, {}
    for i in MD.disasm(bytes(image.blob[at:at + end - start]), start):
        text = i.op_str
        m = RIP.search(text)
        if m:
            disp = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
            text = RIP.sub('%#x' % (i.address + i.size + disp), text)
        rows[i.address] = (i.mnemonic + ' ' + text).strip()
        writes[i.address] = set(i.regs_access()[1])
        stop = i.address + i.size
    require(stop == end, 'decode', f'{start:#x}..{end:#x} stops at {stop:#x}')
    return rows, writes


def written(writes, low, high, registers):
    return [va for va, regs in sorted(writes.items()) if low < va < high and regs & registers]


def expect(rows, check, pins):
    for va, text in pins.items():
        require(rows.get(va) == text, check, f'{va:#x} is {rows.get(va)!r}, expected {text!r}')


def data(image, va, size):
    at = image.offset(va)
    return bytes(image.blob[at:at + size])


def cstring(image, va):
    at = image.offset(va)
    return bytes(image.blob[at:image.blob.index(b'\0', at)])


def literal(image, rows, lea, length_insn, check):
    """A (pointer, length) write_str pair: `lea rsi, [p]` then `mov edx, n`."""
    m = re.fullmatch(r'lea rsi, \[(0x[0-9a-f]+)\]', rows.get(lea, ''))
    n = re.fullmatch(r'mov edx, (\d+)', rows.get(length_insn, ''))
    require(m and n, check, f'no literal at {lea:#x}')
    return data(image, int(m.group(1), 16), int(n.group(1)))


def formatters(rows):
    """Argument formatters: `lea rax, [f]` followed by `mov qword ptr [rsp + off], rax`."""
    out, pending = {}, None
    for va in sorted(rows):
        m = re.fullmatch(r'lea rax, \[(0x[0-9a-f]+)\]', rows[va])
        if m:
            pending = int(m.group(1), 16)
            continue
        m = re.fullmatch(r'mov qword ptr \[rsp \+ (0x[0-9a-f]+)\], rax', rows[va])
        if m and pending is not None and 0x80 <= int(m.group(1), 16) < 0xc0:
            out[int(m.group(1), 16)] = pending
        pending = None
    return out


def hexed(mapping):
    return {hex(k): hex(v) for k, v in mapping.items()}


def message(image, rows, lea, length, check):
    m = re.fullmatch(r'lea rax, \[(0x[0-9a-f]+)\]', rows.get(lea, ''))
    n = re.fullmatch(r'mov qword ptr \[rsp \+ 0x178\], (0x[0-9a-f]+)', rows.get(length, ''))
    require(m and n, check, 'message pair')
    word = int(n.group(1), 16)
    require(word & 1 == 1, check, f'length word {word:#x} is not a static string')
    return data(image, int(m.group(1), 16), word >> 1), word


def field_offset():
    raw = FIELDS.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == FIELDS_SHA256, 'field records', 'digest mismatch')
    record = json.loads(raw)
    (field,) = [f for f in record['formatter']['fields_in_call_order'] if f['field'] == 'root_node_ips']
    require(field['size'] == '0x18', 'field records', 'root_node_ips is not three words')
    return int(field['offset'], 16), record['conclusion']['root_node_ips']


def derive(image):
    offset, recorded_type = field_offset()
    facts = {'root_node_ips_offset': hex(offset), 'recorded_type': recorded_type}

    # 1. Root arm: read guard, field selection and copy.
    root, root_writes = decode(image, 0x2addf90, 0x2ade132)
    expect(root, 'root arm', {
        0x2addf95: 'mov rdi, qword ptr [rax + 0x88]',
        0x2addf9c: 'lea rbx, [rax + 0x98]',
        0x2addfa3: 'test rdi, rdi',
        0x2addfb0: 'je 0x2ade2d0',
        0x2addfb6: 'call qword ptr [0x64e73a8]',
        0x2addfd4: 'call qword ptr [0x64e73b0]',
        0x2addfda: f'add rax, {offset:#x}',
        0x2addfde: 'lea r15, [rsp + 0xe0]',
        0x2addfe6: 'mov rdi, r15',
        0x2addfe9: 'mov rsi, rax',
        0x2addfec: 'call 0x2323340',
        0x2addffd: 'lock xadd qword ptr [r12], rax',
    })
    relative = image.relative()
    require(relative.get(0x64e73a8) == 0x5646000 and relative.get(0x64e73b0) == 0x565c340, 'root arm',
            'guard slots')

    # 2. The copy helper.
    require(image.exact_fde(0x2323340) == (0x2323340, 0x23233be), 'copy helper', 'FDE extent')
    helper, _ = decode(image, 0x2323340, 0x23233be)
    expect(helper, 'copy helper', {
        0x232334b: 'mov r12, qword ptr [rsi + 0x10]',
        0x232334f: 'test r12, r12',
        0x2323354: 'mov r15, qword ptr [rsi + 8]',
        0x2323358: 'lea r14, [r12*4]',
        0x2323360: 'mov rdi, r14',
        0x2323363: 'call qword ptr [0x64df480]',
        0x232336e: 'mov qword ptr [rbx], r12',
        0x2323371: 'mov qword ptr [rbx + 8], rax',
        0x2323375: 'mov rdi, rax',
        0x2323378: 'mov rsi, r15',
        0x232337b: 'mov rdx, r14',
        0x232337e: 'call qword ptr [0x64df508]',
        0x2323384: 'mov qword ptr [rbx + 0x10], r12',
        0x232338a: 'mov qword ptr [rbx], 0',
        0x2323391: 'mov qword ptr [rbx + 8], 1',
        0x2323399: 'mov qword ptr [rbx + 0x10], 0',
        0x23233b0: 'mov edi, 1',
        0x23233b5: 'mov rsi, r14',
        0x23233b8: 'call qword ptr [0x64df498]',
    })
    imports = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot == 0x64df508}
    require(imports.get(0x64df508, (0,))[0] == 6, 'copy helper', 'slot 0x64df508 is not GLOB_DAT')
    dynsym, dynstr = image.named['.dynsym'], image.named['.dynstr']
    name_at = int.from_bytes(data(image, dynsym['address'] + 24 * imports[0x64df508][1], 4), 'little')
    require(cstring(image, dynstr['address'] + name_at) == b'memcpy', 'copy helper', 'memcpy import')
    require(relative.get(0x64df480) == 0x6355830, 'copy helper', 'allocation slot')

    # 3. Root-arm WARN line.
    text, word = message(image, root, 0x2ade081, 0x2ade090, 'root log')
    require(text == b'using root node ips' and word == 0x27, 'root log', repr(text))
    expect(root, 'root log', {
        0x2ade09c: 'mov qword ptr [rsp + 0x120], r15',
        0x2ade0f9: 'lea rax, [rsp + 0x120]',
        0x2ade101: 'mov qword ptr [rsp + 0xb0], rax',
        0x2ade118: 'lea rdi, [0x43099f]',
        0x2ade11f: 'lea rsi, [rsp + 0x80]',
        0x2ade127: 'call qword ptr [0x64e0ae8]',
        0x2ade12d: 'jmp 0x2ade44f',
    })
    clobbered = written(root_writes, 0x2addfde, 0x2ade09c, R15)
    require(not clobbered, 'root log', 'r15 written at ' + ', '.join(map(hex, clobbered)))
    root_formatters = formatters({va: t for va, t in root.items() if va >= 0x2ade081})
    require(root_formatters == {0x88: 0x2e41fb0, 0x98: 0x24a7c50, 0xa8: 0x2600610, 0xb8: 0x2600010},
            'root log', f'formatters {hexed(root_formatters)}')
    template = cstring(image, 0x43099f)
    require(b' WARN >>> ' in template and template.endswith(b']\n\n'), 'root log', repr(template))
    require(template.count(b'[root_node_ips: ') == 1, 'root log', repr(template))
    facts['root_log'] = {'message': text.decode(), 'template': template.decode('latin-1')}

    # 4. Entry Debug chain.
    require(image.exact_fde(0x2600010) == (0x2600010, 0x2600088), 'entry debug', 'wrapper FDE')
    wrapper, _ = decode(image, 0x2600010, 0x2600088)
    expect(wrapper, 'entry debug', {0x2600027: 'lea rax, [0x22f4960]'})
    require(image.exact_fde(0x22f4960) == (0x22f4960, 0x22f4a2d), 'entry debug', 'list FDE')
    listing, _ = decode(image, 0x22f4960, 0x22f4a2d)
    expect(listing, 'entry debug', {
        0x22f4974: 'mov r12, qword ptr [rax + 8]',
        0x22f4978: 'mov r13, qword ptr [rax + 0x10]',
        0x22f49ab: 'shl r13, 2',
        0x22f49af: 'lea rbx, [0x6433240]',
        0x22f49d0: 'mov qword ptr [rsp + 0x10], r12',
        0x22f49d5: 'add r12, 4',
        0x22f49e4: 'add r13, -4',
    })
    require(literal(image, listing, 0x22f4987, 0x22f498e, 'entry debug') == b'[', 'entry debug', 'open')
    require(literal(image, listing, 0x22f4a0c, 0x22f4a13, 'entry debug') == b']', 'entry debug', 'close')
    vtable = [int.from_bytes(data(image, 0x6433240 + 8 * k, 8), 'little') for k in range(4)]
    require(vtable[:3] == [0, 8, 8] and 0x6433240 not in relative, 'entry debug', f'vtable {vtable}')
    require(relative.get(0x6433258) == 0x26a0fe0, 'entry debug', 'vtable fmt slot')
    require(image.exact_fde(0x26a0fe0) == (0x26a0fe0, 0x26a1108), 'entry debug', 'entry FDE')
    entry, _ = decode(image, 0x26a0fe0, 0x26a1108)
    pieces = [literal(image, entry, lea, n, 'entry debug') for lea, n in
              ((0x26a1003, 0x26a100a), (0x26a1032, 0x26a1039), (0x26a1069, 0x26a1070),
               (0x26a10d8, 0x26a10df), (0x26a10ef, 0x26a10f6))]
    require(pieces == [b'Ip', b'(', b'(\n', b',\n', b')'], 'entry debug', f'pieces {pieces}')
    expect(entry, 'entry debug', {
        0x26a102b: 'test byte ptr [r15 + 0x12], 0x80',
        0x26a1050: 'call 0x25eade0',
        0x26a10c1: 'call 0x25eade0',
    })
    require(image.exact_fde(0x25eade0) == (0x25eade0, 0x25eade9), 'entry debug', 'field FDE')
    field, _ = decode(image, 0x25eade0, 0x25eade9)
    expect(field, 'entry debug', {0x25eade0: 'mov rdi, qword ptr [rdi]',
                                  0x25eade3: 'jmp qword ptr [0x64e1068]'})
    require(relative.get(0x64e1068) == 0x16885f0, 'entry debug', 'Ipv4Addr Display slot')
    facts['entry_debug'] = [p.decode() for p in pieces]

    # 5. Validator arm.
    validator, validator_writes = decode(image, 0x2ade2d0, 0x2ade482)
    expect(validator, 'validator arm', {
        0x2ade33e: 'lea rdi, [rsp + 0xe0]',
        0x2ade34e: 'call 0x3d6dc40',
        0x2ade43a: 'lea rdi, [0x43460d]',
        0x2ade441: 'lea rsi, [rsp + 0x80]',
        0x2ade449: 'call qword ptr [0x64e0ae8]',
    })
    text, word = message(image, validator, 0x2ade3ca, 0x2ade3d9, 'validator arm')
    require(text == b'using validator node ips' and word == 0x31, 'validator arm', repr(text))
    validator_formatters = formatters({va: t for va, t in validator.items() if 0x2ade3ca <= va < 0x2ade44f})
    require(validator_formatters == {0x88: 0x2e41fb0, 0x98: 0x24a7c50, 0xa8: 0x2600610},
            'validator arm', f'formatters {hexed(validator_formatters)}')
    require(not any('0x2600010' in t for t in validator.values()), 'validator arm', 'vector formatter')
    template = cstring(image, 0x43460d)
    require(b' WARN >>> ' in template and b'root_node_ips' not in template, 'validator arm', repr(template))
    require(image.exact_fde(0x3d6dc40) == (0x3d6dc40, 0x3d6e05c), 'validator arm', 'collector FDE')
    facts['validator_log'] = {'message': text.decode(), 'template': template.decode('latin-1')}

    # 6. Shared tail and the +0x98 slot.
    expect(validator, 'shared tail', {
        0x2ade44f: 'mov rsi, qword ptr [rsp + 0x20]',
        0x2ade46b: 'mov rax, qword ptr [rsp + 0xf0]',
        0x2ade473: 'mov qword ptr [rbx + 0x10], rax',
        0x2ade477: 'movups xmm0, xmmword ptr [rsp + 0xe0]',
        0x2ade47f: 'movups xmmword ptr [rbx], xmm0',
    })
    late = written(root_writes, 0x2addf9c, 0x2ade132, RBX) + written(validator_writes, 0x2ade2d0 - 1, 0x2ade482, RBX)
    require(not late, 'shared tail', 'rbx written at ' + ', '.join(map(hex, late)))
    require(image.fde(0x2add838) == image.fde(0x2ade34e) == image.fde(0x2addf9c), 'shared tail', 'one FDE')

    # 7. Stale copy of the +0x98 vector. The result triple is (len, copy, len): the capacity word comes
    #    from the +0xa8 length, and the +0x98 capacity word is read once, to size the source release.
    #    0x2add754 is where both stale branches set rbx = state + 0x98 (RE-012-node115-gossip-join-roots).
    stale, stale_writes = decode(image, 0x2add754, 0x2add8e6)
    expect(stale, 'stale copy', {
        0x2add754: 'add rbx, 0x98',
        0x2add838: 'mov rax, qword ptr [rsp + 0x10]',
        0x2add83d: 'mov rbp, qword ptr [rax + 0xa8]',
        0x2add844: 'test rbp, rbp',
        0x2add849: 'mov r13, qword ptr [rax + 0xa0]',
        0x2add850: 'lea r14, [rbp*4]',
        0x2add858: 'mov rdi, r14',
        0x2add85b: 'call qword ptr [0x64df480]',
        0x2add86a: 'mov r15, rax',
        0x2add86d: 'mov rdi, rax',
        0x2add870: 'mov rsi, r13',
        0x2add873: 'mov rdx, r14',
        0x2add876: 'call qword ptr [0x64df508]',
        0x2add87e: 'mov r15d, 1',
        0x2add884: 'mov qword ptr [rsp + 0x1f0], rbp',
        0x2add8a0: 'mov rsi, qword ptr [rbx]',
        0x2add8a6: 'mov rbx, qword ptr [rsp + 0x10]',
        0x2add8ad: 'mov rdi, qword ptr [rbx + 0xa0]',
        0x2add8b4: 'shl rsi, 2',
        0x2add8ba: 'call qword ptr [0x64df4a0]',
        0x2add8c4: 'mov r14, qword ptr [rsp + 0x1f0]',
        0x2add8cc: 'mov rax, qword ptr [rsp + 0x208]',
        0x2add8d4: 'mov qword ptr [rax], r14',
        0x2add8d7: 'mov qword ptr [rax + 8], r15',
        0x2add8db: 'mov qword ptr [rax + 0x10], r14',
    })
    require(root[0x2addf90] == 'mov rax, qword ptr [rsp + 0x10]', 'stale copy', 'state pointer')
    require(relative.get(0x64df4a0) == 0x635de30, 'stale copy', 'release slot')
    exits = {va: t for va, t in stale.items() if va >= 0x2add838 and t.startswith('j')}
    require(exits == {0x2add847: 'je 0x2add87e', 0x2add864: 'je 0x2ade696', 0x2add87c: 'jmp 0x2add884',
                      0x2add8ab: 'je 0x2add8c0', 0x2add8e1: 'jmp 0x2adfcfd'}, 'stale copy', f'branches {exits}')
    for register, low, high, allowed in ((RBX, 0x2add754, 0x2add8a6, []), (RBP, 0x2add83d, 0x2add899, []),
                                         (R15, 0x2add86a, 0x2add8e6, [0x2add87e]),
                                         (R14, 0x2add8c4, 0x2add8e6, [])):
        found = written(stale_writes, low, high, register)
        require(found == allowed, 'stale copy', 'register written at ' + ', '.join(map(hex, found)))
    spills = [va for va, t in stale.items() if va >= 0x2add838 and t.startswith('mov qword ptr [rsp + 0x1f0]')]
    require(spills == [0x2add884], 'stale copy', f'stack+0x1f0 written at {spills}')
    # Every memory operand of the copy that is neither a stack slot nor an absolute (rip-made) slot.
    census = {}
    for va, t in stale.items():
        found = [m.group(0) for m in MEMORY.finditer(t) if not m.group(1).startswith(('rsp', '0x'))]
        if va >= 0x2add838 and found:
            census[va] = ', '.join(found)
    require(census == {0x2add83d: 'qword ptr [rax + 0xa8]', 0x2add849: 'qword ptr [rax + 0xa0]',
                       0x2add8a0: 'qword ptr [rbx]', 0x2add8ad: 'qword ptr [rbx + 0xa0]', 0x2add8c0: 'byte ptr [rbp]',
                       0x2add8d4: 'qword ptr [rax]', 0x2add8d7: 'qword ptr [rax + 8]',
                       0x2add8db: 'qword ptr [rax + 0x10]'}, 'stale copy',
            'memory operands ' + ', '.join(f'{va:#x} {text}' for va, text in census.items()))
    facts['stale_result'] = '(len [state+0xa8], copy, len); [state+0x98] only sizes the source release'

    # 8. Explicit roots move into the configuration.
    require(relative.get(0x64e74d0) == 0x5644fd0, 'explicit move', 'startup slot')
    entry_block, _ = decode(image, 0x5644fe1, 0x5645002)
    expect(entry_block, 'explicit move', {
        0x5644feb: 'mov rbx, qword ptr [rdx]',
        0x5644fee: 'mov rax, rbx',
        0x5644ff1: 'neg rax',
        0x5644ffc: 'jno 0x56453e4',
    })
    moved, _ = decode(image, 0x56453e4, 0x5645449)
    base = 0x128
    expect(moved, 'explicit move', {
        0x56453e4: f'lea rsi, [rsp + {base:#x}]',
        0x56453ec: 'mov rax, qword ptr [rdx + 0x10]',
        0x56453f0: f'mov qword ptr [rsp + {base + offset + 0x10:#x}], rax',
        0x56453f8: 'movups xmm0, xmmword ptr [rdx]',
        0x56453fb: f'movups xmmword ptr [rsp + {base + offset:#x}], xmm0',
        0x5645408: 'mov qword ptr [rsi], rcx',
        0x5645441: f'lea r12, [rsp + {base:#x}]',
    })
    require(not any(t.startswith(('call', 'j')) for t in moved.values()), 'explicit move', 'call or branch')

    # 9. UseLocal collector handoff.
    local, _ = decode(image, 0x2b42262, 0x2b422a3)
    expect(local, 'use local', {
        0x2b4226a: 'lea rdi, [rsp + 0x430]',
        0x2b42277: 'call 0x3d6dc40',
        0x2b42280: 'mov rax, qword ptr [rsp + 0x430]',
        0x2b42288: 'mov qword ptr [rsp + 0x10], rax',
        0x2b4228d: 'mov rax, qword ptr [rsp + 0x438]',
        0x2b42295: 'mov r12, qword ptr [rsp + 0x440]',
        0x2b422a0: 'mov rbp, rax',
    })
    return facts


def rela_entry(image, slot):
    rela = image.named['.rela.dyn']
    for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
        if int.from_bytes(image.blob[at:at + 8], 'little') == slot:
            return at
    raise Reject(f'no relocation for {slot:#x}')


def mutated(image, patches):
    blob = bytearray(image.blob)
    for va, raw in patches:
        at = va if va < 0 else image.offset(va)
        blob[abs(at):abs(at) + len(raw)] = raw
    out = copy.copy(image)
    out.blob = bytes(blob)
    out.relative_map = None
    return out


def rel(target, next_va):
    return (target - next_va).to_bytes(4, 'little', signed=True)


def controls(image):
    """(name, patches, check expected to reject). A negative address is a file offset."""
    vtable_addend = -(rela_entry(image, 0x6433258) + 16)
    field_addend = -(rela_entry(image, 0x64e1068) + 16)
    return [
        ('root arm selects reserved_peer_ips (+0x28)', [(0x2addfdd, b'\x28')], 'root arm'),
        ('copy helper stride 8', [(0x232335b, b'\xe5')], 'copy helper'),
        ('copy helper empty pointer 8', [(0x2323395, b'\x08')], 'copy helper'),
        ('root message length 20', [(0x2ade098, b'\x29')], 'root log'),
        ('root vector formatted as the message', [(0x2ade10c, rel(0x2600610, 0x2ade110))], 'root log'),
        ('r15 reloaded before the log', [(0x2ade011, bytes.fromhex('4c8d7c2420909090'))], 'root log'),
        ('entry name Iq', [(0x5f3edf, b'q')], 'entry debug'),
        ('list stride 8', [(0x22f49d8, b'\x08')], 'entry debug'),
        ('vtable fmt moved by one byte', [(vtable_addend, (0x26a0fe1).to_bytes(8, 'little'))], 'entry debug'),
        ('field Display slot redirected', [(field_addend, (0x16884d0).to_bytes(8, 'little'))], 'entry debug'),
        ('validator formats the vector', [(0x2ade42e, rel(0x2600010, 0x2ade432))], 'validator arm'),
        ('validator message length 25', [(0x2ade3e1, b'\x33')], 'validator arm'),
        ('validator arm writes rbx', [(0x2ade339, bytes.fromhex('4c89f39090'))], 'shared tail'),
        ('tail stores xmm1', [(0x2ade481, b'\x0b')], 'shared tail'),
        ('stale copy stride 8', [(0x2add853, b'\xed')], 'stale copy'),
        ('stale result capacity word from rsi', [(0x2add8d4, b'\x48')], 'stale copy'),
        ('extra source read through rbx after the copy', [(0x2add894, bytes.fromhex('488b431090'))], 'stale copy'),
        ('explicit roots stored at +0x18', [(0x56453ff, b'\x40')], 'explicit move'),
        ('collector result length from +0x448', [(0x2b42299, b'\x48')], 'use local'),
    ]


def main():
    image = x.load_image()
    facts = derive(image)
    print(json.dumps(facts, indent=1, sort_keys=True))
    rejected = 0
    for name, patches, check in controls(image):
        try:
            derive(mutated(image, patches))
        except Reject as err:
            require(str(err).startswith(check), 'control', f'{name} rejected by {err}')
            print(f'control rejected: {name}: {err}')
            rejected += 1
            continue
        raise Reject(f'control accepted: {name}')
    print(f'VERIFIED: startup root entries, {rejected} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except (Reject, x.EvidenceError) as err:
        print(f'FAIL: {err}')
        sys.exit(1)
