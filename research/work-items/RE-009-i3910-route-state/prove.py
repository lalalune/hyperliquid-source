#!/usr/bin/env python3
"""Read-only, static #115 evidence for the three EVM database routes."""
import io
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone as cs
from capstone import x86
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("Use Python without -O")

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(raw).hexdigest() == SHA
elf = ELFFile(io.BytesIO(raw))
assert elf['e_machine'] == 'EM_X86_64'
sections = {s.name: s for s in elf.iter_sections()}
text = sections['.text'].data()
base = sections['.text']['sh_addr']
ro = sections['.rodata']
dyn = sections['.dynsym']
rel = {a: v if t == 8 else dyn.get_symbol(t >> 32).name
       for a, t, v in struct.iter_unpack('<QQq', sections['.rela.dyn'].data())}
decode = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decode.detail = True
routers = {21: 0x57c58d0, 22: 0x57c6110, 23: 0x57c5cf0}
puts = {21: 0x57c5120, 22: 0x57c49f0, 23: 0x5828a30}
bodies = {0x51cf360, 0x5b57a00, 0x51fc3e0, 0x5b57860, 0x1546700, 0x1546000,
          0x2aeaef0, 0x2cb6500, 0x232e7d0, 0x5a6bfb0, 0x548ce30, 0x567bd50,
          0x4fcb590, 0x56186c0, 0x5a06600, 0x5486720, 0x5601e50,
          0x4e39e40, 0x4e3a980, 0x4e3ab60, 0x4e3c1e0,
          *routers.values(), *puts.values()}
fde = {f['start']: f for f in eh_frame_records(raw)[1] if f['start'] in bodies}
assert fde.keys() == bodies
records = [f'Linux node #115 {SHA}', 'FDE-start exclusive-end FDE-address body-sha256']
ops, picked = {}, set()
for pc, f in sorted(fde.items()):
    data = text[pc - base:f['end'] - base]
    run = list(decode.disasm(data, pc))
    assert run[-1].address + run[-1].size == f['end']
    ops.update((i.address, i) for i in run)
    records.append(f"{pc:x} {f['end']:x} {f['fde']:x} {sha256(data).hexdigest()}")


def literal(a, expected):
    off = ro['sh_offset'] + a - ro['sh_addr']
    assert ro['sh_addr'] <= a <= ro['sh_addr'] + ro['sh_size'] - len(expected)
    assert raw[off:off + len(expected)] == expected
    records.append(f'{a:x} {expected!r}')


def at(a, *patterns):
    """Require these exact consecutive Capstone instructions."""
    for pattern in patterns:
        i = ops[a]
        s = f'{i.mnemonic} {i.op_str}'.rstrip()
        assert s == pattern, (hex(a), s, pattern)
        picked.add(a)
        a += i.size
    return a


def slot(a, name, addr, dest=None):
    i = ops[a]
    assert i.mnemonic == name
    assert i.operands[-1].type == x86.X86_OP_MEM and i.operands[-1].mem.base == x86.X86_REG_RIP
    assert i.address + i.size + i.disp == addr
    if dest is not None:
        assert rel[addr] == dest
    picked.add(a)


def direct_refs():
    # Scan every byte alignment, including outside the selected FDEs. Reject
    # even a spurious additional encoded candidate in this particular image.
    expect = {0x2aec025: 0x64e7428, 0x2cb7645: 0x64e7428, 0x56048c2: 0x64ebc40,
              0x51d04e1: routers[23], 0x51d04f9: 0x5b57a00, 0x5b57a26: routers[21],
              0x5b57a3b: routers[22], 0x51fc420: 0x5b57860, 0x5b57909: puts[22],
              0x5b57973: puts[21], 0x5b579af: puts[23]}
    targets = {0x51cf360, 0x51fc3e0, *expect.values()}
    assert {s: t for s, t in rel.items() if t in targets} == {
        0x64e7428: 0x51cf360, 0x64ebc40: 0x51fc3e0}
    found = {}
    for m in re.finditer(rb'(?=[\xe8\xe9]|\xff[\x15\x25])', text):
        p = m.start()
        n = p + (2 if text[p] == 255 else 1)
        if n + 4 <= len(text):
            t = base + n + 4 + struct.unpack_from('<i', text, n)[0]
            if t in targets:
                found[base + p] = t
    assert found == expect
    for a, t in expect.items():
        if t in rel:
            slot(a, 'call', t)
        else:
            at(a, f'call {t:#x}')


def route(k):
    a = routers[k]
    at(a + 0x11, 'mov ebp, esi', 'mov byte ptr [rsp + 0xb], bpl', 'movzx r15d, bpl',
       'xor r13d, r13d', 'mov r14, rdx', 'mov rbx, rdi', 'mov eax, 0x31ffeff',
       'bt eax, r15d', f'jae {a+0x65:#x}')
    at(a + 0x65, 'mov eax, 0xe00100', 'bt eax, r15d', f'jae {a+0x2fb:#x}', 'mov r13b, 1')
    assert not 0x31ffeff >> k & 1 and 0xe00100 >> k & 1
    slot(a + 0x77, 'mov', 0x64f01d8)
    at(a + 0x7d, 'test eax, eax', f'je {a+0x3a:#x}')
    at(a + 0x3a, 'cmp bpl, 0x14', f'ja {a+0xcc:#x}', 'mov qword ptr [rsp + 0x40], 0',
       'mov qword ptr [rsp + 0x50], 0', 'mov eax, 1', 'mov dword ptr [rsp + 0xc], 0',
       f'jmp {a+0xd4:#x}')
    slot(a + 0xbc, 'call', 0x64df9f0, 0x5c87d50)
    at(a + 0xc2, 'cmp bpl, 0x14', f'jbe {a+0x44:#x}', 'mov al, 1',
       'mov dword ptr [rsp + 0xc], eax', 'xor eax, eax', 'mov qword ptr [rsp + 0x38], rax')
    assert k > ops[a+0xc2].operands[1].imm == ops[a+0x3a].operands[1].imm
    slot(a + 0xd9, 'lea', 0x64b1038)
    at(a + 0xe0, 'mov r12, qword ptr [rax + r15*8]', 'mov edi, 2')
    assert rel[0x64b1038 + 8*k] == 0x936108 + 2*k
    literal(0x936108 + 2*k, {21: b'Et', 22: b'En', 23: b'Eb'}[k])
    at(a + 0x115, 'movzx edx, r13b')
    at(a + 0x193, 'mov qword ptr [rsp + 0x10], 2', 'mov qword ptr [rsp + 0x18], r15',
       'mov qword ptr [rsp + 0x20], 2', 'mov qword ptr [rsp + 0x28], rax',
       'mov byte ptr [rsp + 0x30], bpl')
    slot(a + 0x1b4, 'mov', 0x64e0918, 0x64f06c0)
    at(a + 0x1bb, 'mov eax, dword ptr [r14 + 0x50]', 'test eax, eax', f'jne {a+0x313:#x}',
       'movzx ecx, byte ptr [r14 + 0x48]', 'add cl, 0xf6', 'cmp cl, 0x17',
       f'jae {a+0x1fc:#x}', 'mov eax, 0x41fe01', 'shr eax, cl', 'add bpl, 0xe8',
       'cmp bpl, 0xfd', 'setb cl', 'or cl, al', 'test cl, 1', f'je {a+0x206:#x}',
       'movabs r12, 0x8000000000000000', f'jmp {a+0x29f:#x}', 'add bpl, 0xe8',
       'cmp bpl, 0xfd', f'jb {a+0x1ed:#x}')
    slot(a + 0x344, 'call', 0x64df9f0, 0x5c87d50)
    at(a + 0x34a, f'jmp {a+0x1c7:#x}')
    slot(a + 0x222, 'lea', 0x431b95)
    slot(a + 0x253, 'call', 0x64e0f98, 0x1546700)
    slot(a + 0x266, 'call', 0x64e0fa0, 0x1546000)
    at(a + 0x26c, 'mov r12, qword ptr [rsp + 0x108]', 'lea rsi, [rsp + 0x110]',
       'lea rdi, [rsp + 0x58]', 'mov edx, 0xa8')
    slot(a + 0x286, 'call', 0x64df508, 'memcpy')
    at(a + 0x29f, 'movups xmm0, xmmword ptr [rsp + 0x38]', 'movups xmm1, xmmword ptr [rsp + 0x48]',
       'movups xmmword ptr [rbx + 0x10], xmm1', 'movups xmmword ptr [rbx], xmm0',
       'movups xmm0, xmmword ptr [rsp + 0x10]', 'movups xmm1, xmmword ptr [rsp + 0x20]',
       'movups xmmword ptr [rbx + 0x20], xmm0', 'movups xmmword ptr [rbx + 0x30], xmm1',
       'mov rax, qword ptr [rsp + 0x30]', 'mov qword ptr [rbx + 0x40], rax',
       'mov qword ptr [rbx + 0x48], r12', 'mov rdi, rbx', 'add rdi, 0x50',
       'lea rsi, [rsp + 0x58]', 'mov edx, 0xa8')
    slot(a + 0x2e0, 'call', 0x64df508, 'memcpy')


def writes(i, base_reg, start, n):
    for idx, x in enumerate(i.operands):
        # Capstone 5.0.7 marks MOVUPS [mem],xmm as read on operand 0.
        store = x.access & cs.CS_AC_WRITE or idx == 0 and i.mnemonic.startswith('mov')
        if x.type == x86.X86_OP_MEM and x.mem.base == base_reg and store:
            if x.mem.index or start < x.mem.disp + x.size and x.mem.disp < start+n:
                return True
    return False


def paths(start, decisions, watched, end=None):
    """Explore fallthrough and direct jumps. Calls return under the stated assumptions."""
    pending, seen, results = [(start, ())], set(), set()
    while pending:
        pc, observed = pending.pop()
        if (pc, observed) in seen:
            continue
        seen.add((pc, observed))
        if pc == end:
            results.add(observed)
            continue
        i = ops[pc]
        follow = pc + i.size
        if pc in watched:
            observed += (pc,)
            assert len(observed) <= len(watched)
        if i.mnemonic == 'ret':
            assert end is None
            results.add(observed)
        elif i.mnemonic == 'ud2':
            continue
        elif i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == x86.X86_OP_IMM
            if decisions.get(pc, True):
                pending.append((i.operands[0].imm, observed))
            if i.mnemonic != 'jmp' and not decisions.get(pc, False):
                pending.append((follow, observed))
        else:
            pending.append((follow, observed))
    visited = {pc for pc, _ in seen}
    assert decisions.keys() <= visited
    return visited, results


def router_paths(k):
    a = routers[k]
    # Kind 8 is another RPC selector. Unlike 21..23 it enters the tree arm.
    assert not (0x31ffeff >> 8 & 1) and 0xe00100 >> 8 & 1
    for cold in (False, True):
        guard = a + (0xc6 if cold else 0x3e)
        for selector in (8, k):
            core = selector <= ops[a + (0xc2 if cold else 0x3a)].operands[1].imm
            _, init = paths(a, {a+0x2e: True, a+0x6e: False, a+0x7f: not cold,
                                guard: core if cold else not core}, {a+0x56, a+0xd2}, a+0xd4)
            assert init == {(a + (0x56 if selector == 8 else 0xd2),)}
        # Successful allocation, existing shard and successful refcount increment.
        choice = {0x2e: True, 0x6e: False, 0x7f: not cold,
                  (0xc6 if cold else 0x3e): not cold,
                  0xf2: False, 0x10b: False, 0x177: False, 0x18d: False}
        watch = (0x44, 0xbc, 0xcc, 0xd2, 0xd4, 0x1af, 0x1ed, 0x253, 0x266, 0x2ad, 0x2c7, 0x2cb)
        nodes, results = paths(a, {a+r: t for r, t in choice.items()}, {a+r for r in watch})
        assert {tuple(p-a for p in run) for run in results} == {
            ((0xbc,) if cold else ()) + (0xcc, 0xd2, 0xd4, 0x1af) + wr + (0x2ad, 0x2c7, 0x2cb)
            for wr in [(0x1ed,), (0x253, 0x266)]}
        for offset, store in [(0x38, 0xd4), (0x30, 0x1af)]:
            assert {p-a for p in nodes if writes(ops[p], x86.X86_REG_RSP, offset, 8)} == {store}
        assert {p-a for p in nodes if writes(ops[p], x86.X86_REG_RBX, 0, 8)} == {0x2ad}


def writer_config():
    literal(0x431b95, b'\x04dhs/\xc0\0')
    for a in (0x91fd49, 0x93ed59):
        literal(a, b'evm_block_and_receipts')
    at(0x1546715, 'mov rbx, rdi')
    at(0x15467f4, 'mov r14, qword ptr [rsp + 0xf0]')
    at(0x154689a, 'test r14, r14', 'jns 0x15468ac')
    at(0x15468aa, 'ud2')
    at(0x1546942, 'mov qword ptr [rbx], r14')
    at(0x1546969, 'mov byte ptr [rbx + 0xa8], 0', 'mov byte ptr [rbx + 0xaa], 0')
    at(0x1546011, 'mov rbx, rsi', 'mov qword ptr [rsp + 0x68], rdi')
    at(0x1546046, 'mov byte ptr [rbx + 0xa8], 1', 'mov byte ptr [rbx + 0xa9], al')
    at(0x154612a, 'mov r14, qword ptr [rsp + 0x68]')
    at(0x1546253, 'mov edx, 0xb0', 'mov rdi, r14', 'mov rsi, rbx')
    slot(0x154625e, 'call', 0x64df508, 'memcpy')
    # The bit test is a guarded u8 subtraction, not a shift modulo 32.
    disabled = {10, *range(19, 27), 32}
    for k in range(29):
        enabled = set()
        for mode in range(256):
            c = (mode + 0xf6) & 255
            cond = ((k + 0xe8) & 255) < 0xfd
            if c < 0x17:
                cond |= (0x41fe01 >> c) & 1
            if not cond:
                enabled.add(mode)
        assert enabled == (set(range(256)) - disabled if k in routers else set())


def construct():
    at(0x51cf380, 'mov r15, rdi')
    at(0x51cf3d5, 'movzx r14d, byte ptr [rsi + 0x23]')
    for p in [0x51cf40d, 0x51cf4bc]:
        at(p, 'mov byte ptr [rsp + 7], r14b')
    for p in [0x51cf719, 0x51cf9f7, 0x51cfac5, 0x51cfcfc]:
        at(p, 'movzx r14d, byte ptr [rsp + 7]')
    at(0x51d0490, 'test r14b, r14b', 'je 0x51d06e4')
    at(0x51d06db, 'test r14b, r14b', 'jne 0x51d0499')
    at(0x51d04c5, 'mov r12, rax', 'mov qword ptr [rsp + 0x40], rax', 'add r12, 0x10',
       'lea rdi, [rsp + 0x288]', 'mov esi, 0x17', 'mov rdx, r12', 'call 0x57c5cf0',
       'lea rdi, [rsp + 0x620]', 'lea rdx, [rsp + 0x288]', 'mov rsi, r12', 'call 0x5b57a00',
       'mov rbx, qword ptr [rsp + 0x620]', 'lea rsi, [rsp + 0x628]', 'lea rdi, [rsp + 0x1568]')
    slot(0x51d0516, 'mov', 0x64df508, 'memcpy')
    at(0x51d051d, 'mov edx, 0xb0', 'call r14', 'lea rsi, [rsp + 0x6d8]',
       'lea rdi, [rsp + 0xc60]', 'mov edx, 0x2e0', 'call r14')
    slot(0x51d06e4, 'lea', 0x91fd49)
    slot(0x51d06f8, 'call', 0x64e0f98, 0x1546700)
    slot(0x51d070e, 'call', 0x64e0fa0, 0x1546000)
    at(0x51d0714, 'mov byte ptr [rsp + 0x16c2], 1', 'lea rdi, [rsp + 0x1568]',
       'lea rsi, [rsp + 0x1618]', 'mov edx, 0xb0')
    slot(0x51d0731, 'call', 0x64df508, 'memcpy')
    at(0x51d0737, 'mov ebx, 2')
    slot(0x51d074c, 'mov', 0x64df508, 'memcpy')
    at(0x51d0803, 'mov qword ptr [rsp + 0x288], rbx', 'lea rdi, [rsp + 0x290]',
       'lea rsi, [rsp + 0x1568]', 'mov edx, 0xb0', 'call r14', 'lea rdi, [rsp + 0x340]',
       'lea rsi, [rsp + 0xc60]', 'mov edx, 0x2e0', 'call r14')
    at(0x51d09b7, 'lea rsi, [rsp + 0x288]', 'mov edx, 0x398', 'mov rdi, r15', 'call r14')
    assert 0x6d8 - 0x620 == 0x340 - 0x288 == 8 + 176
    assert 8 + 176 + 736 == 3*248 + 176 == 0x398
    at(0x5b57a0d, 'mov rbx, rdx', 'mov r15, rsi', 'mov r14, rdi', 'lea rdi, [rsp + 0xb0]',
       'mov esi, 0x15', 'mov rdx, r15', 'call 0x57c58d0', 'lea rdi, [rsp + 0x1a8]',
       'mov esi, 0x16', 'mov rdx, r15', 'call 0x57c6110', 'lea rdi, [rsp + 0x350]',
       'mov edx, 0xf8', 'mov rsi, rbx')
    slot(0x5b57a50, 'call', 0x64df508, 'memcpy')
    slot(0x5b57a56, 'lea', 0x93ed59)
    slot(0x5b57a6a, 'call', 0x64e0f98, 0x1546700)
    slot(0x5b57a7b, 'call', 0x64e0fa0, 0x1546000)
    at(0x5b57a81, 'mov byte ptr [rsp + 0xaa], 1', 'lea rdi, [r14 + 0x2e8]', 'mov rsi, rsp')
    slot(0x5b57a93, 'mov', 0x64df508, 'memcpy')
    at(0x5b57a9a, 'mov edx, 0xb0', 'call r15', 'lea rsi, [rsp + 0xb0]', 'mov edx, 0xf8',
       'mov rdi, r14', 'call r15', 'lea rdi, [r14 + 0xf8]', 'lea rsi, [rsp + 0x1a8]',
       'mov edx, 0xf8', 'call r15', 'mov rdi, r14', 'add rdi, 0x1f0', 'mov edx, 0xf8',
       'mov rsi, rbx', 'call r15')
    for branch in (0x51d0493, 0x51d06de):
        for rpc in (False, True):
            watched = (0x51d04f9, 0x51d0737, 0x51d0803, 0x51d0820, 0x51d0838, 0x51d09c7)
            nodes, events = paths(branch, {branch: rpc == (branch == 0x51d06de)}, watched, 0x51d09ca)
            assert events == {(watched[0 if rpc else 1], *watched[2:])}
            assert not any(writes(ops[p], x86.X86_REG_RSP, 0x288, 920)
                           for p in nodes if 0x51d0803 < p < 0x51d09ca)


def owner():
    # Cross-check both observed pollers against RE-008 and the reader projection.
    for p, arg in [(0x2aec013, 0x3e0), (0x2cb7633, 0x730)]:
        at(p, 'lea r14, [rbx + 0xb30]', f'lea rsi, [rsp + {arg:#x}]', 'mov rdi, r14')
        slot(p+18, 'call', 0x64e7428, 0x51cf360)
        at(p+31, 'cmp dword ptr [rbx + 0xb30], 2', f'jae {p+190:#x}',
           f'lea rdi, [rsp + {arg:#x}]', 'mov rsi, r14', 'call 0x232e7d0')
        at(p+0x356, 'mov r12, rbx')
        at(p+0x3af, 'lea rsi, [r12 + 0xb30]', f'lea r14, [rsp + {arg:#x}]',
           'mov edx, 0xb70', 'mov rdi, r14')
        slot(p+0x3c7, 'call', 0x64df508, 'memcpy')
        at(p+0x3d9, 'mov rsi, r14')
        slot(p+0x3dc, 'call', 0x64e7440, 0x5a6bfb0)
        assert not any(writes(i, x86.X86_REG_RBX, 0xb30, 920) for a, i in ops.items()
                       if p+24 <= a < p+0x356)
    at(0x232e7dd, 'mov r14, rsi')
    offsets = set()
    for pc, i in ops.items():
        if 0x232e7e3 <= pc < 0x232e9c1:
            for x in i.operands:
                if x.type == x86.X86_OP_MEM and (x.mem.base == x86.X86_REG_R14 or pc == 0x232e7e3):
                    assert x.access == cs.CS_AC_READ and i.mnemonic in ('mov', 'movzx')
                    picked.add(pc)
                    offsets.add(x.mem.disp)
    assert offsets == {n + x for n in (0, 248, 496) for x in (40, 48, 56, 64)}
    at(0x5a6c01d, 'mov r14, rsi')
    slot(0x5a6c07c, 'mov', 0x64df508, 'memcpy')
    at(0x5a6c08e, 'lea r12, [rsp + 0x1240]', 'mov edx, 0xb70', 'mov rdi, r12',
       'mov rsi, r14', 'call r13', 'mov rdi, r15', 'mov rsi, r12', 'call 0x548ce30', 'mov r14, rax')
    at(0x548ce9b, 'mov r14, rsi')
    slot(0x548cecb, 'mov', 0x64df508, 'memcpy')
    at(0x548d6f5, 'lea rdi, [rsp + 0x7e0]', 'mov edx, 0xb70', 'mov rsi, r14', 'call r15',
       'lea rdi, [rsp + 0x1720]', 'lea rsi, [rsp + 0x20]', 'mov edx, 0x1700', 'call r15')
    at(0x548d83f, 'lea rsi, [rsp + 0x1720]', 'mov edx, 0x4e38', 'mov rdi, rax', 'mov r14, rax')
    slot(0x548d852, 'call', 0x64df508, 'memcpy')
    at(0x548d868, 'mov rax, r14')
    at(0x5a6c10a, 'mov qword ptr [rsp + 0x1690], r14')
    at(0x5a6c1bc, 'lea r14, [rsp + 0x2b0]', 'lea rsi, [rsp + 0x1240]', 'mov edx, 0x470', 'mov rdi, r14')
    slot(0x5a6c1d4, 'call', 0x64df508, 'memcpy')
    at(0x5a6c219, 'mov rsi, r14', 'call 0x567bd50')
    at(0x567bd6d, 'mov r13, rdi', 'mov qword ptr [rsp + 0x620], 0',
       'lea rdi, [rsp + 0x628]', 'mov edx, 0x470')
    slot(0x567bd89, 'call', 0x64df508, 'memcpy')
    at(0x567c0c7, 'lea rdi, [r13 + 0x6a8]', 'lea rsi, [rsp + 0x620]')
    slot(0x567c0d6, 'mov', 0x64df508, 'memcpy')
    at(0x567c0dd, 'mov edx, 0x478', 'call rbx')
    # Same observed offsets on the engine consumer. Scheduling/identity is an assumption.
    at(0x4fcb5ac, 'mov r14, qword ptr [rsi + 0x20]')
    at(0x4fcb77c, 'lea rax, [r14 + 0x6b0]', 'mov qword ptr [rsp + 0x70], rax',
       'lea rdi, [rsp + 0xb0]', 'lea rsi, [rsp + 0x50]', 'call 0x56186c0')
    at(0x5618704, 'mov rsi, qword ptr [rsi + 0x20]', 'lea rdx, [rsp + 0x10]',
       'mov rdi, rbx', 'call 0x5a06600')
    at(0x5a06614, 'mov r15, rsi')
    at(0x5a06727, 'lea rax, [r15 + 0x450]', 'mov qword ptr [rsp + 0x18], rax')
    at(0x5a06db1, 'mov rsi, qword ptr [rsp + 0x18]', 'call 0x5486720')
    at(0x548673b, 'mov r12, qword ptr [rsi]')
    at(0x5486900, 'mov qword ptr [rsp + 8], r12')
    at(0x5486d5b, 'mov rsi, qword ptr [rsp + 8]', 'xor edx, edx', 'call 0x5601e50')
    at(0x5487263, 'mov rsi, qword ptr [rsp + 8]', 'mov edx, 1', 'call 0x5601e50')
    at(0x5601e72, 'mov r12, rsi')
    at(0x56021f6, 'lea rax, [r12 + 0x7c0]', 'mov qword ptr [rsp + 0x1f8], rax')
    at(0x56048b7, 'mov rdi, qword ptr [rsp + 0x1f8]', 'mov rsi, r12')
    slot(0x56048c2, 'call', 0x64ebc40, 0x51fc3e0)
    assert 0x7e0 - 0x20 == 0x7c0 and 0x1690 - 0x1240 == 0x450 and 0x6a8 + 8 == 0x6b0
    for a, i in ops.items():
        if 0x548d71a < a < 0x548d852:
            assert not writes(i, x86.X86_REG_RSP, 0x1720+0x7c0, 920)
        if 0x5486720 <= a < 0x548726d or 0x5601e50 <= a < 0x56048c2:
            # No direct stores through any non-stack register at a fixed
            # displacement into the box's group on these spans.
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base != x86.X86_REG_RSP and not op.mem.index:
                    assert not writes(i, op.mem.base, 0x7c0, 920)
    for lo, hi, off in [(0x5a6c10a, 0x5a6c1bc, 0x1690), (0x5a0672e, 0x5a06db1, 0x18), (0x5486900, 0x5487263, 8),
                        (0x56021fe, 0x56048b7, 0x1f8)]:
        assert not any(writes(i, x86.X86_REG_RSP, off, 8) for a, i in ops.items() if lo < a < hi)


def forward():
    at(0x51fc3ef, 'mov r14, rdi', 'mov rax, qword ptr [rdi]', 'cmp rax, 2', 'je 0x51fc42a',
       'cmp eax, 3', 'je 0x51fc5a0', 'lea r15, [rsp + 0x40]', 'mov edx, 0x3e0')
    slot(0x51fc414, 'call', 0x64df508, 'memcpy')
    at(0x51fc41a, 'mov rdi, r14', 'mov rsi, r15', 'call 0x5b57860', 'jmp 0x51fc5a8')
    at(0x51fc573, 'add r14, 8')
    at(0x51fc59b, 'call 0x4e39e40', 'mov rdi, rbx', 'call 0x51c4ee0')
    at(0x5b57874, 'mov r14, rdi', 'xor eax, eax', 'cmp rax, qword ptr [rdi + 0x2e8]',
       'mov qword ptr [rsp], rsi', 'jo 0x5b578be')
    at(0x5b57891, 'lea rdi, [r14 + 0x2e8]')
    at(0x5b578b9, 'call 0x4e39e40')
    at(0x5b578f3, 'lea rdi, [r14 + 0xf8]', 'lea rax, [rsp + 0x18]',
       'mov qword ptr [rsp + 0x40], rax', 'lea rsi, [rsp + 0x20]', 'call 0x57c49f0',
       'mov rax, qword ptr [rbx + 0x340]', 'test rax, rax', 'je 0x5b5798b')
    at(0x5b57925, 'imul r13, rax, 0x150', 'xor ebp, ebp', 'lea rbx, [rsp + 8]', 'lea r12, [rsp + 0x20]')
    at(0x5b57968, 'mov qword ptr [rsp + 0x40], rbx', 'mov rdi, r14', 'mov rsi, r12',
       'call 0x57c5120', 'add r15, 0x150', 'inc rbp', 'add r13, -0x150', 'jne 0x5b57940',
       'add r14, 0x1f0', 'lea r15, [rsp + 0x20]', 'mov edx, 0x3e0')
    slot(0x5b579a3, 'call', 0x64df508, 'memcpy')
    at(0x5b579a9, 'mov rdi, r14', 'mov rsi, r15', 'call 0x5828a30')
    for tag in (0, 1, 2, 3):
        decisions = {0x51fc3f9: tag == 2}
        if tag != 2:
            decisions[0x51fc3fe] = tag == 3
        _, events = paths(0x51fc3e0, decisions, {0x51fc420, 0x51fc59b, 0x51fc5a3})
        assert events == {[(0x51fc420,), (0x51fc420,), (0x51fc59b, 0x51fc5a3), (0x51fc5a3,)][tag]}
    calls = (0x5b578b9, 0x5b57909, 0x5b57973, 0x5b579af)
    for count in (0, 1):
        choices = {0x5b57884: False, 0x5b57918: count == 0}
        if count:
            choices[0x5b57989] = False
        seen, events = paths(0x5b57860, choices, calls)
        assert events == {calls if count else (calls[0], calls[1], calls[3])}
        assert not any(writes(ops[p], x86.X86_REG_R14, 0, 920) for p in seen)


def write_route(k):
    # Unconstrained branches (including the serializer outcome) are explored
    # both ways. A null input is excluded by the group caller's stack references.
    if k == 21:
        at(0x57c5134, 'mov r14, rdi')
        at(0x57c514a, 'mov r15, qword ptr [r13 + 0x20]', 'test r15, r15', 'je 0x57c572d')
        at(0x57c516b, 'cmp dword ptr [r14], 1', 'mov qword ptr [rsp + 0x20], r13', 'jne 0x57c5238')
        at(0x57c5238, 'xor ebp, ebp', 'jmp 0x57c52b8')
        at(0x57c52b0, 'call 0x51eb7f0', 'mov rbp, rax')
        at(0x57c52d2, 'test rbp, rbp', 'je 0x57c52f9')
        at(0x57c52fe, 'mov rbx, qword ptr [r14 + 0x30]', 'test rbx, rbx', 'js 0x57c52e9')
        at(0x57c5416, 'lea r12, [r14 + 0x48]')
        at(0x57c5429, 'cmp qword ptr [r12], 0', 'js 0x57c546b')
        at(0x57c5463, 'mov rdi, r12', 'call 0x4e3ab60')
        at(0x57c5492, 'movzx eax, byte ptr [r14 + 0x40]', 'cmp eax, 0x17')
        choices = {0x57c5151: False, 0x57c5174: True, 0x57c52d5: True,
                   0x57c5305: False, 0x57c5315: False, 0x57c54ac: False}
        alloc = [0x57c52bd, 0x57c5322, 0x57c5348]
        zero, lookup, sign, writer = 0x57c5238, 0x57c52b0, 0x57c542e, 0x57c5466
        put, start, step, null = 0x57c5585, 0x57c55c5, 0x57c55f8, 0x57c5606
        drop, send, submit = 0x57c5629, 0x57c572d, 0x57c573d
    elif k == 22:
        at(0x57c4a04, 'mov r14, rdi')
        at(0x57c4a1a, 'mov rbp, qword ptr [rbx + 0x20]', 'test rbp, rbp', 'je 0x57c4fb2')
        at(0x57c4a3e, 'cmp dword ptr [r14], 1', 'mov qword ptr [rsp + 0x68], rbp',
           'mov qword ptr [rsp], rbx', 'jne 0x57c4b20')
        at(0x57c4b20, 'xor r15d, r15d', 'jmp 0x57c4ba3')
        at(0x57c4b9b, 'call 0x51ebd90', 'mov r15, rax')
        at(0x57c4bbd, 'test r15, r15', 'je 0x57c4be4')
        at(0x57c4be9, 'mov rbx, qword ptr [r14 + 0x30]', 'test rbx, rbx', 'js 0x57c4bd4',
           'mov qword ptr [rsp + 0x58], rax', 'mov qword ptr [rsp + 8], r15', 'je 0x57c4ee5')
        at(0x57c4d07, 'lea rbp, [r14 + 0x48]')
        at(0x57c4d1d, 'cmp qword ptr [rbp], 0', 'js 0x57c4d5d')
        at(0x57c4d55, 'mov rdi, rbp', 'call 0x4e3c1e0')
        at(0x57c4d79, 'movzx eax, byte ptr [r14 + 0x40]', 'cmp eax, 0x17')
        choices = {0x57c4a21: False, 0x57c4a4b: True, 0x57c4bc0: True,
                   0x57c4bf0: False, 0x57c4bfc: False, 0x57c4d86: False}
        alloc = [0x57c4ba8, 0x57c4c09, 0x57c4c2f]
        zero, lookup, sign, writer = 0x57c4b20, 0x57c4b9b, 0x57c4d22, 0x57c4d58
        put, start, step, null = 0x57c4e34, 0x57c4e73, 0x57c4eaa, 0x57c4eb8
        drop, send, submit = 0x57c4eda, 0x57c4fb2, 0x57c4fc2
    else:
        at(0x5828a44, 'mov r15, rdi')
        at(0x5828a6c, 'cmp dword ptr [r15], 1', 'jne 0x5828ac8')
        at(0x5828ac8, 'xor ebp, ebp', 'jmp 0x5828b0a')
        at(0x5828b02, 'call 0x51eb190', 'mov rbp, rax')
        at(0x5828b30, 'test rbp, rbp', 'je 0x5828b60')
        at(0x5828b60, 'jmp 0x5828b6a')
        at(0x5828b80, 'lea rbx, [r15 + 0x48]')
        at(0x5828b90, 'cmp qword ptr [rbx], 0', 'mov r14, qword ptr [rsp + 0x30]', 'js 0x5828bc7')
        at(0x5828bbf, 'mov rdi, rbx', 'call 0x4e3a980')
        at(0x5828bf6, 'movzx eax, byte ptr [r15 + 0x40]', 'cmp eax, 0x17')
        at(0x5828ccd, 'mov ecx, 0x1c800000', 'bt ecx, eax', 'jae 0x5828c09')
        choices = {0x5828a70: True, 0x5828b33: True, 0x5828c03: True, 0x5828cd5: False}
        alloc = [0x5828b0f]
        zero, lookup, sign, writer = 0x5828ac8, 0x5828b02, 0x5828b99, 0x5828bc2
        put, start, step, null = 0x5828d8b, 0x5828dd7, 0x5828e03, 0x5828e0d
        drop, send, submit = 0x5828e26, 0x5828e88, 0x5828e9a

    for pc in alloc:
        slot(pc, 'call', 0x64df480, 0x6355830)
        at(pc+6, 'test rax, rax')
        assert ops[pc+9].mnemonic == 'je'
        choices[pc+9] = False
    slot(put, 'call', 0x64e7398, 0x5d34a50)
    slot(drop, 'call', 0x64e6f80, 0x5d3a910)
    reg = 'r15' if k == 23 else 'r14'
    ptr = 'rdx' if k == 22 else 'rbp'
    pos = at(start, f'movzx eax, byte ptr [{reg} + 0x40]')
    if k == 22:
        pos = at(pos, 'mov rdx, qword ptr [rsp + 8]')
    at(pos, 'mov ecx, 0x1fffe5', 'bt ecx, eax', f'jae {step:#x}')
    at(step, 'mov ecx, 0x1fe00000', 'bt ecx, eax')
    assert ops[step+8].mnemonic == 'jae'
    assert not (0x1fffe5 >> k & 1) and 0x1fe00000 >> k & 1
    choices.update({pos+8: True, step+8: False})
    at(null, f'test {ptr}, {ptr}', f'je {send:#x}')
    entry = null + 3 + ops[null+3].size
    first = at(entry, f'mov rax, qword ptr [{ptr}]', 'cmp rax, 2')
    assert ops[first].mnemonic == 'je'
    second = at(first + ops[first].size, 'cmp eax, 1')
    at(second, f'je {send:#x}')
    at(send, f'mov rsi, qword ptr [{reg} + 0x38]', 'add rsi, 0x10')
    at(submit, 'call 0x58287c0')
    watched = {zero, lookup, writer, put, null, drop, submit}
    for present in (False, True):
        nodes, result = paths(puts[k], {**choices, sign: not present, null+3: True}, watched)
        assert result == {(zero,) + ((writer,) if present else ()) + (put, null, submit)}
        assert not ({lookup, drop} & nodes)
        base_reg = x86.X86_REG_R15 if k == 23 else x86.X86_REG_R14
        assert not any(writes(ops[p], base_reg, 0, 72) for p in nodes)
        receiver_regs = {reg, reg+'d', reg+'w', reg+'b'}
        for p in nodes:
            i = ops[p]
            if i.mnemonic != 'pop' and i.op_str != f'{reg}, rdi':
                assert not receiver_regs.intersection(i.reg_name(r) for r in i.regs_access()[1])
        # Reject another pre-submit register assignment or a clobbered spill.
        limit = 0x57c4bf7 if k == 22 else null
        null_regs = ('r15', 'r15d', 'r15w', 'r15b') if k == 22 else ('rbp', 'ebp', 'bp', 'bpl')
        for p in nodes:
            i = ops[p]
            if zero < p < limit:
                assert not set(i.reg_name(r) for r in i.regs_access()[1]).intersection(null_regs)
            if k == 22 and limit < p < start+5:
                assert not writes(i, x86.X86_REG_RSP, 8, 8)
    # Synthetic non-null post-put inputs exercise the opposite CFG edges.
    for tag in [0, 1, 2]:
        cases = {null+3: False, first: tag == 2}
        if tag != 2:
            cases[second] = tag == 1
        _, result = paths(null, cases, {drop, submit})
        assert result == {(drop,) if tag == 0 else (submit,)}


def flag_origin():
    # Track just the single argument byte. Other flag branches are unconstrained.
    work = [(0x51cf3d5, False, False)]
    seen, tests = set(), set()
    while work:
        a, reg, spill = work.pop()
        if (a, reg, spill) in seen or a >= 0x51d0aba:
            continue
        seen.add((a, reg, spill))
        if a in (0x51d0490, 0x51d06db):
            assert reg
            tests.add(a)
            continue
        i = ops[a]
        if writes(i, x86.X86_REG_RSP, 7, 1):
            assert a in (0x51cf40d, 0x51cf4bc)
            spill = reg
        if {'r14', 'r14d', 'r14w', 'r14b'}.intersection(i.reg_name(r) for r in i.regs_access()[1]):
            reg = a == 0x51cf3d5 or (spill and i.op_str == 'r14d, byte ptr [rsp + 7]')
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == x86.X86_OP_IMM
            work.append((i.operands[0].imm, reg, spill))
        if i.mnemonic not in ('ret', 'jmp', 'ud2'):
            work.append((a+i.size, reg, spill))
    assert tests == {0x51d0490, 0x51d06db}
    for a, i in ops.items():
        if 0x51d09ca <= a < 0x51d0ab9:
            assert not writes(i, x86.X86_REG_R15, 0, 920)


def writer_stores():
    for a in (0x4e39e40, 0x4e3a980, 0x4e3ab60, 0x4e3c1e0):
        at(a+0x17, 'mov r14, rdi')
        slot(a+0x40, 'call', 0x64e0f80, 0x1546570)
        at(a+0x77, 'lea rbx, [r14 + 0x48]')
        nodes, _ = paths(a, {}, set())
        direct, nested = set(), set()
        for p in nodes:
            i = ops[p]
            if writes(i, x86.X86_REG_R14, 0, 176):
                direct.add(i.disp)
                picked.add(p)
            if writes(i, x86.X86_REG_RBX, 0, 176):
                nested.add(i.disp)
                picked.add(p)
        assert direct == {152, 156, 164, 168, 169}
        assert nested == {0, 16, 32, 48, 64}


def controls():
    # Independently re-decode altered instructions, bypassing the input SHA.
    for pc, index, check in [
            (0x51cf3d5, -1, construct), (0x51d04d9, 1, construct), (0x5b57acf, 3, construct),
            (0x548d6f5, 4, owner), (0x5b5798b, 3, forward),
            (0x57c5d2a, -1, lambda: route(23)), (0x57c5db2, -1, lambda: route(23)),
            (0x57c5ec4, 1, lambda: route(23)), (0x57c5fbb, -1, lambda: route(23)),
            (0x57c52d5, 0, lambda: write_route(21)), (0x57c4e78, -1, lambda: write_route(22)),
            (0x5828a70, 0, lambda: write_route(23)), (0x5828e10, 0, lambda: write_route(23)),
            (0x5828e03, 3, lambda: write_route(23)), (0x5828e9a, 1, lambda: write_route(23))]:
        original = ops[pc]
        bad = bytearray(original.bytes)
        bad[index] ^= {0x57c5d2a: 3, 0x57c5db2: 3, 0x5828e03: 0x80}.get(pc, 1)
        changed, = decode.disasm(bytes(bad), pc)
        assert changed.size == original.size
        ops[pc] = changed
        try:
            check()
        except AssertionError:
            print(f'rejected {pc:x} {original.bytes.hex()} -> {bad.hex()}')
        else:
            raise AssertionError(f'accepted mutation at {pc:x}')
        finally:
            ops[pc] = original


def main():
    print(records[0])
    direct_refs()
    construct()
    flag_origin()
    owner()
    forward()
    writer_config()
    writer_stores()
    for k in routers:
        route(k)
        router_paths(k)
        write_route(k)
        print(f'kind {k} offset {(k-21)*248} tracker absent, both writer choices put then submit')
    print('two outer flag tests, two pollers, 11 call sites, 4 dispatcher tags, kind 8 counterexample')
    print('7424 writer predicates, 4 writer store sets, 9 synthetic post-put entry checks')
    records.append('address bytes decoded-instruction [RIP-target [relocation]]')
    for a in sorted(picked):
        i = ops[a]
        extra = ''
        if any(x.type == x86.X86_OP_MEM and x.mem.base == x86.X86_REG_RIP for x in i.operands):
            t = a + i.size + i.disp
            extra = f' {t:#x}'
            if t in rel:
                extra += ' ' + (hex(rel[t]) if isinstance(rel[t], int) else rel[t])
        records.append(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{extra}'.rstrip())
    output = '\n'.join(records) + '\n'
    controls()
    dest = Path(__file__).with_name('records.txt')
    if sys.argv[1:] == ['--write']:
        dest.write_text(output)
    else:
        assert not sys.argv[1:] and dest.read_text() == output
    print(f'{len(fde)} FDEs, {len(picked)} pinned instructions, records.txt {sha256(output.encode()).hexdigest()}')


if __name__ == '__main__':
    main()
