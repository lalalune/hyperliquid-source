#!/usr/bin/env python3
"""Re-derive RE-007-node115-margin-search-users from the pinned #115 ELF.

Static decoding plus emulation of target bytes in tools/x86_115.py (the
selector 0x446b3f0, the margin-table query 0x297c430 with the real resolver
0x3c43150 and search 0x4556c50, the three pair checks with the real search, and
the registration-loop windows of the three large FDEs); the target is never run
as a process.

  python3 verify.py           # check records.json, problems and controls
  python3 verify.py --write   # regenerate records.json
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86 as cx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032

SEARCH, RESOLVE, SELECTOR, QUERY = 0x4556c50, 0x3c43150, 0x446b3f0, 0x297c430
# Every rel32 user of the search: (call site, FDE start, role). The last three
# are classified elsewhere (asset-registration-path rule 5, registration B2, resolver).
USERS = [
    (0x297c5ac, 0x297c430, 'query'),
    (0x2c4439f, 0x2c440c0, 'pair check'),
    (0x55a61ef, 0x55a5f10, 'pair check'),
    (0x55a6a2f, 0x55a6750, 'pair check'),
    (0x28d3e2a, 0x28cd7a0, 'registration loop'),
    (0x5392ef0, 0x538cd30, 'registration loop'),
    (0x539dd10, 0x5397b50, 'registration loop'),
    (0x3c42437, 0x3c42130, 'asset rule 5'),
    (0x3c42c48, 0x3c42880, 'custom insert'),
    (0x3c4322c, 0x3c43150, 'resolver'),
]
CLASSIFIED_HERE = USERS[:7]
MEMBERSHIP = USERS[:8]
# Writers of the custom map's storage (registration packet B2, snapshot-load B1, seed S1).
WRITERS = {0x4549c40: 'flat entry insert', 0x3709ea0: 'tree insert', 0x387e910: 'flat-to-tree',
           0x2da0cd0: 'ID-map builder', 0x3cb6450: 'ID-map builder', 0x4dbb260: 'ID-map builder',
           0x3c42880: 'custom insert', 0x3c41b70: 'seed', 0x38b4cb0: 'seed copy'}
INSERT_SLOT = 0x64e6b20
# The guard compare in front of each membership site.
GUARD_AT = {0x297c5ac: 0x297c476, 0x2c4439f: 0x2c44352, 0x55a61ef: 0x55a61a2, 0x55a6a2f: 0x55a69e2,
            0x28d3e2a: 0x28d3dcc, 0x5392ef0: 0x5392e92, 0x539dd10: 0x539dcb2, 0x3c42437: 0x3c4226b}
# Frame slot holding the map pointer at the registration-loop sites.
LOOP_SLOT = {0x28cd7a0: '0x230', 0x538cd30: '0x218', 0x5397b50: '0x218'}
SHAPE_A = (0x28cd7a0, 0x538cd30, 0x5397b50)

# (claim, va, expected Capstone text); branch and call targets are absolute.
ANCHORS = [
    # G: the ID guard before each membership test (IDs below 50 skip it).
    ('G', 0x297c476, 'cmp ebp, 0x32'), ('G', 0x297c479, 'jae 0x297c535'),
    ('G', 0x2c44352, 'cmp r12d, 0x32'), ('G', 0x2c44356, 'jb 0x2c443ad'),
    ('G', 0x55a61a2, 'cmp r12d, 0x32'), ('G', 0x55a61a6, 'jb 0x55a61fd'),
    ('G', 0x55a69e2, 'cmp r12d, 0x32'), ('G', 0x55a69e6, 'jb 0x55a6a3d'),
    ('G', 0x28d3dcc, 'cmp r14d, 0x32'), ('G', 0x28d3dd0, 'jb 0x28d3e38'),
    ('G', 0x5392e92, 'cmp r14d, 0x32'), ('G', 0x5392e96, 'jb 0x5392efe'),
    ('G', 0x539dcb2, 'cmp r14d, 0x32'), ('G', 0x539dcb6, 'jb 0x539dd1e'),
    ('G', 0x3c4226b, 'cmp r13d, 0x32'),
    # A: the map argument is store+0x30.
    ('A', 0x297c46e, 'mov rsi, qword ptr [rsp + 0x78]'), ('A', 0x297c5a5, 'lea rdi, [rsi + 0x30]'),
    ('A', 0x2c44390, 'add r14, 0x30'), ('A', 0x2c44394, 'mov rdi, r14'),
    ('A', 0x55a61e0, 'add r14, 0x30'), ('A', 0x55a61e4, 'mov rdi, r14'),
    ('A', 0x55a6a20, 'add r14, 0x30'), ('A', 0x55a6a24, 'mov rdi, r14'),
    ('A', 0x28d3c4c, 'mov rcx, qword ptr [rsp + 0x18]'), ('A', 0x28d3c51, 'add rcx, 0x30'),
    ('A', 0x28d3c55, 'mov qword ptr [rsp + 0x230], rcx'), ('A', 0x28d3ddc, 'mov rdi, qword ptr [rsp + 0x230]'),
    ('A', 0x28d3de9, 'mov rax, qword ptr [rsp + 0x18]'), ('A', 0x28d3dee, 'mov rsi, qword ptr [rax + 0x38]'),
    ('A', 0x5392d12, 'mov rcx, qword ptr [rsp + 0x18]'), ('A', 0x5392d17, 'add rcx, 0x30'),
    ('A', 0x5392d1b, 'mov qword ptr [rsp + 0x218], rcx'), ('A', 0x5392ea2, 'mov rdi, qword ptr [rsp + 0x218]'),
    ('A', 0x539db32, 'mov rcx, qword ptr [rsp + 0x18]'), ('A', 0x539db37, 'add rcx, 0x30'),
    ('A', 0x539db3b, 'mov qword ptr [rsp + 0x218], rcx'), ('A', 0x539dcc2, 'mov rdi, qword ptr [rsp + 0x218]'),
    ('A', 0x3c4242e, 'lea rdi, [r15 + 0x30]'),
    # M: the query and rule 5 write tag 0x16a with the tested ID (the register
    # compared with 50 is the one stored; reaching definitions in D).
    ('M', 0x297c5bd, 'mov dword ptr [rsp + 4], ebp'), ('M', 0x297c5c1, 'mov bp, 0x16a'),
    ('M', 0x3c42266, 'mov dword ptr [rsp + 0x40], r13d'), ('M', 0x3c42445, 'mov word ptr [r14], 0x16a'),
    ('M', 0x3c4244b, 'mov dword ptr [r14 + 4], r13d'),
    # L: the pair checks and registration loops write tag 0x16a with a
    # loop-carried dword, not the tested ID. The latch copies the ID of the pair
    # just pushed (r13d at 0x2c44195, [rsp+0x200] at 0x28d3c8a) before the next
    # ID is loaded (r12d / r14d); the first entry jumps past the copy.
    ('L', 0x2c44183, 'jmp 0x2c44198'), ('L', 0x2c44195, 'mov r13d, r12d'),
    ('L', 0x2c441f7, 'mov r12d, dword ptr [rdi + rcx + 0x18]'),
    ('L', 0x2c4423e, 'mov r12d, dword ptr [rcx + rdx*4 + 0x110]'),
    ('L', 0x2c4434a, 'mov dword ptr [rsp + 0x110], r12d'), ('L', 0x2c443d4, 'mov dword ptr [rax + rcx + 8], r12d'),
    ('L', 0x2c443e9, 'je 0x2c44190'), ('L', 0x2c443fc, 'jmp 0x2c44190'),
    ('L', 0x2c44713, 'mov word ptr [rax], 0x16a'), ('L', 0x2c44718, 'mov dword ptr [rax + 4], r13d'),
    ('L', 0x55a5fe5, 'mov r13d, r12d'), ('L', 0x55a6563, 'mov word ptr [rax], 0x16a'),
    ('L', 0x55a6568, 'mov dword ptr [rax + 4], r13d'),
    ('L', 0x55a6825, 'mov r13d, r12d'), ('L', 0x55a6da3, 'mov word ptr [rax], 0x16a'),
    ('L', 0x55a6da8, 'mov dword ptr [rax + 4], r13d'),
    ('L', 0x28d3c5d, 'jmp 0x28d3ca0'), ('L', 0x28d3c72, 'mov dword ptr [rax + rcx + 8], r14d'),
    ('L', 0x28d3c8a, 'mov dword ptr [rsp + 0x200], r14d'),
    ('L', 0x28d3d0e, 'mov r14d, dword ptr [rdi + rcx + 0x18]'),
    ('L', 0x28d3d61, 'mov r14d, dword ptr [rax + rcx*4 + 0x110]'),
    ('L', 0x28d3dc4, 'mov dword ptr [rsp + 0x2e0], r14d'),
    ('L', 0x28d58d7, 'mov word ptr [rax], 0x16a'), ('L', 0x28d58dc, 'mov ecx, dword ptr [rsp + 0x200]'),
    ('L', 0x28d58e3, 'mov dword ptr [rax + 4], ecx'),
    ('L', 0x5392d50, 'mov dword ptr [rsp + 0x200], r14d'), ('L', 0x539496d, 'mov word ptr [rax], 0x16a'),
    ('L', 0x5394972, 'mov ecx, dword ptr [rsp + 0x200]'),
    ('L', 0x539db70, 'mov dword ptr [rsp + 0x200], r14d'), ('L', 0x539f78d, 'mov word ptr [rax], 0x16a'),
    ('L', 0x539f792, 'mov ecx, dword ptr [rsp + 0x200]'),
    # P: what a hit reaches: a 16-byte push (pair check) or a vector at rsp+0x310.
    ('P', 0x2c443c4, 'mov rax, qword ptr [rsp + 0x28]'), ('P', 0x2c443cc, 'shl rcx, 4'),
    ('P', 0x2c443d0, 'mov qword ptr [rax + rcx], r15'),
    ('P', 0x28d3e40, 'cmp r12, qword ptr [rsp + 0x310]'), ('P', 0x28d3e4e, 'lea rdi, [rsp + 0x310]'),
    # S: the selector and its three shape-A calls (index 0).
    ('S', 0x446b3f5, 'cmp rsi, qword ptr [rdi + 0x10]'), ('S', 0x446b3f9, 'jae 0x446b41d'),
    ('S', 0x446b3fb, 'imul rbx, rsi, 0x510'), ('S', 0x446b402, 'add rbx, qword ptr [rdi + 8]'),
    ('S', 0x446b414, 'mov rax, rbx'),
    ('S', 0x28cf71f, 'add r12, 0x7c0'), ('S', 0x28cf726, 'mov rdi, r12'), ('S', 0x28cf729, 'xor esi, esi'),
    ('S', 0x538ed43, 'add r13, 0x7c0'), ('S', 0x538ed4a, 'mov rdi, r13'), ('S', 0x538ed4d, 'xor esi, esi'),
    ('S', 0x5399b63, 'add r13, 0x1330'), ('S', 0x5399b6a, 'mov rdi, r13'), ('S', 0x5399b6d, 'xor esi, esi'),
]
# RIP-relative call slots: (claim, va, slot, relocation target)
SLOT_CALLS = [
    ('S', 0x28cf72b, 0x64e6ad8, SELECTOR), ('S', 0x538ed4f, 0x64e6ad8, SELECTOR),
    ('S', 0x5399b6f, 0x64e6ad8, SELECTOR),
    ('Q', 0x297c45f, 0x64e6a68, 0x446af70), ('Q', 0x297c489, 0x64e6dc0, RESOLVE),
]
QUERY_OWN_SLOT, FREE_SLOT, GET_BY_NAME_SLOT, RESOLVE_SLOT = 0x64e6dc8, 0x64df4a0, 0x64e6a68, 0x64e6dc0
UNWRAP_FAILED_SLOT, BUILTIN_ONCE, BUILTIN_BASE = 0x64df830, 0x64fd8f0, 0x64fb8f0
SELECTOR_DROP, SELECTOR_PANIC_SLOT = 0x44e0810, 0x64df6a0
# Drop glue, unwind resume, the panic in cleanup and the out-of-bounds expect.
SELECTOR_CALLS = ['0x44e0810', '0x63f0a50', '0x64df4c0->0x1680cab', '0x64df6a0->0x1680c30']

# D: the source of each miss payload. Per-ID sites: (FDE, payload store, guard
# compare, register). Pair checks: r13 at the payload store over the whole FDE,
# with the latch copy expected. Registration loops: the frame dword [rsp+0x200]
# at the payload read, inside the loop window [start, end) plus the miss block.
PER_ID_PAYLOAD = [(0x297c430, 0x297c5bd, 0x297c476, 'rbp'), (0x3c42130, 0x3c4244b, 0x3c4226b, 'r13')]
PAIR_PAYLOAD = {0x2c440c0: (0x2c44718, 0x2c44195), 0x55a5f10: (0x55a6568, 0x55a5fe5),
                0x55a6750: (0x55a6da8, 0x55a6825)}
LOOP_WINDOW = {0x28cd7a0: (0x28d3c4c, 0x28d3e61, 0x28d58d2, 0x28d3c8a),
               0x538cd30: (0x5392d12, 0x5392f27, 0x5394968, 0x5392d50),
               0x5397b50: (0x539db32, 0x539dd47, 0x539f788, 0x539db70)}
PAYLOAD_SLOT = 0x200
MISS_BLOCK = 0x14          # mov rax,[rsp+8]; mov word [rax],0x16a; mov ecx,[rsp+0x200]; mov [rax+4],ecx

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_md.detail = True
RDX = {cx.X86_REG_RDX, cx.X86_REG_EDX, cx.X86_REG_DX, cx.X86_REG_DL, cx.X86_REG_DH}
FULL_RDX = {cx.X86_REG_RDX, cx.X86_REG_EDX}
FAMILY = {'rbp': {cx.X86_REG_RBP, cx.X86_REG_EBP, cx.X86_REG_BP, cx.X86_REG_BPL},
          'r13': {cx.X86_REG_R13, cx.X86_REG_R13D, cx.X86_REG_R13W, cx.X86_REG_R13B}}


class Static:
    def __init__(self, data):
        self.img = x.Image(data)
        self.base, self.tb = self.img.text_bytes()
        self.rel = self.img.relative()
        self.cache = {}

    def at(self, va):
        if va not in self.cache:
            off = va - self.base
            self.cache[va] = next(_md.disasm(self.tb[off:off + 16], va), None)
        return self.cache[va]

    def body(self, start):
        if ('body', start) not in self.cache:
            s, e = self.img.exact_fde(start)
            self.cache[('body', start)] = list(_md.disasm(self.tb[s - self.base:e - self.base], s))
        return self.cache[('body', start)]

    @staticmethod
    def rip(i):
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        return i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1) if m else None

    def target(self, i):
        r = self.rip(i)
        if r is not None:
            return self.rel.get(r)
        try:
            return int(i.op_str, 16)
        except ValueError:
            return None

    def calls(self, start):
        """Direct targets and RELATIVE slot targets of every call or outward jump."""
        s, e = self.img.exact_fde(start)
        direct, slots = set(), {}
        for i in self.body(start):
            if i.mnemonic == 'call' or i.mnemonic == 'jmp' or i.mnemonic.startswith('j'):
                r = self.rip(i)
                if r is not None and i.mnemonic in ('call', 'jmp'):
                    slots[r] = self.rel.get(r)
                    continue
                try:
                    t = int(i.op_str, 16)
                except ValueError:
                    continue
                if i.mnemonic == 'call' or not s <= t < e:
                    direct.add(t)
        return direct, slots

    def hit_and_miss(self, site):
        call = self.at(site)
        t = self.at(site + call.size)
        if (t.mnemonic, t.op_str) != ('test', 'rax, rax'):
            return None
        j = self.at(t.address + t.size)
        while not j.mnemonic.startswith('j'):
            if j.mnemonic != 'mov' or FULL_RDX & set(j.regs_access()[0]):
                return None
            j = self.at(j.address + j.size)
        tgt = int(j.op_str, 16)
        nxt = j.address + j.size
        return (nxt, tgt) if j.mnemonic == 'jne' else (tgt, nxt)

    def rdx_walk(self, start, bounds, depth, out):
        """Every path from `start` while rdx still holds the search's index."""
        s, e = bounds
        work, seen = [start], set()
        while work:
            va = work.pop()
            while True:
                if va in seen:
                    break
                if not s <= va < e:
                    out['open'].append(f'leaves {s:#x} at {va:#x}')
                    break
                seen.add(va)
                i = self.at(va)
                ops = i.op_str.split(', ')
                if i.mnemonic in ('xor', 'sub') and len(ops) == 2 and ops[0] == ops[1] and ops[0] in ('edx', 'rdx'):
                    break
                r, w = i.regs_access()
                if RDX & set(r):
                    out['reads'].append(f'{i.address:#x} {i.mnemonic} {i.op_str}')
                    break
                if i.mnemonic == 'call':
                    t = self.target(i)
                    if t is None or depth == 0:
                        out['open'].append(f'{i.address:#x} {i.mnemonic} {i.op_str}')
                    elif t not in out['callees']:
                        out['callees'].add(t)
                        try:
                            cb = self.img.exact_fde(t)
                        except x.EvidenceError:
                            out['open'].append(f'{i.address:#x} call {t:#x} not an FDE start')
                            break
                        self.rdx_walk(t, cb, depth - 1, out)
                    break
                if FULL_RDX & set(w):
                    break
                if i.mnemonic in ('ret', 'ud2'):
                    break
                if i.mnemonic == 'jmp':
                    try:
                        va = int(i.op_str, 16)
                        continue
                    except ValueError:
                        out['open'].append(f'{i.address:#x} {i.mnemonic} {i.op_str}')
                        break
                if i.mnemonic.startswith('j'):
                    work.append(int(i.op_str, 16))
                va = i.address + i.size


    def successors(self, i):
        """Intra-FDE successors of one instruction; the second value names an open indirect jump."""
        nxt = i.address + i.size
        if i.mnemonic in ('ret', 'ud2', 'int3', 'hlt'):
            return [], None
        if i.mnemonic.startswith('j'):
            try:
                t = int(i.op_str, 16)
            except ValueError:
                return [], f'{i.address:#x} {i.mnemonic} {i.op_str}'
            return ([t] if i.mnemonic == 'jmp' else [t, nxt]), None
        return [nxt], None   # calls return; callee-saved registers and this frame's slots are not callee-written

    def reaching(self, fde, use, is_def, ranges=None):
        """Definitions of one location that reach `use`, as sorted addresses plus
        'entry' (the value on entry to the FDE, or to ranges[0] when given).
        With `ranges`, only edges inside them are followed."""
        body = {i.address: i for i in self.body(fde)}
        if ranges is None:
            start, inside = fde, body.__contains__
        else:
            start = ranges[0][0]

            def inside(a):
                return a in body and any(lo <= a < hi for lo, hi in ranges)
        state, opens, work = {start: frozenset(['entry'])}, [], [start]
        while work:
            a = work.pop()
            i = body[a]
            out = frozenset([hex(a)]) if is_def(i) else state[a]
            nxt, op = self.successors(i)
            if op:
                opens.append(op)
            for t in nxt:
                if inside(t) and not state.get(t, frozenset()) >= out:
                    state[t] = state.get(t, frozenset()) | out
                    work.append(t)
        return sorted(state.get(use, ())), sorted(set(opens))

    def jump_table_targets(self, fde):
        """Targets of every `jmp reg` table in the FDE: the int32 entries after the
        nearest preceding `lea reg, [rip + table]`, read while they land inside the
        FDE (over-reading only adds targets)."""
        s, e = self.img.exact_fde(fde)
        body = self.body(fde)
        out, unresolved = set(), []
        for k, i in enumerate(body):
            if i.mnemonic != 'jmp' or re.fullmatch(r'0x[0-9a-f]+', i.op_str) or '[rip' in i.op_str:
                continue
            base = next((self.rip(c) for c in reversed(body[max(0, k - 8):k])
                         if c.mnemonic == 'lea' and '[rip' in c.op_str), None)
            if base is None:
                unresolved.append(hex(i.address))
                continue
            for n in range(4096):
                o = self.img.offset(base + 4 * n)
                t = base + struct.unpack('<i', bytes(self.img.blob[o:o + 4]))[0]
                if not s <= t < e:
                    break
                out.add(t)
        return out, unresolved


def writes_reg(family):
    return lambda i: bool(FAMILY[family] & set(i.regs_access()[1]))


# Instructions whose first memory operand is only read. Every other instruction
# with a memory first operand counts as a store: Capstone 5 marks the store
# `movq qword ptr [rsp + 0x200], xmm0` (0x28cdd10) as a read.
READ_ONLY_FIRST = {'cmp', 'test', 'bt', 'push', 'call', 'jmp', 'mul', 'imul', 'div', 'idiv',
                   'ucomisd', 'ucomiss', 'comisd', 'comiss', 'ptest'}


def writes_frame_dword(disp):
    def is_def(i):
        for n, o in enumerate(i.operands):
            if o.type == cx.X86_OP_MEM and o.mem.base == cx.X86_REG_RSP and o.mem.index == 0 \
                    and o.mem.disp < disp + 4 and disp < o.mem.disp + o.size \
                    and (o.access & capstone.CS_AC_WRITE or n == 0 and i.mnemonic not in READ_ONLY_FIRST):
                return True
        return False
    return is_def


def payload_sources(st):
    """D: reaching definitions of every miss payload's source."""
    out = {'per_id': [], 'pair': [], 'loop': []}
    for fde, store, guard, reg in PER_ID_PAYLOAD:
        at_store, o1 = st.reaching(fde, store, writes_reg(reg))
        at_guard, o2 = st.reaching(fde, guard, writes_reg(reg))
        out['per_id'].append({'fde': hex(fde), 'register': reg, 'at_store': at_store, 'at_guard': at_guard,
                              'open': o1 + o2})
    for fde, (store, latch) in PAIR_PAYLOAD.items():
        defs, opens = st.reaching(fde, store, writes_reg('r13'))
        all_defs = [hex(i.address) for i in st.body(fde) if writes_reg('r13')(i)]
        out['pair'].append({'fde': hex(fde), 'store': hex(store), 'reaching': defs, 'open': opens,
                            'r13_writes': all_defs})
    for fde, (lo, hi, miss, latch) in LOOP_WINDOW.items():
        ranges = [(lo, hi), (miss, miss + MISS_BLOCK)]
        read = miss + 10
        defs, opens = st.reaching(fde, read, writes_frame_dword(PAYLOAD_SLOT), ranges)
        table, unresolved = st.jump_table_targets(fde)
        entering = []
        for i in st.body(fde):
            if i.mnemonic.startswith('j') and not any(a <= i.address < b for a, b in ranges):
                try:
                    t = int(i.op_str, 16)
                except ValueError:
                    continue
                if any(a <= t < b for a, b in ranges):
                    entering.append(f'{i.address:#x}->{t:#x}')
        inner = [i for i in st.body(fde) if any(a <= i.address < b for a, b in ranges)]
        out['loop'].append({
            'fde': hex(fde), 'window': [hex(lo), hex(hi)], 'miss_block': hex(miss), 'read': hex(read),
            'reaching': defs, 'open': opens,
            'slot_writes_in_window': [hex(i.address) for i in inner if writes_frame_dword(PAYLOAD_SLOT)(i)],
            'slot_writes_elsewhere': len([i for i in st.body(fde) if writes_frame_dword(PAYLOAD_SLOT)(i)])
            - len([i for i in inner if writes_frame_dword(PAYLOAD_SLOT)(i)]),
            'entering_jumps': entering, 'unresolved_tables': unresolved,
            'table_targets_in_window': sorted(hex(t) for t in table if any(a <= t < b for a, b in ranges)),
            'table_targets': len(table),
            'frame_escapes_in_window': sorted({f'{i.mnemonic} {i.op_str}' for i in inner if i.mnemonic == 'lea'
                                               and '[rsp' in i.op_str})})
    return out


def rel32_users(st, target):
    """(site, FDE start) of every direct call/jmp/jcc to `target` in FDE-covered .text."""
    import numpy as np
    out = []
    n = len(st.tb)
    for a in range(4):
        cnt = (n - a) // 4
        arr = np.frombuffer(st.tb, dtype='<i4', count=cnt, offset=a).astype(np.int64)
        dst = arr + st.base + a + 4 * np.arange(cnt, dtype=np.int64) + 4
        for k in np.nonzero(dst == target)[0]:
            p = st.base + a + 4 * int(k)
            try:
                f, e = st.img.fde(p)
            except x.EvidenceError:
                continue
            for i in st.body(f):
                direct = None if st.rip(i) is not None else st.target(i)
                if i.address < p < i.address + i.size and target in (st.rip(i), direct):
                    out.append((hex(i.address), hex(f)))
                    break
    return sorted(set(out))


# ---------------------------------------------------------------- emulation
class Harness:
    def __init__(self, image, real, patches=None):
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(real)
        self.calls = []

    def reset(self):
        self.m.memory.reset()
        self.m.seen = set()
        self.top = x.HEAP_BASE + 0x40
        self.calls = []

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        return at

    def put(self, at, value, size=8):
        self.m.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)


def run_selector(image, length, index, patches=None):
    h = Harness(image, {SELECTOR, SELECTOR_DROP}, patches)
    h.reset()

    def panic(m):
        raise x.Panicked('selector index out of bounds')
    h.m.memory.statics[SELECTOR_PANIC_SLOT] = x.MARK_BASE + 1
    h.m.slots[x.MARK_BASE + 1] = panic
    rows = 0x5000000000
    lst = h.alloc(0x18, 8)
    for k, v in enumerate((length, rows, length)):
        h.put(lst + 8 * k, v)
    heap0 = bytes(h.m.memory.heap[:0x1000])
    frame0 = bytes(h.m.memory.stack[-0x100:])
    try:
        ret = h.m.run(SELECTOR, {x.RDI: lst, x.RSI: index})
    except x.Panicked:
        return {'length': length, 'index': index, 'result': 'panic',
                'heap_unchanged': bytes(h.m.memory.heap[:0x1000]) == heap0}
    return {'length': length, 'index': index, 'result': 'row',
            'row_offset': ret - rows if ret >= rows else None,
            'heap_unchanged': bytes(h.m.memory.heap[:0x1000]) == heap0,
            'caller_frame_unchanged': bytes(h.m.memory.stack[-0x100:]) == frame0}


def run_query(image, map_ids, query_id, patches=None):
    """0x297c430 on a dex whose store holds `map_ids` in a flat map."""
    h = Harness(image, {QUERY, RESOLVE, SEARCH}, patches)
    h.reset()
    st = h.m.memory.statics
    store = h.alloc(0x60, 8)
    arr = h.alloc(72 * max(len(map_ids), 1), 8)
    for i, ident in enumerate(sorted(map_ids)):
        e = arr + 72 * i
        h.put(e, ident, 4)
        for k, v in enumerate((0, 1, 0, 0, 8, 0, 0, 0x1000 + ident)):
            h.put(e + 8 + 8 * k, v)
    for k, v in enumerate((len(map_ids), arr, 0, len(map_ids))):
        h.put(store + 0x30 + 8 * k, v)
    h.put(store + 0x58, 0x5858)
    seen = {}

    def get_by_name(m):
        seen['get_by_name_rsi'] = m.regs[x.RSI]
        out = m.regs[x.RDI]
        h.put(out, 0x1a2, 2)
        h.put(out + 8, store)

    def own(m):
        view = m.regs[x.RSI]
        seen['view'] = [h.get(view + 8 * k) for k in range(4)]

    def free(m):
        seen['freed'] = True

    def unwrap_failed(m):
        raise x.Panicked('missing custom ID')
    hooks = {GET_BY_NAME_SLOT: get_by_name, QUERY_OWN_SLOT: own, FREE_SLOT: free,
             UNWRAP_FAILED_SLOT: unwrap_failed}
    for n, (slot, hook) in enumerate(hooks.items()):
        st[slot] = x.MARK_BASE + 1 + n
        h.m.slots[x.MARK_BASE + 1 + n] = hook
    st[RESOLVE_SLOT] = RESOLVE
    st[BUILTIN_ONCE] = 0
    base = 0x5100000000
    req = h.alloc(0x20, 8)
    for k, v in enumerate((0, 1, 0)):
        h.put(req + 8 * k, v)
    h.put(req + 0x18, query_id, 4)
    out = h.alloc(0x80, 16)
    h.m.run(QUERY, {x.RDI: out, x.RSI: req, x.RDX: base})
    row = {'map_ids': sorted(map_ids), 'id': query_id,
           'search_ran': SEARCH in h.m.seen, 'resolver_ran': RESOLVE in h.m.seen,
           'get_by_name_arg_offset': seen.get('get_by_name_rsi', 0) - base,
           'outer_word': h.get(out), 'tag': h.get(out + 0x10, 2)}
    if row['tag'] == 0x16a:
        row['payload'] = h.get(out + 0x14, 4)
    if 'view' in seen:
        name_ptr, name_len, tiers, metadata = seen['view']
        if tiers == BUILTIN_BASE + 32 * query_id:
            row['resolved'] = ['builtin', query_id, metadata]
        else:
            row['resolved'] = ['map entry', (tiers - 0x18 - 8 - arr) // 72, metadata - 0x1000]
    return row


# Pair checks: (FDE, the direct call that receives the accepted pairs).
PAIR_FDES = {0x2c440c0: 0x2c43ef0, 0x55a5f10: 0x55a5d40, 0x55a6750: 0x55a5b70}
SPLIT_SEARCHER = 0x43cd290                     # ':' searcher (stubbed: no ':')
DEX_SLOT, ASSET_SLOT, GROW_SLOT = 0x64e6a68, 0x64e69b8, 0x64e6b90
INCOMING_R13 = 0x13131313dead0d13              # the caller's r13 in the pair-check runs
PLANTED_SLOT = 0x5eed0200                      # [rsp+0x200] before the loop window
LOOP_VEC = {0x28cd7a0: 0x310, 0x538cd30: 0x2f0, 0x5397b50: 0x2f0}
# (pairs, custom-map IDs); names are one-byte strings, each lookup returns 0x10000 + byte.
BATCH_CASES = [([('A', 7), ('B', 51)], [50]), ([('B', 51)], [50]), ([('A', 50), ('B', 60)], [50]),
               ([('A', 49), ('C', 50), ('B', 0xffffffff)], [50]), ([('A', 60), ('B', 7), ('C', 61)], [60]),
               ([('A', 0), ('B', 50)], [50]), ([('A', 0)], []),
               # An accepted ID 0 (below 50, no lookup) latches as the previous ID,
               # so a later miss reports previous 0, not None -- distinct from a
               # first-pair miss and from the tested missing ID.
               ([('A', 0), ('B', 51)], [50]), ([('C', 50), ('A', 0), ('B', 51)], [50]),
               ([('D', 1), ('E', 0), ('F', 52)], [50])]


def batch_harness(h, map_ids, log):
    """Store with a flat custom map, and stubs for the two name lookups, Vec growth and free."""
    store = h.alloc(0x60, 8)
    arr = h.alloc(72 * max(len(map_ids), 1), 8)
    for i, ident in enumerate(sorted(map_ids)):
        h.put(arr + 72 * i, ident, 4)
    for k, v in enumerate((len(map_ids), arr, 0, len(map_ids))):
        h.put(store + 0x30 + 8 * k, v)

    def dex(m):
        log.append(['dex', m.regs[x.RDX], m.regs[x.RCX]])
        h.put(m.regs[x.RDI], 0x1a2, 2)
        h.put(m.regs[x.RDI] + 8, store)

    def asset(m):
        name = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        log.append(['asset', name.decode(), m.regs[x.RCX] == store])
        h.put(m.regs[x.RDI], 0x1a2, 2)
        h.put(m.regs[x.RDI] + 8, 0x10000 + name[0])

    def grow(m):
        v = m.regs[x.RDI]
        cap, ptr = h.get(v), h.get(v + 8)
        new = max(4, 2 * cap)
        buf = h.alloc(16 * new, 8)
        if cap:
            m.memory.copy(buf, ptr, 16 * cap)
        h.put(v, new)
        h.put(v + 8, buf)
    for n, (slot, hook) in enumerate(((DEX_SLOT, dex), (ASSET_SLOT, asset), (GROW_SLOT, grow),
                                      (FREE_SLOT, lambda m: None))):
        h.m.memory.statics[slot] = x.MARK_BASE + 1 + n
        h.m.slots[x.MARK_BASE + 1 + n] = hook
    return store


def pair_input(h, pairs):
    """A flat VecDeque<(String, u32)>: 32-byte elements, ID at +0x18."""
    arr = h.alloc(32 * max(len(pairs), 1), 8)
    for i, (name, ident) in enumerate(pairs):
        p = h.alloc(len(name), 1)
        h.m.memory.put_bytes(p, name.encode())
        for k, v in enumerate((len(name), p, len(name))):
            h.put(arr + 32 * i + 8 * k, v)
        h.put(arr + 32 * i + 0x18, ident, 4)
    return arr


def read_pairs(h, vec):
    ptr, n = h.get(vec + 8), h.get(vec + 16)
    return [[chr(h.get(ptr + 16 * i) - 0x10000), h.get(ptr + 16 * i + 8, 4)] for i in range(n)]


def run_pair(image, fde, pairs, map_ids, patches=None):
    """One pair-check FDE from its entry: the real search, stubbed lookups."""
    h = Harness(image, {fde, SEARCH}, patches)
    h.reset()
    log, got = [], {}
    batch_harness(h, map_ids, log)
    h.m.calls[SPLIT_SEARCHER] = lambda m: h.put(m.regs[x.RDI], 0, 1)

    def accepted(m):
        got['base'] = m.regs[x.RDI]
        got['pairs'] = read_pairs(h, m.regs[x.RSI])
    h.m.calls[PAIR_FDES[fde]] = accepted
    arr = pair_input(h, pairs)
    desc = h.alloc(0x20, 8)
    for k, v in enumerate((len(pairs), arr, 0, len(pairs))):
        h.put(desc + 8 * k, v)
    out = h.alloc(0x80, 16)
    base = 0x5100000000
    h.m.run(fde, {x.RDI: out, x.RSI: base, x.RDX: desc, x.R13: INCOMING_R13})
    row = {'fde': hex(fde), 'pairs': [list(p) for p in pairs], 'map_ids': sorted(map_ids),
           'tag': h.get(out, 2), 'searched': SEARCH in h.m.seen,
           'dex_names': sorted({(d[1], d[2]) for d in log if d[0] == 'dex'})}
    if row['tag'] == 0x16a:
        row['payload'] = h.get(out + 4, 4)
    if got:
        row['passed_on'] = got['pairs']
        row['passed_base'] = got['base'] == base
    return row


def run_loop(image, fde, pairs, map_ids, patches=None):
    """A registration loop's window with a planted frame, stepped until it leaves
    the window and the miss block at its own frame level."""
    lo, hi, miss, _ = LOOP_WINDOW[fde]
    h = Harness(image, {SEARCH}, patches)
    h.reset()
    log = []
    store = batch_harness(h, map_ids, log)
    m = h.m
    arr = pair_input(h, pairs)
    out = h.alloc(0x80, 16)
    m.regs = [x.POISON] * 16
    for r in x.CALLEE_SAVED:
        m.regs[r] = 0x1111111111111100 + r
    sp = x.STACK_TOP - 0x2000
    m.regs[x.RSP], m.regs[x.RAX] = sp, 2
    vec = LOOP_VEC[fde]
    for off, v in ((8, out), (0x18, store), (0x130, 2), (0x138, len(pairs)), (0x140, arr), (0x148, 0),
                   (0x150, len(pairs)), (vec, 0), (vec + 8, 8), (vec + 16, 0)):
        h.put(sp + off, v)
    h.put(sp + PAYLOAD_SLOT, PLANTED_SLOT, 4)
    pc, steps = lo, 0
    while m.regs[x.RSP] != sp or lo <= pc < hi or miss <= pc < miss + MISS_BLOCK:
        row = m.cache.get(pc)
        if row is None:
            row = m.cache[pc] = x.decode(m.read_code, pc)
        m.seen.add(pc)
        pc = m.step(row)
        steps += 1
        if steps > 50000:
            raise x.Halt('loop window step limit')
    row = {'fde': hex(fde), 'pairs': [list(p) for p in pairs], 'map_ids': sorted(map_ids),
           'exit': 'miss' if pc == miss + MISS_BLOCK else hex(pc), 'searched': SEARCH in m.seen,
           'accepted': read_pairs(h, sp + vec), 'lookups_on_store': all(d[2] for d in log if d[0] == 'asset')}
    if row['exit'] == 'miss':
        row['tag'] = h.get(out, 2)
        row['payload'] = h.get(out + 4, 4)
    return row


QUERY_CASES = [([50, 60], i) for i in (0, 1, 7, 49, 50, 51, 60, 0xffffffff)] + [([], 0), ([], 50)]
SELECTOR_CASES = [(3, 0), (3, 2), (3, 3), (0, 0), (1, 1)]


def emulate(patches=None, parts=('selector', 'query', 'pair', 'loop')):
    image = x.Image(TARGET.read_bytes())
    out = {}
    if 'selector' in parts:
        out['selector'] = [run_selector(image, length, index, patches) for length, index in SELECTOR_CASES]
    if 'query' in parts:
        out['query'] = []
        for ids, q in QUERY_CASES:
            try:
                out['query'].append(run_query(image, ids, q, patches))
            except (x.Halt, x.Panicked) as exc:
                out['query'].append({'map_ids': ids, 'id': q, 'halt': str(exc)})
    for part, fdes, run in (('pair', PAIR_FDES, run_pair), ('loop', LOOP_WINDOW, run_loop)):
        if part not in parts:
            continue
        out[part] = []
        for fde in fdes:
            for pairs, ids in BATCH_CASES:
                try:
                    out[part].append(run(image, fde, pairs, ids, patches))
                except (x.Halt, x.Panicked) as exc:
                    out[part].append({'fde': hex(fde), 'pairs': [list(p) for p in pairs], 'map_ids': ids,
                                      'halt': str(exc)})
    return out


def batch_model(pairs, map_ids):
    """What the six batch sites report: the first miss stops the batch with the
    ID of the pair accepted just before it, or None (never set) on the first pair."""
    previous = None
    for _, ident in pairs:
        if ident >= 50 and ident not in map_ids:
            return 'miss', previous
        previous = ident
    return 'passed', None


def below_50(st, cmp_va, hit):
    """Successor of the guard for IDs below 50, then straight-line code to the hit target."""
    i = st.at(cmp_va)
    if not (i and i.mnemonic == 'cmp' and i.op_str.endswith(', 0x32')):
        return None
    j = st.at(i.address + i.size)
    while j and j.mnemonic == 'mov':
        j = st.at(j.address + j.size)
    if not j or j.mnemonic not in ('jb', 'jae'):
        return None
    va = int(j.op_str, 16) if j.mnemonic == 'jb' else j.address + j.size
    path = [hex(va)]
    for _ in range(6):
        if va == hit:
            return {'jcc': f'{j.address:#x} {j.mnemonic}', 'path': path, 'reaches_hit': True}
        k = st.at(va)
        if k.mnemonic in ('call', 'ret') or k.mnemonic.startswith('j') and k.mnemonic != 'jmp':
            break
        va = int(k.op_str, 16) if k.mnemonic == 'jmp' else k.address + k.size
        path.append(hex(va))
    return {'jcc': f'{j.address:#x} {j.mnemonic}', 'path': path, 'reaches_hit': va == hit}


# ---------------------------------------------------------------- derivation
def derive(data, run_emulation=True, patches=None):
    st = Static(data)
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': hashlib.sha256(data).hexdigest(),
                      'size': len(data)}}
    rec['fdes'] = {}
    for f in sorted({u[1] for u in USERS} | {SEARCH, SELECTOR, SELECTOR_DROP}):
        try:
            s, e = st.img.exact_fde(f)
            rec['fdes'][hex(f)] = e - s
        except x.EvidenceError:
            rec['fdes'][hex(f)] = None
    anchors = []
    for claim, va, text in ANCHORS:
        i = st.at(va)
        anchors.append({'claim': claim, 'va': hex(va), 'asm': f'{i.mnemonic} {i.op_str}' if i else None,
                        'hex': i.bytes.hex() if i else None, 'expected': text})
    for claim, va, slot, tgt in SLOT_CALLS:
        i = st.at(va)
        r = st.rip(i) if i else None
        anchors.append({'claim': claim, 'va': hex(va), 'slot': hex(r) if r else None,
                        'slot_target': hex(st.rel.get(r, 0)) if r else None,
                        'expected': [hex(slot), hex(tgt)]})
    rec['anchors'] = anchors
    c = {'search_users': rel32_users(st, SEARCH)}
    sites = []
    for site, fde, role in USERS:
        row = {'site': hex(site), 'fde': hex(fde), 'role': role}
        if (site, fde, role) in MEMBERSHIP:
            hm = st.hit_and_miss(site)
            row['hit_miss'] = [hex(v) for v in hm] if hm else None
            if hm:
                walk = {'reads': [], 'open': [], 'callees': set()}
                st.rdx_walk(hm[0], st.img.fde(site), 3, walk)
                row['index_reads'] = walk['reads']
                row['index_open'] = walk['open']
                row['walked_callees'] = sorted(hex(v) for v in walk['callees'])
            direct, slots = st.calls(fde)
            row['below_50'] = below_50(st, GUARD_AT[site], hm[0] if hm else None)
            row['writers_direct'] = sorted(WRITERS[t] for t in direct if t in WRITERS)
            row['writers_by_slot'] = sorted(f'{WRITERS[t]} via {s:#x}' for s, t in slots.items() if t in WRITERS)
        sites.append(row)
    c['sites'] = sites
    c['loop_slot_writes'] = {hex(f): [hex(i.address) for i in st.body(f) if i.mnemonic == 'mov'
                                      and i.op_str.startswith(f'qword ptr [rsp + {s}], ')]
                             for f, s in LOOP_SLOT.items()}
    c['search_stores'] = [f'{i.address:#x} {i.mnemonic} {i.op_str}' for i in st.body(SEARCH)
                          if any(o.type == cx.X86_OP_MEM and o.access & capstone.CS_AC_WRITE
                                 for o in i.operands)]
    c['selector_calls'] = sorted(hex(t) for t in st.calls(SELECTOR)[0]) + \
        sorted(f'{s:#x}->{t:#x}' for s, t in st.calls(SELECTOR)[1].items())
    c['insert_slot_users'] = rel32_users(st, INSERT_SLOT)
    c['payload_sources'] = payload_sources(st)
    rec['census'] = c
    if run_emulation:
        rec['emulation'] = emulate(patches)
    return rec


def problems_in(rec):
    p = []
    if rec['target']['sha256'] != SHA256 or rec['target']['size'] != SIZE:
        p.append('target identity')
    if any(v is None for v in rec['fdes'].values()):
        p.append('a named function is not an FDE start')
    for a in rec['anchors']:
        if 'asm' in a and a['asm'] != a['expected']:
            p.append(f"anchor {a['va']}: {a['asm']!r} != {a['expected']!r}")
        if 'slot' in a and [a['slot'], a['slot_target']] != a['expected']:
            p.append(f"slot call {a['va']}: {a['slot']} -> {a['slot_target']}")
    c = rec['census']
    want_users = sorted((hex(s), hex(f)) for s, f, _ in USERS)
    if [tuple(u) for u in c['search_users']] != want_users:
        p.append(f"search users changed: {c['search_users']}")
    for row in c['sites']:
        if row['role'] in ('custom insert', 'resolver'):
            continue
        if not row.get('hit_miss'):
            p.append(f"{row['site']}: not a test-and-branch on the search result")
            continue
        if row['index_reads'] or row['index_open']:
            p.append(f"{row['site']}: index used on the hit path: {row['index_reads']} {row['index_open']}")
        if not row['below_50'] or not row['below_50']['reaches_hit']:
            p.append(f"{row['site']}: the below-50 branch does not reach the hit code: {row['below_50']}")
        if row['writers_direct']:
            p.append(f"{row['site']}: FDE calls a map writer directly: {row['writers_direct']}")
        want_slot = ['custom insert via 0x64e6b20'] if int(row['fde'], 16) in SHAPE_A else []
        if row['writers_by_slot'] != want_slot:
            p.append(f"{row['site']}: writer slots {row['writers_by_slot']}")
    for f, va in (('0x28cd7a0', '0x28d3c55'), ('0x538cd30', '0x5392d1b'), ('0x5397b50', '0x539db3b')):
        if va not in c['loop_slot_writes'][f]:
            p.append(f'loop slot write {va} missing in {f}')
    if c['search_stores']:
        p.append(f"the search stores to memory: {c['search_stores']}")
    if c['selector_calls'] != SELECTOR_CALLS:
        p.append(f"selector call set: {c['selector_calls']}")
    users = sorted({f for _, f in c['insert_slot_users']})
    if users != sorted(['0x28cd7a0', '0x2c47660', '0x38b4700', '0x538cd30', '0x5397b50', '0x55aca20', '0x55b2720']):
        p.append(f'insert slot users changed: {users}')
    d = c['payload_sources']
    for r in d['per_id']:
        # The register stored as the payload has one definition, the same one the guard compares.
        if len(r['at_store']) != 1 or r['at_store'] != r['at_guard'] or 'entry' in r['at_store'] or r['open']:
            p.append(f"per-ID payload source {r['fde']}: store {r['at_store']} guard {r['at_guard']} {r['open']}")
    for r in d['pair']:
        latch = hex(PAIR_PAYLOAD[int(r['fde'], 16)][1])
        if r['reaching'] != sorted([latch, 'entry']) or r['open']:
            p.append(f"reaching definitions of r13 at {r['store']}: {r['reaching']} {r['open']}")
    for r in d['loop']:
        latch = hex(LOOP_WINDOW[int(r['fde'], 16)][3])
        if r['reaching'] != sorted([latch, 'entry']) or r['open'] or r['slot_writes_in_window'] != [latch]:
            p.append(f"reaching definitions of [rsp+0x200] at {r['read']}: {r['reaching']} {r['open']} "
                     f"{r['slot_writes_in_window']}")
        if r['entering_jumps'] or r['unresolved_tables'] or r['table_targets_in_window']:
            p.append(f"loop window {r['window']} has another entry: {r['entering_jumps']} "
                     f"{r['unresolved_tables']} {r['table_targets_in_window']}")
    return p


def emulation_problems(rec):
    p = []
    e = rec['emulation']
    sel = {(r['length'], r['index']): r for r in e.get('selector', [])}
    want = {(3, 0): 0, (3, 2): 2 * 0x510, (1, 1): None, (3, 3): None, (0, 0): None} if sel else {}
    for k, off in want.items():
        r = sel[k]
        if off is None:
            if r['result'] != 'panic' or not r['heap_unchanged']:
                p.append(f'selector {k}: {r}')
        elif (r['result'], r.get('row_offset'), r['heap_unchanged'], r.get('caller_frame_unchanged')) != ('row', off, True, True):
            p.append(f'selector {k}: {r}')
    q = {(tuple(r['map_ids']), r['id']): r for r in e.get('query', [])}
    for (ids, i), r in q.items():
        if 'halt' in r:
            p.append(f'query {ids} {i}: {r["halt"]}')
            continue
        if r['get_by_name_arg_offset'] != 0x1330:
            p.append(f'query {ids} {i}: get_by_name argument {r["get_by_name_arg_offset"]:#x}')
        below = i < 50
        if r.get('search_ran') == below:
            p.append(f'query {ids} {i}: search ran={r["search_ran"]}')
        if below:
            ok = r['tag'] == 0x1a2 and r.get('resolved') == ['builtin', i, 0x5858]
        elif i in ids:
            ok = r['tag'] == 0x1a2 and r.get('resolved') == ['map entry', sorted(ids).index(i), i]
        else:
            ok = r['tag'] == 0x16a and r.get('payload') == i and not r['resolver_ran'] and 'resolved' not in r
        if not ok or r['outer_word'] != 0:
            p.append(f'query {ids} {i}: {r}')
    for part in ('pair', 'loop'):
        for r in e.get(part, []):
            if 'halt' in r:
                p.append(f"{part} {r['fde']} {r['pairs']}: {r['halt']}")
                continue
            pairs = [tuple(v) for v in r['pairs']]
            kind, previous = batch_model(pairs, r['map_ids'])
            unset = INCOMING_R13 & 0xffffffff if part == 'pair' else PLANTED_SLOT
            stop = next((k for k, (_, i) in enumerate(pairs) if i >= 50 and i not in r['map_ids']), len(pairs) - 1)
            if r['searched'] != any(i >= 50 for _, i in pairs[:stop + 1]):
                p.append(f"{part} {r['fde']} {r['pairs']}: search ran={r['searched']}")
            if kind == 'miss':
                got = (r.get('tag'), r.get('payload'))
                want_miss = (0x16a, unset if previous is None else previous)
                if got != want_miss or part == 'loop' and r['exit'] != 'miss':
                    p.append(f"{part} payload {r['fde']} {r['pairs']} {r['map_ids']}: {got} != {want_miss}")
            elif part == 'pair':
                if (r['tag'], r.get('passed_on'), r.get('passed_base')) != (0x1a2, r['pairs'], True):
                    p.append(f"pair passed {r['fde']} {r['pairs']}: {r}")
            elif r['exit'] == 'miss' or r['accepted'] != r['pairs']:
                p.append(f"loop passed {r['fde']} {r['pairs']}: {r}")
            if part == 'pair' and r['dex_names'] != [[1, 0]]:
                p.append(f"pair {r['fde']}: dex lookups {r['dex_names']}")
            if part == 'loop' and not r['lookups_on_store']:
                p.append(f"loop {r['fde']}: asset lookup not on the planted store")
    return p


PINNED = {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256, 'size': SIZE}


def claim_problems(image):
    """problems_in() on a corrupted image with the target identity pinned, so
    only a claim check can reject it."""
    r = json.loads(json.dumps(derive(image, False), sort_keys=True))
    r['target'] = dict(PINNED)
    return problems_in(r)


def controls(data, rec):
    """Corruptions that must be rejected, each by its own expected problem."""
    results = []

    def expect(name, probs, needle):
        results.append((name, any(needle in q for q in probs)))
    text = next(s for s in x.sections(data) if s['name'] == '.text')

    def patched(va, raw):
        bad = bytearray(data)
        o = text['offset'] + va - text['address']
        bad[o:o + len(raw)] = raw
        return bytes(bad)
    # One flipped byte per claim group: the anchor at the flipped VA must fail.
    seen = set()
    for a in rec['anchors']:
        if a['claim'] in seen:
            continue
        seen.add(a['claim'])
        va = int(a['va'], 16)
        bad = bytearray(data)
        bad[text['offset'] + va - text['address']] ^= 0x01
        needle = f"anchor {a['va']}:" if 'asm' in a else f"slot call {a['va']}:"
        expect(f"flip {a['va']} ({a['claim']})", claim_problems(bytes(bad)), needle)
    # R: a planted flat-insert call in a pair-check FDE, and a planted index read on a hit path.
    at = 0x2c4470e
    expect('planted 0x4549c40 call in 0x2c440c0',
           claim_problems(patched(at, b'\xe8' + struct.pack('<i', 0x4549c40 - (at + 5)))),
           '0x2c4439f: FDE calls a map writer directly')
    expect('planted index read at 0x2c443ad (mov r14, rdx)',
           claim_problems(patched(0x2c443ad, bytes.fromhex('4989d6') + b'\x90' * 2)),
           '0x2c4439f: index used on the hit path')
    # D: the entry jump moved onto the latch (jmp 0x2c44190), and a second
    # [rsp+0x200] write in the loop window (the key store at 0x28d3dc4 retargeted).
    expect('pair-check entry jump onto the latch',
           claim_problems(patched(0x2c44184, b'\x0b')), 'reaching definitions of r13 at 0x2c44718')
    expect('loop key store retargeted to [rsp+0x200]',
           claim_problems(patched(0x28d3dc8, b'\x00\x02')), 'reaching definitions of [rsp+0x200] at 0x28d58dc')
    # Emulation, one part each: the query guard immediate set to 0 (every ID is
    # tested), the selector bound inverted, and the payload register swapped to
    # the tested ID in a pair check (r13d -> r12d at 0x2c44718) and in a loop
    # ([rsp+0x200] -> [rsp+0x2e0] at 0x28d58dc).
    for name, part, patch, needle in (
            ('query guard immediate 0x32 -> 0', 'query', {0x297c478: 0x00}, 'search ran=True'),
            ('selector bound jae -> jbe', 'selector', {0x446b3f9: 0x76}, 'selector ('),
            ('pair-check payload r13d -> r12d', 'pair', {0x2c4471a: 0x60}, 'pair payload 0x2c440c0'),
            ('loop payload [rsp+0x200] -> [rsp+0x2e0]', 'loop', {0x28d58df: 0xe0, 0x28d58e0: 0x02},
             'loop payload 0x28cd7a0')):
        alt = {'emulation': json.loads(json.dumps(emulate(patch, (part,)), sort_keys=True))}
        expect(name, emulation_problems(alt), needle)
    # Rust binding: a changed emulated query result, a changed batch payload and a changed guard immediate.
    alt = json.loads(json.dumps(rec, sort_keys=True))
    alt['emulation']['query'][0]['resolved'] = ['map entry', 0, 50]
    expect('emulated query result changed', rust_problems(alt), 'Rust vector block differs')
    alt = json.loads(json.dumps(rec, sort_keys=True))
    alt['emulation']['pair'][0]['payload'] = 51
    expect('emulated pair-check payload changed', rust_problems(alt), 'Rust vector block differs')
    alt = json.loads(json.dumps(rec, sort_keys=True))
    g = next(a for a in alt['anchors'] if a['claim'] == 'G')
    g['asm'] = g['asm'].replace('0x32', '0x33')
    expect('guard immediate changed', rust_problems(alt), 'FIRST_CUSTOM_TABLE_ID not bound')
    return results


RUST_TEST = ROOT / 'src/clearinghouse/tests/margin_table_ids.rs'
RUST_MODULE = ROOT / 'src/clearinghouse/src/margin_table_registration.rs'
BEGIN = '// BEGIN EMULATED VECTORS (generated by verify.py --rust; verify.py compares)'
END = '// END EMULATED VECTORS'


def batch_result(part, r):
    """One batch-site run as the Rust test's `Batch` value, or None."""
    if 'halt' in r:
        return None
    if part == 'pair':
        if r['tag'] == 0x16a:
            return 'Unset' if r['payload'] == INCOMING_R13 & 0xffffffff else 'Previous(%d)' % r['payload']
        return 'Passed' if r['tag'] == 0x1a2 and r.get('passed_on') == r['pairs'] else None
    if r['exit'] == 'miss':
        return 'Unset' if r['payload'] == PLANTED_SLOT else 'Previous(%d)' % r['payload']
    return 'Passed' if r['accepted'] == r['pairs'] else None


def rust_block(rec):
    """The Rust test's vector block: one row per emulated 0x297c430 run, and one
    row per batch case on which all six pair-check and loop sites agree."""
    lines = [BEGIN, '#[rustfmt::skip]', "const QUERY: &[(&[u32], u32, Query)] = &["]
    for r in rec['emulation']['query']:
        if r['tag'] == 0x16a:
            want = 'NotFound(%d)' % r['payload']
        elif r['resolved'][0] == 'builtin':
            want = 'Builtin'
        else:
            want = 'Entry(%d)' % r['resolved'][2]
        lines.append('    (&[%s], %d, %s),' % (', '.join(map(str, r['map_ids'])), r['id'], want))
    lines += ['];', '#[rustfmt::skip]', "const BATCH: &[(&[u32], &[u32], Batch)] = &["]
    for pairs, ids in BATCH_CASES:
        got = {batch_result(part, r) for part in ('pair', 'loop') for r in rec['emulation'][part]
               if [tuple(v) for v in r['pairs']] == pairs and r['map_ids'] == sorted(ids)}
        n = sum(1 for part in ('pair', 'loop') for r in rec['emulation'][part]
                if [tuple(v) for v in r['pairs']] == pairs)
        if len(got) != 1 or None in got or n != len(PAIR_FDES) + len(LOOP_WINDOW):
            lines.append('    // the six sites disagree on %r: %r' % (pairs, sorted(map(str, got))))
            continue
        lines.append('    (&[%s], &[%s], %s),' % (', '.join(str(i) for _, i in pairs),
                                                  ', '.join(map(str, sorted(ids))), got.pop()))
    lines += ['];', END]
    return '\n'.join(lines) + '\n'


def rust_problems(rec):
    p = []
    text = RUST_TEST.read_text()
    i, j = text.find(BEGIN), text.find(END)
    if i < 0 or j < 0 or text[i:j + len(END) + 1] != rust_block(rec):
        p.append('Rust vector block differs from the emulated query')
    mod = RUST_MODULE.read_text()
    guards = {int(a['asm'].split(', ')[1], 16) for a in rec['anchors']
              if a['claim'] == 'G' and a.get('asm', '').startswith('cmp')}
    if len(guards) != 1 or f'pub const FIRST_CUSTOM_TABLE_ID: u32 = {guards.pop()};' not in mod:
        p.append('FIRST_CUSTOM_TABLE_ID not bound to the guard immediate')
    tags = set()
    for a in rec['anchors']:
        asm = a.get('asm') or ''
        if a['claim'] in ('M', 'L') and (asm.startswith('mov word ptr') or asm.startswith('mov bp, ')):
            tags.add(asm.rsplit(', ', 1)[1])
    if len(tags) != 1 or f'pub const TABLE_ID_NOT_FOUND_TAG: u16 = {tags.pop()};' not in mod:
        p.append('TABLE_ID_NOT_FOUND_TAG not bound to the miss tag')
    return p


def main():
    data = TARGET.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit('target identity mismatch')
    rec = json.loads(json.dumps(derive(data), sort_keys=True))
    if sys.argv[1:] == ['--rust']:
        sys.stdout.write(rust_block(rec))
        return
    path = HERE / 'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    stored = json.loads(path.read_text())
    probs = problems_in(rec) + emulation_problems(rec) + rust_problems(rec)
    if stored != rec:
        probs.append('records.json differs from the re-derived record')
    ctl = controls(data, rec)
    for name, ok in ctl:
        if not ok:
            probs.append(f'control not rejected: {name}')
    print(json.dumps({'problems': probs, 'anchors': len(rec['anchors']),
                      'sites': len(rec['census']['sites']),
                      'emulated': {k: len(v) for k, v in rec['emulation'].items()},
                      'controls_rejected': f'{sum(ok for _, ok in ctl)}/{len(ctl)}'}, indent=1, sort_keys=True))
    sys.exit(1 if probs else 0)


if __name__ == '__main__':
    main()
