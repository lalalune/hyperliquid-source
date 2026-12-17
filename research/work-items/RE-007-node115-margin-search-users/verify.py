#!/usr/bin/env python3
"""Re-derive RE-007-node115-margin-search-users from the pinned #115 ELF.

Static decoding plus emulation of target bytes in tools/x86_115.py (the
selector 0x446b3f0 and the margin-table query 0x297c430 with the real
resolver 0x3c43150 and search 0x4556c50); the target is never run as a process.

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
    # M: a miss writes tag 0x16a with the ID.
    ('M', 0x297c5bd, 'mov dword ptr [rsp + 4], ebp'), ('M', 0x297c5c1, 'mov bp, 0x16a'),
    ('M', 0x2c44195, 'mov r13d, r12d'), ('M', 0x2c44713, 'mov word ptr [rax], 0x16a'),
    ('M', 0x2c44718, 'mov dword ptr [rax + 4], r13d'),
    ('M', 0x55a6563, 'mov word ptr [rax], 0x16a'), ('M', 0x55a6da3, 'mov word ptr [rax], 0x16a'),
    ('M', 0x28d3c8a, 'mov dword ptr [rsp + 0x200], r14d'), ('M', 0x28d58d7, 'mov word ptr [rax], 0x16a'),
    ('M', 0x28d58dc, 'mov ecx, dword ptr [rsp + 0x200]'), ('M', 0x28d58e3, 'mov dword ptr [rax + 4], ecx'),
    ('M', 0x539496d, 'mov word ptr [rax], 0x16a'), ('M', 0x539f78d, 'mov word ptr [rax], 0x16a'),
    ('M', 0x3c42445, 'mov word ptr [r14], 0x16a'),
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

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_md.detail = True
RDX = {cx.X86_REG_RDX, cx.X86_REG_EDX, cx.X86_REG_DX, cx.X86_REG_DL, cx.X86_REG_DH}
FULL_RDX = {cx.X86_REG_RDX, cx.X86_REG_EDX}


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


QUERY_CASES = [([50, 60], i) for i in (0, 1, 7, 49, 50, 51, 60, 0xffffffff)] + [([], 0), ([], 50)]
SELECTOR_CASES = [(3, 0), (3, 2), (3, 3), (0, 0), (1, 1)]


def emulate(patches=None):
    image = x.Image(TARGET.read_bytes())
    out = {'selector': [], 'query': []}
    for length, index in SELECTOR_CASES:
        out['selector'].append(run_selector(image, length, index, patches))
    for ids, q in QUERY_CASES:
        try:
            out['query'].append(run_query(image, ids, q, patches))
        except (x.Halt, x.Panicked) as exc:
            out['query'].append({'map_ids': ids, 'id': q, 'halt': str(exc)})
    return out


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
    return p


def emulation_problems(rec):
    p = []
    e = rec['emulation']
    sel = {(r['length'], r['index']): r for r in e['selector']}
    want = {(3, 0): 0, (3, 2): 2 * 0x510, (1, 1): None, (3, 3): None, (0, 0): None}
    for k, off in want.items():
        r = sel[k]
        if off is None:
            if r['result'] != 'panic' or not r['heap_unchanged']:
                p.append(f'selector {k}: {r}')
        elif (r['result'], r.get('row_offset'), r['heap_unchanged'], r.get('caller_frame_unchanged')) != ('row', off, True, True):
            p.append(f'selector {k}: {r}')
    q = {(tuple(r['map_ids']), r['id']): r for r in e['query']}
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
    return p


def controls(data, rec):
    results = []

    def expect(name, probs):
        results.append((name, bool(probs)))
    text = next(s for s in x.sections(data) if s['name'] == '.text')

    def patched(va, raw):
        bad = bytearray(data)
        o = text['offset'] + va - text['address']
        bad[o:o + len(raw)] = raw
        return bytes(bad)
    seen = set()
    for a in rec['anchors']:
        if a['claim'] in seen:
            continue
        seen.add(a['claim'])
        va = int(a['va'], 16)
        bad = bytearray(data)
        bad[text['offset'] + va - text['address']] ^= 0x01
        expect(f"flip {a['va']} ({a['claim']})", problems_in(derive(bytes(bad), False)))
    # A planted flat-insert call in a pair-check FDE, and a planted index read on a hit path.
    at = 0x2c4470e
    expect('planted 0x4549c40 call in 0x2c440c0',
           problems_in(derive(patched(at, b'\xe8' + struct.pack('<i', 0x4549c40 - (at + 5))), False)))
    expect('planted index read at 0x2c443ad (mov r14, rdx)',
           problems_in(derive(patched(0x2c443ad, bytes.fromhex('4989d6') + b'\x90' * 2), False)))
    # Emulation with the query guard moved to 0 (every ID is tested) and the
    # selector bound check inverted.
    for name, patch in (('query guard immediate 0x32 -> 0', {0x297c478: 0x00}),
                        ('selector bound jae -> jbe', {0x446b3f9: 0x76})):
        alt = json.loads(json.dumps(rec))
        try:
            alt['emulation'] = json.loads(json.dumps(emulate(patch)))
        except (x.Halt, x.Panicked):
            alt['emulation'] = None
        expect(name, alt['emulation'] is None or emulation_problems(alt))
    # A changed emulated result, and a changed guard immediate, against the Rust binding.
    alt = json.loads(json.dumps(rec))
    alt['emulation']['query'][0]['resolved'] = ['map entry', 0, 50]
    expect('emulated query result changed', rust_problems(alt))
    alt = json.loads(json.dumps(rec))
    g = next(a for a in alt['anchors'] if a['claim'] == 'G')
    g['asm'] = g['asm'].replace('0x32', '0x33')
    expect('guard immediate changed', rust_problems(alt))
    return results


RUST_TEST = ROOT / 'src/clearinghouse/tests/margin_table_ids.rs'
RUST_MODULE = ROOT / 'src/clearinghouse/src/margin_table_registration.rs'
BEGIN = '// BEGIN EMULATED VECTORS (generated by verify.py --rust; verify.py compares)'
END = '// END EMULATED VECTORS'


def rust_block(rec):
    """The Rust test's vector block: one row per emulated 0x297c430 run."""
    lines = [BEGIN, '#[rustfmt::skip]', "const QUERY: &[(&[u32], u32, Query)] = &["]
    for r in rec['emulation']['query']:
        if r['tag'] == 0x16a:
            want = 'NotFound(%d)' % r['payload']
        elif r['resolved'][0] == 'builtin':
            want = 'Builtin'
        else:
            want = 'Entry(%d)' % r['resolved'][2]
        lines.append('    (&[%s], %d, %s),' % (', '.join(map(str, r['map_ids'])), r['id'], want))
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
        if a['claim'] == 'M' and (asm.startswith('mov word ptr') or asm.startswith('mov bp, ')):
            tags.add(asm.rsplit(', ', 1)[1])
    if len(tags) != 1 or f'pub const TABLE_ID_NOT_FOUND_TAG: u16 = {tags.pop()};' not in mod:
        p.append('TABLE_ID_NOT_FOUND_TAG not bound to the miss tag')
    return p


def main():
    data = TARGET.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit('target identity mismatch')
    rec = json.loads(json.dumps(derive(data)))
    if sys.argv[1:] == ['--rust']:
        sys.stdout.write(rust_block(rec))
        return
    path = HERE / 'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(json.dumps(rec, indent=1) + '\n')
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
                      'emulated': [len(rec['emulation']['selector']), len(rec['emulation']['query'])],
                      'controls_rejected': f'{sum(ok for _, ok in ctl)}/{len(ctl)}'}, indent=1))
    sys.exit(1 if probs else 0)


if __name__ == '__main__':
    main()
