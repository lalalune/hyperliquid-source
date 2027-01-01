#!/usr/bin/env python3
"""Re-derive RE-007-node115-margin-table-id-apply from the pinned #115 ELF.

Static decoding (Capstone), RELATIVE relocations and whole-.text rel32 scans,
plus runs of target bytes in tools/x86_115.py: the apply functions 0x2c43ef0,
0x55a5d40 and 0x55a5b70 with the per-asset slot stubbed, and the head of the
per-asset writer 0x4477d00 up to its first resolver call. The target is never
run as a process.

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
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
PINNED = {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256, 'size': SIZE}

WRITER, WRITER_SLOT, RESOLVE, RESOLVE_SLOT = 0x4477d00, 0x64e7c20, 0x3c43150, 0x64e6dc0
# Apply function -> (its error handler, the batch sites that call it, the
# offset of the dex Vec in its first argument: rows at +8, count at +0x10).
APPLY = {0x2c43ef0: (0x2c94f00, [('0x28d44e8', '0x28cd7a0'), ('0x2c44843', '0x2c440c0')], 0x7c0),
         0x55a5d40: (0x5630000, [('0x539e3cd', '0x5397b50'), ('0x55a6693', '0x55a5f10')], 0x1330),
         0x55a5b70: (0x5630000, [('0x53935ad', '0x538cd30'), ('0x55a6ed3', '0x55a6750')], 0x7c0)}
DROP, FREE_SLOT, INDEX_PANIC_SLOT, UNWRAP_FAILED_SLOT = 0x44e0810, 0x64df4a0, 0x64df6a0, 0x64df830
# Panic Location records: (lea site, Location VA, expected file:line:col).
LOCATIONS = [(0x2c44061, 0x648b9a8, 'l1/src/dex_registry/clearinghouses.rs:17:33'),
             (0x44785f4, 0x64768a8, 'l1/src/perp_meta.rs:163:38')]
# The apply's out-of-range dex panics through Result::unwrap on the 0x156 error.
UNWRAP_MSG = (0x2c44053, 0x7d3212, b'called `Result::unwrap()` on an `Err` value')
WRITER_STOP = 0x4477d8d          # call r15: the resolver on the old ID
# After storing the ID the writer resolves both tables and calls the tier
# comparison 0x38b5600 unconditionally at 0x4477dae (rdi = new view, rsi = old
# view; flat tier storage at view+0x10). The comparison panics through
# core::option::unwrap_failed (slot 0x64df830, margin_table.rs:145:105) when
# exactly one of the two tables is empty.
COMPARE = 0x38b5600
COMPARE_REAL = {COMPARE, 0x37c1b60, 0x37c0890, 0x37c0bf0, 0x37c0de0, 0x3cd80d0, 0x37c9030, 0x4550ee0}

ANCHORS = [
    # H: each batch site hands its accepted pairs to an apply function.
    ('H', 0x2c4416a, 'mov qword ptr [rsp + 0x10], rsi'), ('H', 0x2c44779, 'mov r13, qword ptr [rsp + 0x10]'),
    ('H', 0x2c447b9, 'mov r13, qword ptr [rsp + 0x10]'), ('H', 0x2c4482b, 'movups xmm0, xmmword ptr [rsp + 0x20]'),
    ('H', 0x2c44838, 'lea rsi, [rsp + 0xa0]'), ('H', 0x2c44840, 'mov rdi, r13'), ('H', 0x2c44843, 'call 0x2c43ef0'),
    ('H', 0x2c4484d, 'mov word ptr [rax], 0x1a2'),
    ('H', 0x28d44c2, 'mov rdi, qword ptr [rsp + 0x10]'), ('H', 0x28d44d4, 'movdqu xmm0, xmmword ptr [rsp + 0x310]'),
    ('H', 0x28d44e3, 'lea rsi, [rsp + 0x20]'), ('H', 0x28d44e8, 'call 0x2c43ef0'),
    # D: the apply routes each 16-byte (asset, ID) pair to its dex row.
    ('D', 0x2c43f2b, 'mov rax, qword ptr [rdi + 0x7c8]'), ('D', 0x2c43f37, 'mov r15, qword ptr [rdi + 0x7d0]'),
    ('D', 0x2c43f4d, 'mov r13, qword ptr [r12]'), ('D', 0x2c43f54, 'movabs rcx, 0x346dc5d63886594b'),
    ('D', 0x2c43f5e, 'mul rcx'), ('D', 0x2c43f64, 'shr r14, 0xb'), ('D', 0x2c43f68, 'cmp r14, r15'),
    ('D', 0x2c43f6b, 'jae 0x2c4404c'), ('D', 0x2c43f71, 'mov ebp, dword ptr [r12 + 8]'),
    ('D', 0x2c43f87, 'imul rsi, r14, 0x510'), ('D', 0x2c43f8e, 'add rsi, qword ptr [rsp + 0x18]'),
    ('D', 0x2c43f9b, 'mov rdx, r13'), ('D', 0x2c43f9e, 'mov ecx, ebp'),
    ('D', 0x2c43fa6, 'cmp word ptr [rsp + 0x90], 0x1a2'), ('D', 0x2c43fb0, 'je 0x2c43f40'),
    ('D', 0x2c44015, 'call 0x2c94f00'), ('D', 0x2c4401a, 'jmp 0x2c43f40'),
    ('D', 0x2c4404c, 'mov word ptr [rsp + 0x20], 0x156'), ('D', 0x2c4406d, 'mov esi, 0x2b'),
    ('D', 0x55a5d7b, 'mov rax, qword ptr [rdi + 0x1338]'), ('D', 0x55a5d87, 'mov r15, qword ptr [rdi + 0x1340]'),
    ('D', 0x55a5bab, 'mov rax, qword ptr [rdi + 0x7c8]'), ('D', 0x55a5bb7, 'mov r15, qword ptr [rdi + 0x7d0]'),
    # W: the writer stores the ID into the asset's 32-byte record at +0x18.
    ('W', 0x4477d11, 'mov ebx, ecx'), ('W', 0x4477d16, 'movabs rcx, 0x346dc5d63886594b'),
    ('W', 0x4477d26, 'shr rdx, 0xb'), ('W', 0x4477d2a, 'imul rcx, rdx, 0x2710'),
    ('W', 0x4477d37, 'cmp rax, qword ptr [rsi + 0x10]'), ('W', 0x4477d45, 'cmp rdx, qword ptr [rsi + 0x50]'),
    ('W', 0x4477d49, 'jne 0x44785ea'), ('W', 0x4477d51, 'je 0x44785f4'),
    ('W', 0x4477d64, 'mov rcx, qword ptr [rsi + 8]'), ('W', 0x4477d68, 'shl rax, 5'),
    ('W', 0x4477d6c, 'mov r14d, dword ptr [rcx + rax + 0x18]'), ('W', 0x4477d71, 'mov dword ptr [rcx + rax + 0x18], ebx'),
    ('W', 0x4477d8a, 'mov edx, r14d'), ('W', 0x4477d8d, 'call r15'), ('W', 0x4477da3, 'mov edx, ebx'),
    ('W', 0x4477da5, 'call r15'), ('W', 0x4477dae, 'call 0x38b5600'),
    ('W', 0x44785ea, 'xor ecx, ecx'), ('W', 0x44785ec, 'test cl, cl'),
    # E: the writer calls the tier comparison 0x38b5600 (rdi new view, rsi old
    # view); it reads each view's tier storage at +0x10, walks the 40-byte rows
    # and compares leverage, panicking when exactly one table is empty.
    ('E', 0x4477da8, 'mov rdi, r13'), ('E', 0x4477dab, 'mov rsi, r12'),
    ('E', 0x38b561b, 'mov rcx, qword ptr [rdi + 0x10]'), ('E', 0x38b5655, 'mov rcx, qword ptr [rsi + 0x10]'),
    ('E', 0x37c1b90, 'cmp bpl, byte ptr [rcx - 8]'), ('E', 0x37c1c08, 'movzx ebp, byte ptr [rdx + 0x18]'),
]
# RIP-relative slot uses: (claim, va, slot, relocation target)
SLOT_USES = [('D', 0x2c43fa0, WRITER_SLOT, WRITER), ('D', 0x2c44072, INDEX_PANIC_SLOT, 0x1680c30),
             ('W', 0x4477d78, RESOLVE_SLOT, RESOLVE), ('W', 0x44785fb, UNWRAP_FAILED_SLOT, 0x1680c10)]

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


class Static:
    def __init__(self, data):
        self.img = x.Image(data)
        self.base, self.tb = self.img.text_bytes()
        self.rel = self.img.relative()

    def at(self, va):
        o = va - self.base
        return next(_md.disasm(self.tb[o:o + 16], va), None)

    def body(self, start):
        s, e = self.img.exact_fde(start)
        return list(_md.disasm(self.tb[s - self.base:e - self.base], s))

    @staticmethod
    def rip(i):
        m = re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]', i.op_str)
        return i.address + i.size + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1) if m else None

    def users(self, target):
        """(site, FDE) of every instruction whose rel32 or RIP displacement reaches `target`."""
        out = set()
        n = len(self.tb)
        for a in range(4):
            cnt = (n - a) // 4
            arr = np.frombuffer(self.tb, dtype='<i4', count=cnt, offset=a).astype(np.int64)
            dst = arr + self.base + a + 4 * np.arange(cnt, dtype=np.int64)
            for k in np.nonzero((dst + 4 == target) | (dst + 5 == target) | (dst + 8 == target))[0]:
                p = self.base + a + 4 * int(k)
                try:
                    f, _ = self.img.fde(p)
                except x.EvidenceError:
                    continue
                for i in self.body(f):
                    if not i.address < p < i.address + i.size:
                        continue
                    t = self.rip(i)
                    if t is None and i.mnemonic in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', i.op_str):
                        t = int(i.op_str, 16)
                    if t == target:
                        out.add((hex(i.address), hex(f)))
                    break
        return sorted(out)

    def location(self, va):
        o = self.img.offset(va)
        ptr = self.rel.get(va)
        ln, line, col = struct.unpack('<QII', bytes(self.img.blob[o + 8:o + 24]))
        po = self.img.offset(ptr)
        return f"{bytes(self.img.blob[po:po + ln]).decode('latin1')}:{line}:{col}"


# ---------------------------------------------------------------- emulation
class Harness:
    def __init__(self, image, real, patches=None):
        self.m = x.Machine(image, patches)
        self.m.real = frozenset(real)
        self.m.memory.reset()
        self.top = x.HEAP_BASE + 0x40
        self.n = 0

    def alloc(self, size, align=16):
        self.top = (self.top + align - 1) & -align
        at = self.top
        self.top += max(size, 1)
        return at

    def put(self, at, v, size=8):
        self.m.memory.write(at, size, v & ((1 << (8 * size)) - 1))

    def get(self, at, size=8):
        return self.m.memory.read(at, size)

    def slot(self, slot, hook):
        self.n += 1
        self.m.memory.statics[slot] = x.MARK_BASE + self.n
        self.m.slots[x.MARK_BASE + self.n] = hook


def panic(name):
    def hook(m):
        raise x.Panicked(name)
    return hook


ROWS, FAIL_TAG = 0x5200000000, 0x157
# (pairs as (asset, ID), dex count, assets whose per-asset call returns FAIL_TAG)
APPLY_CASES = [([(0, 0), (1, 49), (10000, 50), (10001, 0xffffffff)], 2, []),
               ([(5, 0), (10002, 60)], 2, [5]),
               ([(0, 0), (20000, 7)], 2, [])]


def run_apply(image, fn, pairs, dexes, failing, patches=None):
    h = Harness(image, {fn, DROP}, patches)
    calls, errors = [], []

    def per_asset(m):
        calls.append([(m.regs[x.RSI] - ROWS) // 0x510, (m.regs[x.RSI] - ROWS) % 0x510,
                      m.regs[x.RDX], m.regs[x.RCX] & 0xffffffff])
        h.put(m.regs[x.RDI], FAIL_TAG if m.regs[x.RDX] in failing else 0x1a2, 2)
    h.slot(WRITER_SLOT, per_asset)
    h.slot(FREE_SLOT, lambda m: None)
    h.slot(INDEX_PANIC_SLOT, panic('Result::unwrap on Err'))
    h.m.calls[APPLY[fn][0]] = lambda m: errors.append(h.get(m.regs[x.RDI], 2))
    base = h.alloc(0x1400, 8)
    h.put(base + APPLY[fn][2] + 8, ROWS)
    h.put(base + APPLY[fn][2] + 0x10, dexes)
    arr = h.alloc(16 * len(pairs), 8)
    for i, (asset, ident) in enumerate(pairs):
        h.put(arr + 16 * i, asset)
        h.put(arr + 16 * i + 8, ident, 4)
    vec = h.alloc(0x18, 8)
    for k, v in enumerate((len(pairs), arr, len(pairs))):
        h.put(vec + 8 * k, v)
    row = {'fn': hex(fn), 'pairs': [list(p) for p in pairs], 'dexes': dexes, 'failing': failing}
    try:
        h.m.run(fn, {x.RDI: base, x.RSI: vec})
        row['result'] = 'returned'
    except x.Panicked as exc:
        row['result'] = f'panic: {exc}'
    row['calls'] = calls          # [dex row, offset in row, asset, ID]
    row['error_handler_tags'] = errors
    return row


STORE_DEX, OLD_IDS = 1, [7, 60, 0]
# (asset, ID): three in-range assets of dex 1, one index past the end, one of dex 0.
WRITER_CASES = [(10000, 0), (10001, 49), (10002, 50), (10000, 0xffffffff), (10001, 1), (10003, 0), (3, 0)]


def run_writer(image, asset, ident, patches=None):
    """0x4477d00 from its entry to the first resolver call, at its own frame level."""
    h = Harness(image, set(), patches)
    m = h.m
    h.slot(UNWRAP_FAILED_SLOT, panic('perp_meta asset unwrap'))
    m.memory.statics[RESOLVE_SLOT] = RESOLVE
    store = h.alloc(0x60, 8)
    recs = h.alloc(32 * len(OLD_IDS), 8)
    for i, old in enumerate(OLD_IDS):
        for k in range(4):
            h.put(recs + 32 * i + 8 * k, 0x0101010101010101 * (0x10 * (i + 1) + k))
        h.put(recs + 32 * i + 0x18, old, 4)
    h.put(store + 8, recs)
    h.put(store + 0x10, len(OLD_IDS))
    h.put(store + 0x50, STORE_DEX)
    before = m.memory.bytes_at(recs, 32 * len(OLD_IDS))
    m.regs = [x.POISON] * 16
    for r in x.CALLEE_SAVED:
        m.regs[r] = 0x1111111111111100 + r
    sp = x.STACK_TOP - 0x2000
    out = h.alloc(0x80, 16)
    m.regs[x.RSP], m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX] = sp, out, store, asset, ident
    m.push(x.RETURN_SENTINEL)
    frame = None
    pc, steps = WRITER, 0
    row = {'asset': asset, 'id': ident}
    try:
        while pc != WRITER_STOP:
            r = m.cache.get(pc)
            if r is None:
                r = m.cache[pc] = x.decode(m.read_code, pc)
            m.seen.add(pc)
            pc = m.step(r)
            steps += 1
            if steps > 2000:
                raise x.Halt('writer head step limit')
        frame = m.regs[x.RSP]
        row['result'] = 'stored'
        row['resolver_args'] = [m.regs[x.RSI] == store, m.regs[x.RDX] & 0xffffffff]
        row['resolver'] = hex(m.regs[x.R15])
    except x.Panicked as exc:
        row['result'] = f'panic: {exc}'
    after = m.memory.bytes_at(recs, 32 * len(OLD_IDS))
    row['record_ids'] = [h.get(recs + 32 * i + 0x18, 4) for i in range(len(OLD_IDS))]
    row['changed_bytes'] = sorted(k for k in range(len(before)) if before[k] != after[k])
    if frame is not None:
        row['frame_ok'] = frame == sp - 8 - 6 * 8 - 0x1f8
    return row


# E: 0x38b5600 compares the new and old tier tables the writer resolved. A flat
# tier VecDeque is [cap, ptr, head, len]; rows are 40 bytes with the key at +0
# and the leverage byte at +0x20 (read at [rdx+0x18] with rdx = row + 8). Each
# case is (new rows, old rows, expected result: 0, 1, or 'panic').
COMPARE_CASES = [([(0, 5)], [(0, 5)], 0), ([(0, 6)], [(0, 5)], 1), ([], [], 0),
                 ([], [(0, 5)], 'panic'), ([(0, 5)], [], 'panic')]
LEVERAGE_OFF = 0x20


def build_storage(h, rows):
    """A flat tier VecDeque [cap, ptr, head, len] with 40-byte (key, leverage) rows."""
    buf = h.alloc(40 * max(len(rows), 1), 8)
    for i, (key, lev) in enumerate(rows):
        for k in range(5):
            h.put(buf + 40 * i + 8 * k, 0)
        h.put(buf + 40 * i, key)
        h.put(buf + 40 * i + LEVERAGE_OFF, lev, 1)
    st = h.alloc(0x20, 8)
    for k, v in enumerate((max(len(rows), 1), buf, 0, len(rows))):
        h.put(st + 8 * k, v)
    return st


def build_view(h, rows):
    """A 32-byte margin-table view whose tier storage pointer sits at +0x10."""
    v = h.alloc(0x20, 8)
    for k in range(4):
        h.put(v + 8 * k, 0)
    h.put(v + 0x10, build_storage(h, rows))
    return v


def run_compare(image, new_rows, old_rows, patches=None):
    """0x38b5600 on two hand-built tier tables (rdi = new view, rsi = old view)."""
    h = Harness(image, COMPARE_REAL, patches)
    h.slot(UNWRAP_FAILED_SLOT, panic('Option::unwrap None'))
    h.slot(FREE_SLOT, lambda m: None)
    vn, vo = build_view(h, new_rows), build_view(h, old_rows)
    row = {'new': [list(r) for r in new_rows], 'old': [list(r) for r in old_rows]}
    try:
        row['result'] = h.m.run(COMPARE, {x.RDI: vn, x.RSI: vo}) & 0xff
    except x.Panicked as exc:
        row['result'] = f'panic: {exc}'
    return row


def emulate(patches=None, parts=('apply', 'writer', 'compare')):
    image = x.Image(TARGET.read_bytes())
    out = {}
    if 'apply' in parts:
        out['apply'] = [run_apply(image, fn, *case, patches=patches) for fn in APPLY for case in APPLY_CASES]
    if 'writer' in parts:
        out['writer'] = [run_writer(image, a, i, patches) for a, i in WRITER_CASES]
    if 'compare' in parts:
        out['compare'] = [run_compare(image, nw, od, patches) for nw, od, _ in COMPARE_CASES]
    return out


# ---------------------------------------------------------------- derivation
def derive(data, run_emulation=True, patches=None):
    st = Static(data)
    rec = {'target': {'path': PINNED['path'], 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}}
    rec['fdes'] = {}
    for f in sorted({WRITER, COMPARE, *APPLY} | {0x2c440c0, 0x28cd7a0}):
        try:
            s, e = st.img.exact_fde(f)
            rec['fdes'][hex(f)] = e - s
        except x.EvidenceError:
            rec['fdes'][hex(f)] = None
    anchors = []
    for claim, va, text in ANCHORS:
        i = st.at(va)
        anchors.append({'claim': claim, 'va': hex(va), 'asm': f'{i.mnemonic} {i.op_str}' if i else None,
                        'expected': text})
    for claim, va, slot, tgt in SLOT_USES:
        i = st.at(va)
        r = st.rip(i) if i else None
        anchors.append({'claim': claim, 'va': hex(va), 'slot': hex(r) if r else None,
                        'slot_target': hex(st.rel.get(r, 0)) if r else None, 'expected': [hex(slot), hex(tgt)]})
    rec['anchors'] = anchors
    c = {'writer_slots': sorted(hex(s) for s, t in st.rel.items() if t == WRITER),
         'writer_direct': st.users(WRITER), 'writer_slot_users': st.users(WRITER_SLOT),
         'apply_callers': {hex(f): st.users(f) for f in APPLY},
         'apply_slots': sorted(hex(s) for s, t in st.rel.items() if t in APPLY)}
    locs = []
    for lea, loc, _ in LOCATIONS:
        i = st.at(lea)
        locs.append({'lea': hex(lea), 'target': hex(st.rip(i)) if i and st.rip(i) else None,
                     'text': st.location(loc)})
    c['locations'] = locs
    i = st.at(UNWRAP_MSG[0])
    mo = st.img.offset(UNWRAP_MSG[1])
    c['unwrap_message'] = {'target': hex(st.rip(i)) if i and st.rip(i) else None,
                           'text': bytes(st.img.blob[mo:mo + len(UNWRAP_MSG[2])]).decode('latin1')}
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
            p.append(f"slot use {a['va']}: {a['slot']} -> {a['slot_target']}")
    c = rec['census']
    if c['writer_slots'] != [hex(WRITER_SLOT)] or c['writer_direct']:
        p.append(f"writer reached otherwise: {c['writer_slots']} {c['writer_direct']}")
    want = sorted([('0x2c43fa0', '0x2c43ef0'), ('0x55a5c20', '0x55a5b70'), ('0x55a5df0', '0x55a5d40')])
    if [tuple(u) for u in c['writer_slot_users']] != want:
        p.append(f"writer slot users: {c['writer_slot_users']}")
    for f, (_, callers, _) in APPLY.items():
        if [tuple(u) for u in c['apply_callers'][hex(f)]] != callers:
            p.append(f"apply callers of {f:#x}: {c['apply_callers'][hex(f)]}")
    if c['apply_slots']:
        p.append(f"an apply function is reachable through a slot: {c['apply_slots']}")
    for (lea, loc, text), got in zip(LOCATIONS, c['locations']):
        if got['target'] != hex(loc) or got['text'] != text:
            p.append(f"panic location at {lea:#x}: {got}")
    if c['unwrap_message'] != {'target': hex(UNWRAP_MSG[1]), 'text': UNWRAP_MSG[2].decode()}:
        p.append(f"unwrap message: {c['unwrap_message']}")
    return p


def emulation_problems(rec):
    p = []
    e = rec['emulation']
    for r in e.get('apply', []):
        want_calls, result = [], 'returned'
        for asset, ident in r['pairs']:
            if asset // 10000 >= r['dexes']:
                result = 'panic: Result::unwrap on Err'
                break
            want_calls.append([asset // 10000, 0, asset, ident])
        want_errors = [FAIL_TAG for a, _ in r['pairs'][:len(want_calls)] if a in r['failing']]
        if (r['result'], r['calls'], r['error_handler_tags']) != (result, want_calls, want_errors):
            p.append(f"apply {r['fn']} {r['pairs']}: {r['result']} {r['calls']} {r['error_handler_tags']}")
    for r in e.get('writer', []):
        asset, ident = r['asset'], r['id']
        idx = asset % 10000
        if asset // 10000 != STORE_DEX or idx >= len(OLD_IDS):
            ok = r['result'] == 'panic: perp_meta asset unwrap' and r['record_ids'] == OLD_IDS \
                and not r['changed_bytes']
        else:
            ids = list(OLD_IDS)
            ids[idx] = ident
            ok = (r['result'], r['record_ids'], r['resolver_args'], r['resolver'], r['frame_ok']) == \
                ('stored', ids, [True, OLD_IDS[idx]], hex(RESOLVE), True) \
                and all(32 * idx + 0x18 <= b < 32 * idx + 0x1c for b in r['changed_bytes'])
        if not ok:
            p.append(f"writer {asset} {ident}: {r}")
    for r, (_, _, want) in zip(e.get('compare', []), COMPARE_CASES):
        got = r['result']
        ok = got == 'panic: Option::unwrap None' if want == 'panic' else got == want
        if not ok:
            p.append(f"compare {r['new']} {r['old']}: {got}")
    return p


def claim_problems(image):
    r = json.loads(json.dumps(derive(image, False), sort_keys=True))
    r['target'] = dict(PINNED)
    return problems_in(r)


def controls(data, rec):
    """Corruptions that must be rejected, each by the problem it targets."""
    results = []

    def expect(name, probs, needle):
        results.append((name, any(needle in q for q in probs)))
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
        expect(f"flip {a['va']} ({a['claim']})", claim_problems(bytes(bad)), f"anchor {a['va']}:")
    # A planted direct call to the writer in the query FDE 0x297c430 (over its miss block).
    at = 0x297c5bd
    expect('planted direct writer call', claim_problems(patched(at, b'\xe8' + struct.pack('<i', WRITER - (at + 5)))),
           'writer reached otherwise')
    # A planted call to the apply function in the pair check 0x55a5f10 (over its miss block).
    at = 0x55a655e
    expect('planted apply call in 0x55a5f10',
           claim_problems(patched(at, b'\xe8' + struct.pack('<i', 0x2c43ef0 - (at + 5)))), 'apply callers of 0x2c43ef0')
    # Emulation, one part each: the writer's store moved to +0x1c (0x4477d74 = 0x1c),
    # the apply's dex bound inverted (jae -> jb at 0x2c43f6b), and the ID register
    # passed on swapped for the asset's low dword (mov ecx, ebp -> mov ecx, edx at 0x2c43f9e).
    for name, part, patch, needle in (
            ('writer store at +0x1c', 'writer', {0x4477d74: 0x1c}, 'writer 10000 0:'),
            ('apply dex bound inverted', 'apply', {0x2c43f6c: 0x82}, 'apply 0x2c43ef0'),
            ('apply passes the asset as the ID', 'apply', {0x2c43f9f: 0xd1}, 'apply 0x2c43ef0'),
            ('compare equal no longer 0', 'compare', {0x37c1b93: 0xf0}, 'compare [[0, 5]] [[0, 5]]'),
            ('compare higher no longer 1', 'compare', {0x37c093b: 0x10}, 'compare [[0, 6]] [[0, 5]]')):
        try:
            alt = {'emulation': json.loads(json.dumps(emulate(patch, (part,)), sort_keys=True))}
            expect(name, emulation_problems(alt), needle)
        except (x.Halt, x.Panicked, x.EvidenceError) as exc:
            results.append((name, False))
            print(f'control {name}: halted: {exc}', file=sys.stderr)
    return results


def main():
    data = TARGET.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit('target identity mismatch')
    rec = json.loads(json.dumps(derive(data), sort_keys=True))
    path = HERE / 'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(json.dumps(rec, indent=1, sort_keys=True) + '\n')
    stored = json.loads(path.read_text())
    probs = problems_in(rec) + emulation_problems(rec)
    if stored != rec:
        probs.append('records.json differs from the re-derived record')
    ctl = controls(data, rec)
    for name, ok in ctl:
        if not ok:
            probs.append(f'control not rejected: {name}')
    print(json.dumps({'problems': probs, 'anchors': len(rec['anchors']),
                      'emulated': {k: len(v) for k, v in rec['emulation'].items()},
                      'controls_rejected': f'{sum(ok for _, ok in ctl)}/{len(ctl)}'}, indent=1, sort_keys=True))
    sys.exit(1 if probs else 0)


if __name__ == '__main__':
    main()
