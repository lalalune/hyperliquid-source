#!/usr/bin/env python3
"""RE-008 #115: exceptional exits of the link-staking relationship writes.

Static reads of the pinned Linux x86-64 node #115 ELF. Nothing is executed,
emulated or contacted. Re-derives every claim in README.md and compares the
result with the retained records.json (or rewrites it with --write).
"""
import argparse
import bisect
import collections
import functools
import hashlib
import json
import platform
import struct
import sys
from pathlib import Path

import capstone
import numpy as np
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index  # noqa: E402
import fde_extents  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032

FINALIZE, REQUEST, WRITER = 0x469fe90, 0x469fa60, 0x3ce1080
FINALIZE_SLOT, REQUEST_SLOT = 0x64e7a80, 0x64e7f20
WRITER_CALLS = {0x469fe49: REQUEST, 0x46a0288: FINALIZE, 0x46a02b6: FINALIZE}
FINALIZE_CALLERS = {0x2c1d3a8: 0x2c1d070, 0x2cf8e45: 0x2cf8e00, 0x54f5d28: 0x54f56c0,
                    0x552c638: 0x552bfd0, 0x58c0725: 0x58c06e0, 0x58c0815: 0x58c07d0}
REQUEST_CALLERS = {0x2c787ac: 0x2c78640, 0x5611b8c: 0x5611a20, 0x5611d3c: 0x5611bd0}

# Leaf classes of the writer closure. Names are labels for the observed roles.
ALLOCATOR = {0x6355830: 'allocator entry', 0x635de30: 'allocator release entry',
             0x635a790: 'allocator entry', 0x635a7a0: 'allocator entry', 0x63577f0: 'allocator entry'}
ALLOC_FAIL = {0x141e251: 'handle_alloc_error', 0x141e264: 'raw_vec handle_error'}
PANIC = {0x1680e80: 'panic_fmt (unwinding)', 0x1680bd0: 'expect_failed', 0x1680e60: 'panic (constant message)',
         0x1680c10: 'unwrap_failed', 0x16817e0: 'slice_index_fail', 0x1686060: 'panic_on_ord_violation',
         0x141e280: 'capacity_overflow'}
NOUNWIND = {0x1680cab: 'panic_in_cleanup (non-unwinding)'}
IMPORT_NAMES = {'memcmp', 'memcpy', 'memmove'}
UNWIND_RESUME = 0x63f0a50

HOOK = 0x64fffb8
HOOK_SLOT = 0x64ec698
DEFAULT_HOOK = 0x5c9ad9a
SET_HOOK_MESSAGE = b'cannot modify the panic hook from a panicking thread'

# Exact alloc-failure chain: (function, expected call targets in order).
CHAIN = [
    (0x141e264, [('slot', 0x64df6b0, 0x141e280), ('slot', 0x64df490, 0x141e251)]),
    (0x141e251, [('slot', 0x64df6a8, 0x5c827a0)]),
    (0x5c827a0, [('slot', 0x64ec700, 0x5c9af00)]),
    (0x5c9af00, [('slot', 0x64ec5d0, 0x5c78370)]),
    (0x5c78370, [('direct', None, 0x5c81140)]),
    (0x5c81140, [('reg', None, None), ('slot', 0x64e02e8, 0x5c9b050)]),
    (0x5c9b050, [('direct', None, 0x5c9fd70)]),
    (0x5c9fd70, [('slot', 0x64ec518, 'abort')]),
]
PANIC_ROUTES = [
    (0x1680e80, [('slot', 0x64e1f30, 0x5c826c0)]),
    (0x1680bd0, [('slot', 0x64df6b8, 0x1680e80)]),
    (0x1680e60, [('slot', 0x64df6b8, 0x1680e80)]),
    (0x1680c10, [('slot', 0x64df730, 0x1680e60)]),
    (0x1686060, [('slot', 0x64df6b8, 0x1680e80)]),
    (0x141e280, [('slot', 0x64df6b8, 0x1680e80)]),
    (0x16817e0, [('slot', 0x64df6b8, 0x1680e80)] * 3),
    (0x1680cab, [('slot', 0x64e1f28, 0x1680e40)]),
    (0x1680e40, [('slot', 0x64e1f20, 0x1680d00)]),
    (0x1680d00, [('slot', 0x64e1f30, 0x5c826c0), ('slot', 0x64e0588, 0x1680e23)]),
]
PANIC_TEXT = {0x1680c10: (0x46e992, 0x2b), 0x1680cab: (0x46e9bd, 0x24), 0x1686060: (0x478e58, 0x4c),
              0x3ce1552: (0x7c624d, 0x14)}

CALLER_SAVED = {'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'}

RUSTC_PREFIX = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/'
VENDOR_MARK = '/z_vendor/'
# Every unwinding panic edge of the writer closure must pass a Location in one of these files.
PANIC_FILES = ('<rustc>/library/alloc/src/collections/btree/', '<rustc>/library/alloc/src/collections/vec_deque/',
               '<rustc>/library/core/src/slice/sort/', 'base/src/l1_map/entry.rs')
# Writer and finalize instruction windows checked byte for byte (VA, instruction encodings).
WRITER_WINDOWS = {
    'tree_with_fewer_than_32_rows_test': (0x3ce10a3, ('4c8b3e', '488b4618', '4c89f9', '48f7d9', '0f90c1', '4883f820',
                                                      '0f92c2', '20ca', '80fa01', '0f8528010000')),
    'compact_miss_with_64_or_more_rows_test': (0x3ce1208, ('e8237f8700', '4885c0', '0f95c1', '498b742418', '4883fe40',
                                                           '400f93c7', '4084f9', '0f8499000000')),
    'take_rows_then_build_tree': (0x3ce1229, ('410f100424', '410f104c2410', '0f294c2430', '0f29442420',
                                              '49c7042400000000', '498d5c2408', '49c744240801000000', '0f57c0',
                                              '410f11442410', '488dbc24c0000000', '488d742420', 'e8d11abbff')),
}
FINALIZE_BETWEEN_WRITES = (0x46a028d, ('8b4310', '89442421', '0f1003', '0f11442411', 'c644241002', '488d7c2450',
                                       '488d942480000000', '488d4c2410', '4c89ee'))
WRITER_DIRECT = {0x3ce1145: 0x3dc74f0, 0x3ce11c6: 0x3909130, 0x3ce1208: 0x4559130, 0x3ce126a: 0x3892d40,
                 0x3ce1317: 0x4546140, 0x3ce13a6: 0x3909130, 0x3ce1517: 0x370caf0}
# Source files that identify the frames reached by the upward search.
FRAME_FILES = {
    0x2b1df60: ('<vendor>/tokio/src/runtime/blocking/task.rs', 'node/src/startup.rs'),
    0x565dd80: ('<vendor>/rayon-core/src/job.rs',), 0x56696e0: ('<vendor>/rayon-core/src/job.rs',),
    0x2d23610: ('l1/src/abci/engine.rs',), 0x5a04e40: ('l1/src/abci/engine.rs',), 0x5a06600: ('l1/src/abci/engine.rs',),
    0x5443930: ('node/src/node.rs',), 0x5a34440: ('node/src/node.rs',),
    0x5a6e1e0: ('node/src/node.rs', '<rustc>/library/std/src/sys/thread/unix.rs'),
}


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


class Image:
    def __init__(self, data, check_digest=True):
        if check_digest:
            require(len(data) == SIZE, 'artifact size mismatch')
            require(hashlib.sha256(data).hexdigest() == PIN, 'artifact SHA-256 mismatch')
        self.data = bytes(data)
        self.secs = elf_index.sections(self.data)
        self.sec = {s['name']: s for s in self.secs}
        _, fl = fde_extents.eh_frame_records(self.data, self.secs)
        self.fdes = sorted(fl, key=lambda f: (f['start'], f['end']))
        self.starts = [f['start'] for f in self.fdes]
        self.by_start = {}
        for f in self.fdes:
            self.by_start.setdefault(f['start'], f)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self._relocs = None
        self._tv = None

    # --- raw access -------------------------------------------------------
    def off(self, va):
        for s in self.secs:
            if s['type'] != 8 and s['address'] and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise ValueError(f'unmapped VA {va:#x}')

    def read(self, va, n):
        o = self.off(va)
        return self.data[o:o + n]

    def in_sec(self, name, va):
        s = self.sec[name]
        return s['address'] <= va < s['address'] + s['size']

    # --- relocations --------------------------------------------------------
    def relocs(self):
        if self._relocs is None:
            out, dyn = {}, self.sec['.dynsym']
            st = self.sec['.dynstr']
            names = []
            for i in range(0, dyn['size'], 24):
                nm = struct.unpack_from('<I', self.data, dyn['offset'] + i)[0]
                end = self.data.find(b'\0', st['offset'] + nm)
                names.append(self.data[st['offset'] + nm:end].decode())
            for name in ('.rela.dyn', '.rela.plt'):
                s = self.sec[name]
                for i in range(0, s['size'], 24):
                    r_off, r_info, r_add = struct.unpack_from('<QQq', self.data, s['offset'] + i)
                    require(r_off not in out, f'duplicate relocation at {r_off:#x}')
                    typ, sym = r_info & 0xffffffff, r_info >> 32
                    out[r_off] = ('RELATIVE', r_add) if typ == 8 else ({6: 'GLOB_DAT', 7: 'JUMP_SLOT'}.get(typ, str(typ)), names[sym])
            self._relocs = out
            by_add = collections.defaultdict(list)
            for o, (k, v) in out.items():
                if k == 'RELATIVE':
                    by_add[v].append(o)
            self._by_add = by_add
        return self._relocs

    def slot(self, va):
        return self.relocs().get(va)

    def relocs_to(self, target):
        self.relocs()
        return sorted(self._by_add.get(target, []))

    # --- functions ----------------------------------------------------------
    def fde_at(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        best = None
        for j in range(i, max(i - 64, -1), -1):
            f = self.fdes[j]
            if f['start'] <= va < f['end'] and (best is None or f['start'] > best['start']):
                best = f
        return best

    def func(self, start):
        f = self.by_start.get(start)
        require(f is not None, f'no FDE starts at {start:#x}')
        return f

    @functools.lru_cache(maxsize=4096)
    def insns(self, start):
        f = self.func(start)
        return list(self.md.disasm(self.read(f['start'], f['end'] - f['start']), f['start']))

    def decoded_to_end(self, start):
        f = self.func(start)
        ins = self.insns(start)
        last = ins[-1].address + ins[-1].size if ins else f['start']
        return last == f['end'] or set(self.read(last, f['end'] - last)) <= {0xcc, 0x90}

    def body_sha(self, start):
        f = self.func(start)
        return hashlib.sha256(self.read(f['start'], f['end'] - f['start'])).hexdigest()

    def rip_target(self, ins, op):
        return ins.address + ins.size + op.mem.disp

    def control_target(self, ins):
        """('direct', va) | ('slot', slot_va, resolved) | ('reg', ins) for call/jmp."""
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            return ('direct', op.imm, None)
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            sva = self.rip_target(ins, op)
            return ('slot', sva, self.slot(sva))
        return ('reg', None, None)

    def calls(self, start):
        """Call sites and tail transfers leaving the function."""
        f = self.func(start)
        out = []
        for ins in self.insns(start):
            if ins.mnemonic == 'call':
                out.append((ins, 'call') + self.control_target(ins))
            elif ins.mnemonic == 'jmp':
                t = self.control_target(ins)
                if t[0] == 'direct' and f['start'] <= t[1] < f['end']:
                    continue
                if t[0] == 'reg':
                    out.append((ins, 'indirect-jmp') + t)
                else:
                    out.append((ins, 'tail-jmp') + t)
        return out

    # --- reference scan -----------------------------------------------------
    def target_views(self):
        """Per 4-byte phase, the uint32 value VA(p) + 4 + int32(p) for every .text position p.

        Targets lie below 2**31 and positions below 2**27, so equality modulo 2**32 is exact.
        """
        if self._tv is None:
            t = self.sec['.text']
            arr = np.frombuffer(self.data, dtype=np.uint8, count=t['size'], offset=t['offset'])
            views = []
            for a in range(4):
                m = (len(arr) - a) // 4
                v = np.frombuffer(arr[a:a + 4 * m].tobytes(), dtype='<u4')
                pos = (t['address'] + a + 4 + 4 * np.arange(m, dtype=np.uint32)).astype(np.uint32)
                views.append((t['address'] + a, (pos + v).astype(np.uint32)))
            self._tv = views
        return self._tv

    def disp_hits(self, targets, tails=(0, 1, 2, 4)):
        targets = sorted(set(targets))
        require(all(0 <= x < 1 << 31 for x in targets), 'target outside the exact uint32 window')
        out = collections.defaultdict(list)
        for k in tails:
            tset = np.array([x - k for x in targets], dtype=np.uint32)
            for base, t0 in self.target_views():
                for i in np.nonzero(np.isin(t0, tset))[0]:
                    out[int(t0[i]) + k].append(base + 4 * int(i))
        return out

    def confirm(self, p, target):
        """Instruction whose rel32/RIP-relative field at p resolves to target, else None."""
        f = self.fde_at(p)
        if f is None or f['start'] not in self.by_start:
            return None
        require(self.decoded_to_end(f['start']), f"linear decode stops early in {f['start']:#x}")
        for ins in self.insns(f['start']):
            if ins.address <= p < ins.address + ins.size:
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and self.rip_target(ins, op) == target:
                        return ins
                    if op.type == X86_OP_IMM and op.imm == target and ins.mnemonic in ('call', 'jmp'):
                        return ins
                return None
            if ins.address > p:
                return None
        return None

    def refs_many(self, xs):
        """Static references: rel32 call/jmp, RIP-relative operands, RELATIVE words, and uses of those words."""
        xs = sorted(set(xs))
        res = {x: [] for x in xs}
        hits = self.disp_hits(xs)
        word_of = {}
        for x in xs:
            for p in hits.get(x, []):
                ins = self.confirm(p, x)
                if ins is not None:
                    res[x].append((ins.mnemonic, ins.address, None))
            for w in self.relocs_to(x):
                res[x].append(('word', w, None))
                word_of[w] = x
        if word_of:
            hits2 = self.disp_hits(list(word_of))
            for w, x in word_of.items():
                for p in hits2.get(w, []):
                    ins = self.confirm(p, w)
                    if ins is not None:
                        res[x].append(('via-word:' + ins.mnemonic, ins.address, w))
        for x in xs:
            res[x] = sorted(set(res[x]), key=lambda r: (r[1], r[0]))
        return res

    # --- exception tables ---------------------------------------------------
    def lsda_rows(self, fde):
        if fde['lsda'] is None:
            return None
        o = self.off(fde['lsda'])
        b = self.data

        def uleb(p):
            r = s = 0
            while True:
                x = b[p]
                p += 1
                r |= (x & 0x7f) << s
                s += 7
                if not x & 0x80:
                    return r, p

        def sleb(p):
            r = s = 0
            while True:
                x = b[p]
                p += 1
                r |= (x & 0x7f) << s
                s += 7
                if not x & 0x80:
                    return (r - (1 << s) if x & 0x40 else r), p
        p = o
        require(b[p] == 0xff, 'unsupported LPStart encoding')
        p += 1
        ttype = b[p]
        p += 1
        ttbase = None
        if ttype != 0xff:
            require(ttype == 0x9b, f'unsupported type-table encoding {ttype:#x}')
            t, p = uleb(p)
            ttbase = p + t
        require(b[p] == 0x01, 'unsupported call-site encoding')
        p += 1
        n, p = uleb(p)
        end = p + n
        rows = []
        while p < end:
            st, p = uleb(p)
            ln, p = uleb(p)
            lp, p = uleb(p)
            ac, p = uleb(p)
            chain = []
            if ac:
                q = end + ac - 1
                for _ in range(64):
                    filt, q2 = sleb(q)
                    nxt, _ = sleb(q2)
                    entry = None
                    if filt > 0:
                        require(ttbase is not None, 'action filter without a type table')
                        ep = ttbase - 4 * filt
                        raw = struct.unpack_from('<i', b, ep)[0]
                        entry = 0 if raw == 0 else ('indirect', fde['lsda'] + (ep - o) + raw)
                    chain.append((filt, entry))
                    if nxt == 0:
                        break
                    q = q2 + nxt
                else:
                    raise ValueError('action chain does not terminate')
            rows.append((fde['start'] + st, fde['start'] + st + ln, (fde['start'] + lp) if lp else 0, ac, tuple(chain)))
        require(p == end, 'call-site table length mismatch')
        return rows

    def row_class(self, fde, ret):
        """Personality-relevant class of the row covering the call's last byte."""
        rows = self.lsda_rows(fde)
        if rows is None:
            return ('no-lsda', 0, ())
        for st, en, lp, ac, chain in rows:
            if st <= ret - 1 < en:
                if lp == 0:
                    return ('none', 0, ())
                if ac == 0:
                    return ('cleanup', lp, ())
                kinds = tuple('catch' if f > 0 else ('cleanup' if f == 0 else 'filter') for f, _ in chain)
                return ('action:' + '+'.join(kinds), lp, chain)
        return ('uncovered', 0, ())


# ---------------------------------------------------------------------------
REG64 = {}
for base in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'):
    for alias in ('r' + base, 'e' + base, base):
        REG64[alias] = 'r' + base
for low, full in (('al', 'rax'), ('bl', 'rbx'), ('cl', 'rcx'), ('dl', 'rdx'), ('sil', 'rsi'), ('dil', 'rdi'),
                  ('bpl', 'rbp'), ('spl', 'rsp'), ('ah', 'rax'), ('bh', 'rbx'), ('ch', 'rcx'), ('dh', 'rdx')):
    REG64[low] = full
for i in range(8, 16):
    for suf in ('', 'd', 'w', 'b'):
        REG64[f'r{i}{suf}'] = f'r{i}'


def register_values(img, start):
    """Flow-sensitive values of registers that hold loaded GOT words or copies of them.

    Lattice per register: frozenset of resolved targets, or None for unknown.
    Calls clobber caller-saved registers; an indirect jump stops the path.
    """
    ins = img.insns(start)
    index = {x.address: i for i, x in enumerate(ins)}
    f = img.func(start)
    succ = []
    for i, x in enumerate(ins):
        s = []
        m = x.mnemonic
        if m in ('ret', 'ud2', 'int3', 'hlt'):
            pass
        elif m == 'jmp':
            op = x.operands[0]
            if op.type == X86_OP_IMM and op.imm in index:
                s.append(index[op.imm])
        elif m.startswith('j') or m.startswith('loop'):
            op = x.operands[0]
            if op.type == X86_OP_IMM and op.imm in index:
                s.append(index[op.imm])
            if i + 1 < len(ins):
                s.append(i + 1)
        elif m == 'call' and x.operands[0].type == X86_OP_IMM and x.operands[0].imm == UNWIND_RESUME:
            pass
        elif i + 1 < len(ins):
            s.append(i + 1)
        succ.append(s)
    # Landing pads are entered from the unwinder with unknown registers.
    entries = [0]
    rows = img.lsda_rows(f) or []
    for _, _, lp, _, _ in rows:
        if lp and lp in index:
            entries.append(index[lp])
    state = [None] * len(ins)
    work = []
    for e in entries:
        state[e] = {}
        work.append(e)
    while work:
        i = work.pop()
        x = ins[i]
        cur = dict(state[i])
        regs_read, regs_written = x.regs_access()
        written = {REG64.get(x.reg_name(r), x.reg_name(r)) for r in regs_written}
        value = None
        if x.mnemonic == 'mov' and len(x.operands) == 2 and x.operands[0].type == X86_OP_REG:
            dst = REG64.get(x.reg_name(x.operands[0].reg))
            src = x.operands[1]
            if x.operands[0].size == 8 and src.type == X86_OP_MEM and src.mem.base == X86_REG_RIP and src.mem.index == 0:
                w = img.slot(img.rip_target(x, src))
                value = (dst, frozenset([w]) if w else None)
            elif x.operands[0].size == 8 and src.type == X86_OP_REG:
                value = (dst, cur.get(REG64.get(x.reg_name(src.reg))))
        for r in written:
            cur[r] = None
        if x.mnemonic == 'call':
            for r in CALLER_SAVED:
                cur[r] = None
        if value is not None:
            cur[value[0]] = value[1]
        for j in succ[i]:
            if state[j] is None:
                state[j] = dict(cur)
                work.append(j)
                continue
            changed = False
            for r in list(state[j]):
                a, b = state[j][r], cur.get(r)
                merged = None if a is None or b is None else a | b
                if merged != a:
                    state[j][r] = merged
                    changed = True
            if changed:
                work.append(j)
    return ins, state


def resolve_register_calls(img, start):
    ins, state = register_values(img, start)
    out = {}
    for i, x in enumerate(ins):
        if x.mnemonic not in ('call', 'jmp'):
            continue
        op = x.operands[0]
        if op.type == X86_OP_REG:
            st = state[i]
            require(st is not None, f'unreachable register call {x.address:#x}')
            v = st.get(REG64.get(x.reg_name(op.reg)))
            out[x.address] = None if v is None else sorted(v)
        elif op.type == X86_OP_MEM and op.mem.base != X86_REG_RIP:
            out[x.address] = None
    return out


# ---------------------------------------------------------------------------
def classify_target(img, kind, target, resolved):
    """Map a transfer to (class, label, next function or None)."""
    if kind == 'direct':
        if target in ALLOC_FAIL:
            return 'alloc-failure', ALLOC_FAIL[target], None
        if target in PANIC:
            return 'panic', PANIC[target], None
        if target in NOUNWIND:
            return 'nounwind-panic', NOUNWIND[target], None
        if target == UNWIND_RESUME:
            return 'unwind-resume', '_Unwind_Resume@plt', None
        if target in ALLOCATOR:
            return 'allocator', ALLOCATOR[target], None
        return 'internal', None, target
    if kind == 'slot':
        require(resolved is not None, f'unrelocated slot {target:#x}')
        k, v = resolved
        if k == 'GLOB_DAT':
            require(v in IMPORT_NAMES, f'unexpected import {v}')
            return 'import', v, None
        require(k == 'RELATIVE', f'unexpected slot kind {k}')
        return classify_target(img, 'direct', v, None)
    raise ValueError('unclassified transfer')


def writer_closure(img):
    seen, order, stack = {}, [], [WRITER]
    while stack:
        fn = stack.pop()
        if fn in seen:
            continue
        f = img.func(fn)
        require(img.decoded_to_end(fn), f'linear decode stops early in {fn:#x}')
        regs = resolve_register_calls(img, fn)
        sites = []
        for ins, kind, tk, tv, tr in img.calls(fn):
            row = img.row_class(f, ins.address + ins.size)
            if tk == 'reg':
                vals = regs.get(ins.address)
                require(vals, f'unresolved register call at {ins.address:#x}')
                labels = []
                for k, v in vals:
                    require(k == 'GLOB_DAT' and v in IMPORT_NAMES or (k == 'RELATIVE' and v in ALLOCATOR),
                            f'register call {ins.address:#x} reaches {k} {v}')
                    labels.append(v if k == 'GLOB_DAT' else f'{v:#x}')
                cls = 'import' if all(k == 'GLOB_DAT' for k, _ in vals) else 'allocator'
                sites.append({'site': hex(ins.address), 'kind': kind, 'via': 'register ' + ins.op_str,
                              'target': '|'.join(labels), 'class': cls, 'row': row[0], 'landing_pad': hex(row[1]) if row[1] else None})
                continue
            cls, label, nxt = classify_target(img, tk, tv, tr)
            tgt = tv if tk == 'direct' else tr[1]
            sites.append({'site': hex(ins.address), 'kind': kind, 'via': 'rel32' if tk == 'direct' else f'slot {tv:#x}',
                          'target': tgt if isinstance(tgt, str) else hex(tgt), 'class': cls,
                          'label': label, 'row': row[0], 'landing_pad': hex(row[1]) if row[1] else None})
            if nxt is not None and nxt not in seen:
                stack.append(nxt)
        seen[fn] = {'start': hex(fn), 'end': hex(f['end']), 'bytes': f['end'] - fn, 'sha256': img.body_sha(fn),
                    'lsda': hex(f['lsda']) if f['lsda'] is not None else None, 'calls': sites}
        order.append(fn)
    return [seen[k] for k in sorted(order)]


def check_route(img, fn, expected):
    got = []
    for ins, kind, tk, tv, tr in img.calls(fn):
        if tk == 'direct':
            got.append(('direct', None, tv))
        elif tk == 'slot':
            got.append(('slot', tv, tr[1] if tr else None))
        else:
            got.append(('reg', None, None))
    require(got == expected, f'route {fn:#x}: {got} != {expected}')
    return {'function': hex(fn), 'sha256': img.body_sha(fn),
            'transfers': [[k, hex(s) if s else None, t if isinstance(t, str) or t is None else hex(t)] for k, s, t in got]}


def alloc_failure_chain(img):
    out = [check_route(img, fn, exp) for fn, exp in CHAIN]
    # The hook load: HOOK word in .bss read through one GOT slot; default when zero.
    ins = img.insns(0x5c81140)
    require(ins[0].bytes.hex() == '488b0551b58600' and img.rip_target(ins[0], ins[0].operands[1]) == HOOK_SLOT,
            'rust_oom closure does not load the hook slot first')
    require(img.slot(HOOK_SLOT) == ('RELATIVE', HOOK) and img.in_sec('.bss', HOOK), 'hook slot does not name the .bss word')
    require([x.mnemonic for x in ins[1:4]] == ['mov', 'test', 'jne'], 'hook null test changed')
    require(img.slot(img.rip_target(ins[4], ins[4].operands[1])) == ('RELATIVE', DEFAULT_HOOK), 'default hook slot changed')
    require(ins[-2].mnemonic == 'call' and ins[-2].op_str == 'rcx', 'hook call changed')
    refs = img.refs_many([HOOK, DEFAULT_HOOK])
    require(refs[HOOK] == [('via-word:mov', 0x5c81140, HOOK_SLOT), ('word', HOOK_SLOT, None)],
            f'hook word references changed: {refs[HOOK]}')
    require(refs[DEFAULT_HOOK] == [('via-word:mov', 0x5c8114f, 0x64ec6a0), ('word', 0x64ec6a0, None)],
            f'default hook references changed: {refs[DEFAULT_HOOK]}')
    # Default hook: returns normally and transfers only to non-panic helpers.
    hook_calls = []
    for x, kind, tk, tv, tr in img.calls(DEFAULT_HOOK):
        t = tv if tk == 'direct' else (tr[1] if tr else None)
        require(t not in PANIC and t not in ALLOC_FAIL and t not in NOUNWIND, f'default hook reaches panic entry {t}')
        hook_calls.append(hex(t) if isinstance(t, int) else ('jump-table' if kind == 'indirect-jmp' else str(t)))
    require(any(x.mnemonic == 'ret' for x in img.insns(DEFAULT_HOOK)), 'default hook has no return')
    msgs = [m for m in (b'memory allocation of ', b'skipping backtrace printing to avoid potential recursion')
            if img.data.find(m) >= 0]
    require(len(msgs) == 2, 'default hook messages absent')
    return {'chain': out, 'hook_word': hex(HOOK), 'hook_word_section': '.bss',
            'hook_word_references': [[k, hex(s), hex(w) if w else None] for k, s, w in refs[HOOK]],
            'default_hook_references': [[k, hex(s), hex(w) if w else None] for k, s, w in refs[DEFAULT_HOOK]],
            'default_hook_transfers': hook_calls}


def panic_routes(img):
    out = [check_route(img, fn, exp) for fn, exp in PANIC_ROUTES]
    # can_unwind field: panic_fmt stores word 1 at [rbp-0x18]; the non-unwinding entry stores byte 0 at [rbp-8].
    require(img.read(0x1680e9c, 6).hex() == '66c745e80100', 'panic_fmt can_unwind store changed')
    require(img.read(0x1680d1c, 4).hex() == 'c645f800', 'non-unwinding can_unwind store changed')
    texts = {}
    for site, (va, n) in PANIC_TEXT.items():
        texts[hex(site)] = img.read(va, n).decode()
    require(texts['0x3ce1552'] == 'Out of bounds access', 'writer panic text changed')
    loc = img.read(0x647dc88, 24)
    require(img.slot(0x647dc88) and img.read(img.slot(0x647dc88)[1], 24) == b'base/src/l1_map/entry.rs'
            and struct.unpack('<QQII', loc)[1:] == (24, 64, 17), 'writer panic Location changed')
    require(img.data.find(SET_HOOK_MESSAGE) < 0, 'set_hook message present')
    return {'routes': out, 'messages': texts, 'writer_panic_location': 'base/src/l1_map/entry.rs:64:17',
            'set_hook_message_present': False}


def norm_path(path):
    if path.startswith(RUSTC_PREFIX):
        return '<rustc>/' + path[len(RUSTC_PREFIX):]
    i = path.find(VENDOR_MARK)
    return '<vendor>/' + path[i + len(VENDOR_MARK):] if i >= 0 else path


def location(img, va):
    """core::panic::Location at va: RELATIVE file pointer, length, line, column."""
    s = img.slot(va)
    if not s or s[0] != 'RELATIVE' or not img.in_sec('.rodata', s[1]):
        return None
    n, line, col = struct.unpack('<QII', img.read(va + 8, 16))
    if not 0 < n < 512:
        return None
    try:
        path = img.read(s[1], n).decode()
    except UnicodeDecodeError:
        return None
    if not path.endswith('.rs') or not (0 < line < 1 << 20 and 0 < col < 1 << 12):
        return None
    return f'{norm_path(path)}:{line}:{col}'


def function_files(img, fn):
    files = set()
    for x in img.insns(fn):
        for op in x.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                loc = location(img, img.rip_target(x, op))
                if loc:
                    files.add(loc.rsplit(':', 2)[0])
    return sorted(files)


def block_arguments(img, fn, site):
    """Location and constant arguments set in the straight-line block that ends at a call."""
    ins = img.insns(fn)
    i = next(k for k, x in enumerate(ins) if x.address == site)
    locs, ptrs, imms = [], [], []
    for x in reversed(ins[:i]):
        if x.mnemonic in ('call', 'jmp', 'ret', 'ud2') or x.mnemonic.startswith('j'):
            break
        if x.mnemonic == 'lea' and x.operands[1].type == X86_OP_MEM and x.operands[1].mem.base == X86_REG_RIP:
            t = img.rip_target(x, x.operands[1])
            loc = location(img, t)
            if loc:
                locs.append(loc)
            elif img.in_sec('.rodata', t):
                ptrs.append((x.reg_name(x.operands[0].reg), t))
        elif x.mnemonic == 'mov' and x.operands[0].type == X86_OP_REG and x.operands[1].type == X86_OP_IMM:
            imms.append((x.reg_name(x.operands[0].reg), x.operands[1].imm))
    return locs, ptrs, imms


def check_window(img, va, parts, name):
    raw = bytes.fromhex(''.join(parts))
    require(img.read(va, len(raw)) == raw, f'instruction window changed: {name}')
    ins = list(img.md.disasm(raw, va))
    require(sum(x.size for x in ins) == len(raw) and len(ins) == len(parts), f'window decode changed: {name}')
    return {'start': hex(va), 'end': hex(va + len(raw)), 'instructions': [f'{x.mnemonic} {x.op_str}'.strip() for x in ins]}


def writer_guards(img):
    out = {name: check_window(img, va, parts, name) for name, (va, parts) in WRITER_WINDOWS.items()}
    direct = {x.address: tv for x, kind, tk, tv, tr in img.calls(WRITER)
              if tk == 'direct' and classify_target(img, tk, tv, tr)[0] == 'internal'}
    require(direct == WRITER_DIRECT, f'writer internal calls changed: {direct}')
    rows = {hex(site): img.row_class(img.func(WRITER), site + 5)[0] for site in sorted(WRITER_DIRECT)}
    require(rows['0x3ce126a'] == 'none', 'the tree-building call gained a landing pad')
    va, parts = FINALIZE_BETWEEN_WRITES
    win = check_window(img, va, parts, 'finalize between writes')
    require(int(win['end'], 16) == 0x46a02b6, 'staging window does not end at the second write')
    require(all(i.split()[0] in ('mov', 'movups', 'lea') for i in win['instructions']), 'non-staging instruction between writes')
    out['finalize_between_writes'] = win
    return {'windows': out, 'direct_internal_calls': {hex(k): hex(v) for k, v in sorted(WRITER_DIRECT.items())},
            'direct_call_rows': rows}


def writer_reach(closure):
    succ = {f['start']: sorted({c['target'] for c in f['calls'] if c['class'] == 'internal'}) for f in closure}
    out = {}
    for site, callee in sorted(WRITER_DIRECT.items()):
        seen, stack = {hex(callee)}, [hex(callee)]
        while stack:
            for y in succ.get(stack.pop(), []):
                if y not in seen:
                    seen.add(y)
                    stack.append(y)
        out[hex(site)] = sorted(seen)
    return out


def panic_sites(img, closure, reach):
    out = []
    for f in closure:
        fn = int(f['start'], 16)
        for c in f['calls']:
            if c['class'] not in ('panic', 'nounwind-panic', 'alloc-failure'):
                continue
            site = int(c['site'], 16)
            locs, ptrs, imms = block_arguments(img, fn, site)
            rec = {'function': f['start'], 'site': c['site'], 'class': c['class'], 'label': c['label'], 'row': c['row'],
                   'location': locs[0] if len(locs) == 1 else (locs or None),
                   'writer_calls': ['self'] if fn == WRITER else [k for k, v in reach.items() if f['start'] in v]}
            if c['label'] in ('panic (constant message)', 'expect_failed'):
                ptr = [t for r, t in ptrs if r == 'rdi']
                n = [v for r, v in imms if r in ('esi', 'rsi')]
                require(len(ptr) == 1 and len(n) == 1, f'message arguments not found at {site:#x}')
                rec['message'] = img.read(ptr[0], n[0]).decode()
            if c['class'] == 'panic':
                if c['label'] == 'panic_on_ord_violation':
                    require(not locs, f'unexpected Location at {site:#x}')
                else:
                    require(len(locs) == 1 and locs[0].startswith(PANIC_FILES), f'panic site {site:#x} Location {locs}')
            out.append(rec)
    return out


def entry_census(img):
    refs = img.refs_many([FINALIZE, REQUEST, WRITER])
    fin = [r for r in refs[FINALIZE]]
    require([r for r in fin if r[0] == 'word'] == [('word', FINALIZE_SLOT, None)], f'finalize words {fin}')
    calls = {s: img.fde_at(s)['start'] for k, s, w in fin if k == 'via-word:call' and w == FINALIZE_SLOT}
    require(calls == FINALIZE_CALLERS and len(fin) == 7, f'finalize callers changed: {fin}')
    req = refs[REQUEST]
    require([r for r in req if r[0] == 'word'] == [('word', REQUEST_SLOT, None)], f'request words {req}')
    rcalls = {s: img.fde_at(s)['start'] for k, s, w in req if k == 'via-word:call' and w == REQUEST_SLOT}
    require(rcalls == REQUEST_CALLERS and len(req) == 4, f'request callers changed: {req}')
    wr = refs[WRITER]
    require({s: img.fde_at(s)['start'] for k, s, w in wr if k == 'call'} == WRITER_CALLS and len(wr) == 3,
            f'writer references changed: {wr}')
    rows = {}
    for site, fn in sorted({**FINALIZE_CALLERS, **WRITER_CALLS}.items()):
        f = img.func(fn)
        ins = next(img.md.disasm(img.read(site, 16), site))
        c = img.row_class(f, site + ins.size)
        require(c[0] in ('none', 'no-lsda'), f'unexpected row at {site:#x}: {c}')
        rows[hex(site)] = c[0]
    return {'finalize': {hex(s): hex(f) for s, f in sorted(calls.items())},
            'request': {hex(s): hex(f) for s, f in sorted(rcalls.items())},
            'writer': {hex(s): hex(f) for s, f in sorted(WRITER_CALLS.items())},
            'call_site_rows': rows}


def upward(img, max_levels=16):
    seen = {FINALIZE: 0}
    prev, catch_prev = {FINALIZE: None}, {}
    level, edges, roots, dead = [FINALIZE], [], [], []
    got = img.sec['.got']
    for depth in range(max_levels):
        if not level:
            break
        refs = img.refs_many(level)
        nxt = []
        for fn in level:
            if not refs[fn]:
                dead.append(hex(fn))
            for kind, site, word in refs[fn]:
                if kind == 'word':
                    if not (got['address'] <= site < got['address'] + got['size']):
                        roots.append({'function': hex(fn), 'word': hex(site),
                                      'section': next(s['name'] for s in img.secs if s['address'] <= site < s['address'] + s['size'])})
                    continue
                g = img.fde_at(site)
                require(g is not None, f'reference outside an FDE at {site:#x}')
                ins = next(img.md.disasm(img.read(site, 16), site))
                if ins.mnemonic == 'jmp':
                    edges.append({'callee': hex(fn), 'site': hex(site), 'caller': hex(g['start']), 'via': kind,
                                  'row': 'tail-jmp', 'landing_pad': None, 'depth': depth})
                    if g['start'] not in seen:
                        seen[g['start']] = depth + 1
                        prev[g['start']] = (fn, site)
                        nxt.append(g['start'])
                    continue
                if ins.mnemonic != 'call':
                    roots.append({'function': hex(fn), 'site': hex(site), 'instruction': ins.mnemonic})
                    continue
                c = img.row_class(g, site + ins.size)
                e = {'callee': hex(fn), 'site': hex(site), 'caller': hex(g['start']), 'via': kind,
                     'row': c[0], 'landing_pad': hex(c[1]) if c[1] else None, 'depth': depth}
                if c[0].startswith('action:'):
                    e['actions'] = [[f, None if t is None else (0 if t == 0 else hex(t[1]))] for f, t in c[2]]
                edges.append(e)
                if 'catch' in c[0]:
                    require(all(t == 0 for f, t in c[2] if f > 0), f'typed catch at {site:#x}: {c[2]}')
                    catch_prev.setdefault(g['start'], (fn, site))
                elif g['start'] not in seen:
                    seen[g['start']] = depth + 1
                    prev[g['start']] = (fn, site)
                    nxt.append(g['start'])
        level = nxt
    require(not level, 'upward search did not close within the level bound')
    require(not dead, f'functions without any static reference: {dead}')
    called = {e['callee'] for e in edges}
    require(not any(r['function'] in called for r in roots), 'a data-word root also has callers')

    def chain_to(x):
        out = []
        while prev[x] is not None:
            callee, site = prev[x]
            out.append([hex(x), hex(site)])
            x = callee
        return out[::-1]
    chains = {}
    for frame, (callee, site) in sorted(catch_prev.items()):
        chains[hex(frame)] = chain_to(callee) + [[hex(frame), hex(site)]]
    for r in roots:
        chains[r['function']] = chain_to(int(r['function'], 16))
    files = {}
    for fn in sorted({int(f, 16) for ch in chains.values() for f, _ in ch}):
        files[hex(fn)] = function_files(img, fn)
    for fn, wants in FRAME_FILES.items():
        for want in wants:
            require(hex(fn) in files and want in files[hex(fn)], f'{fn:#x} does not reference {want}')
    # Terminal frames (first catching caller or data-word root) reachable from each finalize entry.
    callers = collections.defaultdict(list)
    for e in edges:
        callers[e['callee']].append(e)
    root_fns = {r['function'] for r in roots}
    terminals = {}
    for entry in sorted(set(FINALIZE_CALLERS.values())):
        found, todo, done = set(), [hex(entry)], set()
        while todo:
            x = todo.pop()
            if x in done:
                continue
            done.add(x)
            if x in root_fns:
                found.add('root ' + x)
            for e in callers.get(x, []):
                if 'catch' in e['row']:
                    found.add('catch ' + e['caller'])
                else:
                    todo.append(e['caller'])
        terminals[hex(entry)] = sorted(found)
    return {'functions': len(seen), 'edges': edges, 'roots': roots,
            'row_counts': dict(sorted(collections.Counter(e['row'] for e in edges).items())),
            'catch_frames': sorted({(e['caller'], e['site'], e['landing_pad']) for e in edges if 'catch' in e['row']}),
            'chains': chains, 'chain_function_files': files, 'terminals_by_finalize_entry': terminals}


def analyse(img, include_upward=True):
    closure = writer_closure(img)
    counts = collections.Counter(c['class'] for fn in closure for c in fn['calls'])
    rows = collections.Counter(c['row'] for fn in closure for c in fn['calls'])
    require(not any('catch' in r for r in rows), f'catch row inside the writer closure: {rows}')
    result = {
        'target_sha256': PIN,
        'entry_census': entry_census(img),
        'writer_closure': {'functions': closure, 'class_counts': dict(sorted(counts.items())),
                           'row_counts': dict(sorted(rows.items()))},
        'alloc_failure': alloc_failure_chain(img),
        'panic': panic_routes(img),
        'writer_guards': writer_guards(img),
    }
    reach = writer_reach(closure)
    result['writer_closure']['reach_by_writer_call'] = reach
    sites = panic_sites(img, closure, reach)
    result['writer_closure']['failure_sites'] = sites
    result['writer_closure']['unwinding_panic_sites'] = sum(1 for x in sites if x['class'] == 'panic')
    require(result['writer_closure']['unwinding_panic_sites'] == 21, 'unwinding panic edge count changed')
    require(img.data.count(RUSTC_PREFIX.encode() + b'library/') > 0, 'rustc 1.95.0 source paths absent')
    if include_upward:
        result['upward'] = upward(img)
    return result


def controls(img):
    """In-memory corruptions with the digest check bypassed; each must be rejected."""
    out = {}

    def mutate(changes):
        b = bytearray(img.data)
        for va, raw in changes:
            o = img.off(va)
            b[o:o + len(raw)] = raw
        return Image(bytes(b), check_digest=False)

    cases = {
        'second-write call retargeted': ([(0x46a02b7, struct.pack('<i', struct.unpack('<i', img.read(0x46a02b7, 4))[0] + 16))], entry_census),
        'rust_oom abort call removed': ([(0x5c81166, b'\x90' * 6)], alloc_failure_chain),
        'hook word store injected': ([(0x5c9ad9a, b'\x48\x89\x05' + struct.pack('<i', HOOK - (0x5c9ad9a + 7)))], alloc_failure_chain),
        'panic_fmt can_unwind cleared': ([(0x1680ea0, b'\x00')], panic_routes),
        'promotion threshold changed': ([(0x3ce121b, b'\x41')], writer_guards),
        'writer register call redirected': ([(0x3ce13ee, b'\x4c\x8b\x35' + struct.pack('<i', FINALIZE_SLOT - (0x3ce13ee + 7)))], writer_closure),
    }
    for name, (changes, fn) in cases.items():
        try:
            fn(mutate(changes))
            out[name] = 'ACCEPTED'
        except (ValueError, KeyError, StopIteration) as exc:
            out[name] = 'rejected: ' + str(exc)[:120]
    try:
        Image(img.data[:-1] + bytes([img.data[-1] ^ 1]))
        out['digest'] = 'ACCEPTED'
    except ValueError as exc:
        out['digest'] = 'rejected: ' + str(exc)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', default=str(ROOT / 'artifacts/node/115/hl-node'))
    ap.add_argument('--write', action='store_true', help='rewrite records.json')
    ap.add_argument('--skip-controls', action='store_true')
    args = ap.parse_args()
    img = Image(Path(args.binary).read_bytes())
    result = analyse(img)
    if not args.skip_controls:
        ctl = controls(img)
        bad = [k for k, v in ctl.items() if v == 'ACCEPTED']
        require(not bad, f'corruption controls accepted: {bad}')
        result['controls'] = {k: v.split(':')[0] for k, v in ctl.items()}
    text = json.dumps(result, indent=1, sort_keys=True) + '\n'
    path = HERE / 'records.json'
    if args.write:
        path.write_text(text)
    else:
        require(path.read_text() == text, 'records.json differs from the re-derived result')
    print(json.dumps({'ok': True, 'python': platform.python_version(), 'capstone': capstone.__version__,
                      'numpy': np.__version__,
                      'closure_functions': len(result['writer_closure']['functions']),
                      'closure_classes': result['writer_closure']['class_counts'],
                      'closure_rows': result['writer_closure']['row_counts'],
                      'upward_rows': result['upward']['row_counts'],
                      'catch_frames': result['upward']['catch_frames'],
                      'roots': result['upward']['roots'],
                      'controls': result.get('controls')}, indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
