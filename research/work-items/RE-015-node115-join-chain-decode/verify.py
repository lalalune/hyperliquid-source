#!/usr/bin/env python3
"""RE-015 node #115: which decoder produces the chain byte that the startup join compares.

The join helper 0x56467d0 compares byte +0xb9a of the state it builds from the joined thread's
result with the local chain byte (cmp at 0x5646ba8). This script re-derives, from the pinned ELF:

  1. Census (E8/E9, RIP-relative lea, RELATIVE slots): 0x332c430, the Locus decoder that
     RE-015-node115-locus-chain-field-and-gate traced, is entered only below the state.rs file
     reader 0x422e410. The transitive callees of the joined thread's closure body 0x4d99190 hold
     their own copies 0x4bacee0 -> 0x49da420 -> (0x4827e70) -> 0x49abeb0 -> 0x478c610 and no member
     of the 0x422e410 family. The only other caller of 0x478c610, 0x48d0280, decodes GossipConfigInner
     (field-name strings) and is outside the closures of 0x4d99190, the join helper 0x56467d0 and the
     builder 0x3c13610, while the same walk reaches it from its callers' callers: it is not the source
     of the peer byte. The compare's local operand r15b is a GossipConfigInner.chain byte (derived by
     the RE-012 packets; their rows and the census up to the constructor 0x2af45f0 are checked here).
  2. Copy chain (CFG with jump tables, value-set constants, path-split must-taint): the byte that
     0x478c610 returns (named and positional arms) reaches Locus +0xb9a in 0x49abeb0; Locus +0xb9a
     (seq arm) and the map visitor's result +0xb9a reach Exchange +0xb9a in 0x49da420; Exchange
     +0xb9a reaches the 0x27a8-byte box of both 0x4bacee0 arms. Paths to the output copies that skip
     the decoder calls carry an Err head.
  3. Box provenance (path-sensitive value flow with callee summaries, box_return): every exit of
     0x4bacee0 that may return Ok (tag 9) returns at +8 one of the allocations those two copies
     filled, with nothing able to write into it afterwards, and 0x4d99190 returns that box under tag
     0x44. Assumption A1 (see the section comment) decides two branches on the Exchange error byte.
     Eighteen patched images must fail the check they target, and direct checks on synthetic states
     fix the verdicts of exit_kind, fl_join and fl_reach. Switching off any kill rule of the taint
     engine, or any rule in BOX_RULES, must let a control through or break a direct check.
  4. Emulation: 0x478c610 runs in tools/x86_115.py over the corpus of
     RE-015-node115-chain-decode-emulation and must give the same rows as 0x2f35c20 there.

Assumption (see noreturn()): a callee whose FDE has no ret, no indirect or outgoing jump and ends in
a call does not return. Unwind edges are not modelled.

    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py          # check
    python3 research/work-items/RE-015-node115-join-chain-decode/verify.py --write  # regenerate

The binary is never executed: x86_115 reads its bytes after the SHA-256 check.
"""
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
PRIOR_DIR = ROOT / 'research/work-items/RE-015-node115-chain-decode-emulation'
PRIOR_EMULATE_SHA256 = 'dbc7f63b2f35e3ba2dc7c077a9cfb8fe6c0def2dee06d0a6395af10d6887cc9b'
PRIOR_VECTORS_SHA256 = '458d87d7afd734abc1eb13a3dd2817acf6571d130a5d44d96d353a24f5931b01'


def load_prior():
    """The corpus, harness and note rendering of the 0x2f35c20 packet, pinned by digest."""
    for name, want in (('emulate.py', PRIOR_EMULATE_SHA256), ('vectors.tsv', PRIOR_VECTORS_SHA256)):
        got = hashlib.sha256((PRIOR_DIR / name).read_bytes()).hexdigest()
        if got != want:
            raise SystemExit(f'FAIL prior packet {name} changed: {got}')
    spec = importlib.util.spec_from_file_location('re015_chain_decode_emulation', PRIOR_DIR / 'emulate.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load_prior()                 # also installs its local cvtss2sd decode into x86_115
X = P.X
MEMCPY_SLOT = 0x64df508          # GLOB_DAT memcpy
ALLOC = 0x6355830                # allocation slot 0x64df480 target
BOX = 0x27a8                     # Exchange value size (alloc/copy immediates below)
LOCUS = 0xba0                    # Locus value size
CHN = 0xb9a                      # chn displacement inside Locus (RE-008-locus-msc-fields-115)
CALLEE_WINDOW = BOX              # assumed extent a callee may write through a stack pointer argument
VALUE_CAP = 16                   # largest set of possible constants kept per register or slot
# callee -> byte it always stores at [rdi] before its only return (checked by error_ctor_summary)
RESULT_BYTE = {0x4892290: 6}
# callees that store the Err head qword 2 at [rdi] on every return (checked by err_writer_summary)
ERR_WRITERS = (0x4814850, 0x545c870, 0x5454f40, 0x5457630, 0x5456120)

FAMILY_S = {0x332c430: 'Locus (state.rs reader family)', 0x2fd7260: 'Exchange map visitor',
            0x32caf70: 'Exchange', 0x3266520: 'AbciStateDe', 0x422e410: 'state.rs reader',
            0x2f35c20: 'chn decoder (family S)'}
FAMILY_P = {0x4d99190: 'thread closure body', 0x4bacee0: 'AbciStateDe', 0x49da420: 'Exchange',
            0x4827e70: 'Exchange map visitor', 0x49abeb0: 'Locus', 0x478c610: 'chn decoder (family P)'}
EXPECTED_SLOT_REFS = {
    0x64e73a0: ['call via slot 0x2add95b in 0x2adce40', 'call via slot 0x2cc19ea in 0x2cc1120',
                'call via slot 0x3c135c2 in 0x3c13520', 'call via slot 0x5646ba2 in 0x56467d0'],
    0x64e73d0: ['call via slot 0x2ae46ad in 0x2ae41e0', 'call via slot 0x2ae4943 in 0x2ae41e0',
                'call via slot 0x2ae4e4d in 0x2ae41e0', 'call via slot 0x2ae5c55 in 0x2ae41e0',
                'call via slot 0x2cde780 in 0x2cde430', 'call via slot 0x2cdea32 in 0x2cde430',
                'call via slot 0x2cdef33 in 0x2cde430', 'call via slot 0x2cdfd17 in 0x2cde430'],
}
EXPECTED_REFS = {
    0x332c430: ['call 0x2fd78dc in 0x2fd7260', 'call 0x32cb193 in 0x32caf70'],
    0x2fd7260: ['call 0x32cb0dc in 0x32caf70'],
    0x32caf70: ['call 0x3266b02 in 0x3266520', 'call 0x3266e6b in 0x3266520'],
    0x3266520: ['call 0x422e6aa in 0x422e410'],
    0x422e410: ['call 0x2ae4f0b in 0x2ae41e0', 'call 0x2cdf007 in 0x2cde430', 'call 0x3c13536 in 0x3c13520',
                'call 0x564a68c in 0x564a680'],
    0x2f35c20: ['call 0x332d195 in 0x332c430', 'call 0x332f373 in 0x332c430'],
    0x4d99190: ['relative slot 0x64e86b0'],
    0x4bacee0: ['call 0x4d991d5 in 0x4d99190'],
    0x49da420: ['call 0x4bad4c2 in 0x4bacee0', 'call 0x4bad82b in 0x4bacee0'],
    0x4827e70: ['call 0x49da58c in 0x49da420'],
    0x49abeb0: ['call 0x48284dc in 0x4827e70', 'call 0x49da643 in 0x49da420'],
    0x478c610: ['call 0x48d06a0 in 0x48d0280', 'call 0x48d18f4 in 0x48d0280', 'call 0x49ad0f7 in 0x49abeb0',
                'call 0x49aee0a in 0x49abeb0'],
}
# The 22 callees 0x478c610 needs for the corpus besides the prior packet's real library slots.
REAL_P = {0x478c610, 0x495fc00, 0x57c26f0, 0x57c3520, 0x57c32d0, 0x57bb490, 0x57bb2d0, 0x57ba940,
          0x47d2d80, 0x4892290, 0x48722a0, 0x48736b0, 0x14a9620, 0x14bc150, 0x14bc1c0, 0x14bc400,
          0x14bc500, 0x14bc5f0, 0x14bc6e0, 0x14bc760, 0x14bc860, 0x141c980, 0x141e0e0}

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


class Fail(Exception):
    pass


def need(ok, what):
    if not ok:
        raise Fail(what)


# ---------------------------------------------------------------- image views

class View:
    def __init__(self, img):
        self.img = img
        self.blob = img.blob
        self.rel = img.relative()
        self.text_va, self.text = img.text_bytes()
        self.cache = {}

    def fde(self, va):
        return self.img.fde(va)

    def insns(self, start):
        """Linear decode of the FDE that starts at `start`; must cover it without a gap."""
        if start in self.cache:
            return self.cache[start]
        s, e = self.img.exact_fde(start)
        off = self.img.offset(s)
        rows = list(MD.disasm(bytes(self.blob[off:off + e - s]), s))
        need(rows and rows[-1].address + rows[-1].size == e, f'gap decoding FDE {s:#x}')
        self.cache[start] = (s, e, rows, {i.address: k for k, i in enumerate(rows)})
        return self.cache[start]

    def at(self, va):
        s, _e = self.fde(va)
        _s, _e, rows, index = self.insns(s)
        need(va in index, f'{va:#x} is not an instruction start in FDE {s:#x}')
        return rows[index[va]]

    def text_view(self, va, n):
        return self.text[va - self.text_va:va - self.text_va + n]


def census(view, targets):
    """Direct E8/E9 transfers, RIP-relative lea and RELATIVE relocations that name each target."""
    import numpy as np
    text = np.frombuffer(view.text, dtype=np.uint8)
    base = view.text_va
    want = np.array(sorted(targets), dtype=np.int64)
    hits = {t: [] for t in targets}
    chunk = 1 << 23
    n = len(text)
    for lo in range(0, n - 8, chunk):
        hi = min(n - 7, lo + chunk)
        idx = np.arange(lo, hi, dtype=np.int64)
        b = [text[lo + k:hi + k].astype(np.int64) for k in range(7)]
        rel1 = (b[1] | b[2] << 8 | b[3] << 16 | b[4] << 24)
        rel1 = np.where(rel1 >= 1 << 31, rel1 - (1 << 32), rel1)
        dest = base + idx + 5 + rel1
        for k in np.nonzero(((b[0] == 0xE8) | (b[0] == 0xE9)) & np.isin(dest, want))[0]:
            hits[int(dest[k])].append(('branch', base + lo + int(k), int(b[0][k])))
        rel3 = (b[3] | b[4] << 8 | b[5] << 16 | b[6] << 24)
        rel3 = np.where(rel3 >= 1 << 31, rel3 - (1 << 32), rel3)
        dest = base + idx + 7 + rel3
        lea = ((b[0] & 0xFB) == 0x48) & (b[1] == 0x8D) & ((b[2] & 0xC7) == 0x05)
        for k in np.nonzero(lea & np.isin(dest, want))[0]:
            hits[int(dest[k])].append(('lea', base + lo + int(k), 0))
        rel2 = (b[2] | b[3] << 8 | b[4] << 16 | b[5] << 24)
        rel2 = np.where(rel2 >= 1 << 31, rel2 - (1 << 32), rel2)
        dest = base + idx + 6 + rel2
        ind = (b[0] == 0xFF) & ((b[1] == 0x15) | (b[1] == 0x25))         # call/jmp qword [rip + disp]
        for k in np.nonzero(ind & np.isin(dest, want))[0]:
            hits[int(dest[k])].append(('slot', base + lo + int(k), 0))
        dest = base + idx + 7 + rel3
        load = ((b[0] & 0xFB) == 0x48) & (b[1] == 0x8B) & ((b[2] & 0xC7) == 0x05)   # mov r64, [rip + disp]
        for k in np.nonzero(load & np.isin(dest, want))[0]:
            hits[int(dest[k])].append(('slot', base + lo + int(k), 0))
    out = {}
    for t in sorted(targets):
        rows = []
        for kind, va, op in sorted(hits[t], key=lambda r: r[1]):
            try:
                s, _e = view.fde(va)
                ins = view.at(va)
            except Exception:
                continue                       # byte pattern inside another instruction or outside every FDE
            if kind == 'branch':
                need(ins.mnemonic in ('call', 'jmp') and ins.op_str == hex(t), f'decoded branch at {va:#x}')
                rows.append(f'{ins.mnemonic} {va:#x} in {s:#x}')
            elif kind == 'slot':
                mem = [o for o in ins.operands if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP]
                if ins.address != va or not mem or ins.address + ins.size + mem[0].mem.disp != t:
                    continue
                rows.append(f'{ins.mnemonic} via slot {va:#x} in {s:#x}')
            else:
                rows.append(f'lea {va:#x} in {s:#x}')
        rows += [f'relative slot {slot:#x}' for slot, addend in view.rel.items() if addend == t]
        out[t] = sorted(rows)
    return out


def direct_callees(view, start):
    s, e, rows, _ = view.insns(start)
    seen = set()
    for ins in rows:
        if ins.mnemonic in ('call', 'jmp') and ins.op_str.startswith('0x'):
            t = int(ins.op_str, 16)
            if not s <= t < e:
                seen.add(t)
        elif ins.mnemonic == 'call':
            m = re.fullmatch(r'qword ptr \[rip \+ (0x[0-9a-f]+)\]', ins.op_str)
            if m:
                slot = ins.address + ins.size + int(m.group(1), 16)
                if slot in view.rel:
                    seen.add(view.rel[slot])
    return seen


def closure(view, root, limit=40000):
    """Transitive direct + RELATIVE-slot callees from `root` (register-indirect calls are not followed)."""
    todo, seen, skipped = [root], {root}, 0
    while todo and len(seen) < limit:
        f = todo.pop()
        try:
            s, _e = view.fde(f)
            if s != f:
                skipped += 1
                continue
            callees = direct_callees(view, f)
        except Exception:
            skipped += 1
            continue
        for t in callees:
            if t not in seen:
                seen.add(t)
                todo.append(t)
    need(not todo, f'closure from {root:#x} exceeded {limit} functions')
    return seen, skipped


# ---------------------------------------------------------------- CFG and dataflow

GPR = {}
for full, names in {
    'rax': 'rax eax ax al ah', 'rbx': 'rbx ebx bx bl bh', 'rcx': 'rcx ecx cx cl ch', 'rdx': 'rdx edx dx dl dh',
    'rsi': 'rsi esi si sil', 'rdi': 'rdi edi di dil', 'rbp': 'rbp ebp bp bpl', 'rsp': 'rsp esp sp spl'}.items():
    for name in names.split():
        GPR[name] = full
for k in range(8, 16):
    for suffix in ('', 'd', 'w', 'b'):
        GPR[f'r{k}{suffix}'] = f'r{k}'
CALLER_SAVED = ['rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'] + [f'xmm{k}' for k in range(16)]
ARG_REGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')


def canon(reg):
    return GPR.get(reg, reg if reg.startswith(('xmm', 'ymm')) else reg)


def cfg(view, start):
    """Successor map over instruction addresses: direct branches, resolved rel32 jump tables,
    fall-through (calls fall through unless the callee is `noreturn`). Returns (succ, unresolved
    indirect jumps). Cached on the view."""
    cache = view.__dict__.setdefault('cfgs', {})
    if start not in cache:
        cache[start] = cfg_build(view, start)
    return cache[start]


NORETURN = {}


def call_target(view, ins):
    op = ins.operands[0]
    if op.type == x86.X86_OP_IMM:
        return op.imm
    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
        return view.rel.get(ins.address + ins.size + op.mem.disp)
    return None


def noreturn(view, fn):
    """`fn` starts an FDE that holds no `ret`, no indirect `jmp` and no jump leaving the FDE, and ends in
    `call` or `ud2`. Such a body can only leave by running off its end after the final call, which a
    code generator emits only after a callee that does not return (an inference about the compiler,
    recorded as an assumption; the bytes alone do not prove the final callee never returns)."""
    if fn not in NORETURN:
        ok = False
        try:
            s, e = view.fde(fn)
            if s == fn:
                _s, _e, rows, _i = view.insns(fn)
                ok = rows[-1].mnemonic in ('call', 'ud2') and not any(
                    i.mnemonic == 'ret' or (i.mnemonic == 'jmp' and not i.op_str.startswith('0x')) or
                    (i.mnemonic.startswith('j') and i.op_str.startswith('0x') and not s <= int(i.op_str, 16) < e)
                    for i in rows)
        except Exception:
            ok = False
        NORETURN[fn] = ok
    return NORETURN[fn]


def cfg_build(view, start):
    s, e, rows, index = view.insns(start)
    succ, unresolved = {}, []
    for k, ins in enumerate(rows):
        nxt = rows[k + 1].address if k + 1 < len(rows) else None
        m = ins.mnemonic
        if m == 'ret' or m == 'ud2' or (m == 'jmp' and not ins.op_str.startswith('0x') and 'rip' in ins.op_str):
            succ[ins.address] = []
        elif m == 'jmp' and ins.op_str.startswith('0x'):
            t = int(ins.op_str, 16)
            succ[ins.address] = [t] if s <= t < e else []
        elif m == 'jmp':
            targets = jump_table(view, rows, k, s, e, index)
            if targets is None:
                unresolved.append(ins.address)
                targets = []
            succ[ins.address] = targets
        elif m.startswith('j') and ins.op_str.startswith('0x'):
            t = int(ins.op_str, 16)
            succ[ins.address] = [x for x in (nxt, t if s <= t < e else None) if x is not None]
        elif m == 'call' and noreturn(view, call_target(view, ins)):
            succ[ins.address] = []
        else:
            succ[ins.address] = [nxt] if nxt is not None else []
    return succ, unresolved


def jump_table(view, rows, k, s, e, index):
    """`lea B, [rip+T]; movsxd R, dword [B + I*4]; add R, B; jmp R` within the 6 preceding instructions."""
    reg = rows[k].op_str
    base = table = None
    for j in range(k - 1, max(k - 7, -1), -1):
        ins = rows[j]
        if ins.mnemonic == 'add' and ins.op_str.split(', ')[0] == reg:
            base = ins.op_str.split(', ')[1]
        mm = re.fullmatch(r'(\w+), \[rip ([+-]) (0x[0-9a-f]+)\]', ins.op_str) if ins.mnemonic == 'lea' else None
        if mm and base and mm.group(1) == base:
            disp = int(mm.group(3), 16) * (1 if mm.group(2) == '+' else -1)
            table = ins.address + ins.size + disp
            break
    if table is None:
        return None
    out = []
    for n in range(512):
        off = view.img.offset(table + 4 * n)
        t = table + struct.unpack_from('<i', view.blob, off)[0]
        if not (s <= t < e and t in index):
            break
        out.append(t)
    return sorted(set(out)) or None


def feasible(view, start, a, st, pc=None):
    """Successors of `a`, dropping a je/jne edge the preceding `cmp x, imm` decides from the
    constant sets in `st` (the state before `a`; cmp writes no register)."""
    succ, _ = cfg(view, start)
    out = succ[a]
    _s, _e, rows, index = view.insns(start)
    k = index[a]
    ins = rows[k]
    if ins.mnemonic not in ('je', 'jne') or k == 0 or len(out) != 2 or st is None:
        return out
    prev = rows[k - 1]
    if prev.mnemonic != 'cmp' or prev.operands[1].type != x86.X86_OP_IMM:
        return out
    if preds_cached(view, start).get(a) != [prev.address]:
        return out                                  # the flags could come from another path
    op = prev.operands[0]
    if op.type == x86.X86_OP_REG and pc and canon(prev.reg_name(op.reg)) in pc:
        values = {('imm', pc[canon(prev.reg_name(op.reg))])}
    elif op.type == x86.X86_OP_REG:
        values = st.get(canon(prev.reg_name(op.reg)))
    elif op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RSP and op.mem.index == 0 and op.size == 1:
        values = st.get(('b', op.mem.disp))
    else:
        values = None
    if not values or any(v[0] != 'imm' for v in values):
        return out
    mask = (1 << (8 * op.size)) - 1
    equal = {(v[1] & mask) == (prev.operands[1].imm & mask) for v in values}
    if len(equal) != 1:
        return out
    (eq,) = equal
    taken = int(ins.op_str, 16)
    fall = [b for b in out if b != taken]
    jump_taken = eq if ins.mnemonic == 'je' else not eq
    return [taken] if jump_taken else fall


def preds_cached(view, start):
    cache = view.__dict__.setdefault('preds', {})
    if start not in cache:
        cache[start] = preds_of(cfg(view, start)[0])
    return cache[start]


def preds_of(succ):
    preds = {a: [] for a in succ}
    for a, bs in succ.items():
        for b in bs:
            preds.setdefault(b, []).append(a)
    return preds


def reachable(succ, roots, removed=()):
    seen, todo = set(), [r for r in roots if r not in removed]
    while todo:
        a = todo.pop()
        if a in seen or a in removed:
            continue
        seen.add(a)
        todo.extend(b for b in succ.get(a, []) if b not in removed)
    return seen


def mem_operand(ins, op):
    """('rsp', disp, size) for [rsp + disp] memory operands, ('other',) otherwise."""
    mem = op.mem
    if mem.base == x86.X86_REG_RSP and mem.index == 0:
        return ('rsp', mem.disp, op.size)
    return ('other',)


def reg_name(ins, op):
    return ins.reg_name(op.reg)


def const_prop(view, start, seeds=None, region=None):
    """Bounded may-sets of constants per register and 8-byte frame slot: ('rsp', d) | ('imm', v) |
    ('slot', a) | ('heap', call) | ('arg', reg) for the entry argument registers. Union at merges;
    a register written by an unmodelled instruction becomes unknown. With `seeds`
    (address -> in-state) and `region`, propagation starts there and only uses edges inside `region`."""
    succ, _ = cfg(view, start)
    preds = preds_of(succ)
    _s, _e, rows, index = view.insns(start)
    if seeds is None:
        seeds = {start: {r: frozenset({('arg', r)}) for r in ARG_REGS}}
    state_in = dict(seeds)
    work = list(seeds)
    out_state = {}
    while work:
        a = work.pop()
        ins = rows[index[a]]
        new = const_step(view, ins, dict(state_in[a]))
        if out_state.get(a) == new:
            continue
        out_state[a] = new
        for b in feasible(view, start, a, state_in[a]):
            if region is not None and b not in region:
                continue
            if b in seeds:
                continue
            merged = None
            for p in preds[b]:
                if p in out_state and (region is None or p in region) and b in feasible(view, start, p, state_in[p]):
                    merged = dict(out_state[p]) if merged is None else {
                        r: v | out_state[p][r] for r, v in merged.items()
                        if r in out_state[p] and len(v | out_state[p][r]) <= VALUE_CAP}
            if state_in.get(b) != merged:
                state_in[b] = merged
                work.append(b)
    return state_in, succ


def one(value):
    return frozenset({value})


def frame_ranges(values, size):
    """Frame ranges [d, d + size) for every ('rsp', d) a value set may hold; None if it may hold
    something unknown that could be a frame address."""
    return [(v[1], v[1] + size) for v in values if v[0] == 'rsp']


def const_step(view, ins, st):
    """Value sets per register name and per 8-byte stack slot ('mem', d). A slot holds a value only
    after a full 8-byte register store; any other write to it, or a callee given a frame pointer
    that covers it, makes it unknown."""
    m = ins.mnemonic
    ops = ins.operands

    def kill_slots(lo, hi):
        for key in [k for k in st if isinstance(k, tuple) and lo - 7 <= k[1] < hi]:
            del st[key]

    if m == 'call':
        target = None
        op = ops[0]
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            target = view.rel.get(ins.address + ins.size + op.mem.disp)
        if is_memcpy(ins, st):
            dst, n = st.get('rdi'), st.get('rdx')
            size = max((v[1] for v in n), default=None) if n and all(v[0] == 'imm' for v in n) else CALLEE_WINDOW
            if dst is None:
                for key in [k for k in st if isinstance(k, tuple)]:
                    del st[key]
            else:
                for lo, hi in frame_ranges(dst, size):
                    kill_slots(lo, hi)
        else:
            for r in ARG_REGS:
                for lo, hi in frame_ranges(st.get(r, ()), CALLEE_WINDOW):
                    kill_slots(lo, hi)
        rdi = st.get('rdi')
        for r in CALLER_SAVED:
            st.pop(r, None)
        if target == ALLOC:
            st['rax'] = one(('heap', ins.address))
        direct = int(ins.op_str, 16) if ins.op_str.startswith('0x') else None
        if direct in RESULT_BYTE and rdi and len(rdi) == 1:
            (v,) = rdi
            if v[0] == 'rsp':
                st[('b', v[1])] = one(('imm', RESULT_BYTE[direct]))
        return st
    if m == 'movzx' and ops[1].type == x86.X86_OP_MEM and ops[1].size == 1 and ops[0].size >= 4:
        mem = ops[1].mem
        full = canon(reg_name(ins, ops[0]))
        if mem.base == x86.X86_REG_RSP and mem.index == 0 and ('b', mem.disp) in st:
            st[full] = st[('b', mem.disp)]
        else:
            st.pop(full, None)
        return st
    if m == 'lea' and ops[1].mem.base == x86.X86_REG_RSP and ops[1].mem.index == 0:
        st[canon(reg_name(ins, ops[0]))] = one(('rsp', ops[1].mem.disp))
        return st
    if m == 'mov' and len(ops) == 2:
        if ops[0].type == x86.X86_OP_MEM and ops[0].mem.base == x86.X86_REG_RSP and ops[0].mem.index == 0:
            d = ops[0].mem.disp
            kill_slots(d, d + ops[0].size)
            if ops[0].size == 8 and ops[1].type == x86.X86_OP_REG:
                value = st.get(reg_name(ins, ops[1]))
                if value is not None:
                    st[('mem', d)] = value
            elif ops[0].size == 1 and ops[1].type == x86.X86_OP_IMM:
                st[('b', d)] = one(('imm', ops[1].imm & 0xFF))
            elif ops[0].size == 1 and ops[1].type == x86.X86_OP_REG:
                value = st.get(canon(reg_name(ins, ops[1])))
                if value and all(v[0] == 'imm' for v in value) and not reg_name(ins, ops[1]).endswith('h'):
                    st[('b', d)] = frozenset(('imm', v[1] & 0xFF) for v in value)
            return st
        if ops[0].type == x86.X86_OP_REG:
            dst = reg_name(ins, ops[0])
            full = canon(dst)
            if ops[1].type == x86.X86_OP_IMM and ops[0].size in (4, 8):
                st[full] = one(('imm', ops[1].imm & (0xFFFFFFFFFFFFFFFF if ops[0].size == 8 else 0xFFFFFFFF)))
                return st
            if ops[1].type == x86.X86_OP_REG and ops[0].size == 8 and ops[1].size == 8:
                src = reg_name(ins, ops[1])
                value = one(('rsp', 0)) if src == 'rsp' else st.get(src)
                if value is None:
                    st.pop(full, None)
                else:
                    st[full] = value
                return st
            if ops[1].type == x86.X86_OP_MEM and ops[0].size == 8:
                mem = ops[1].mem
                if mem.base == x86.X86_REG_RIP:
                    st[full] = one(('slot', ins.address + ins.size + mem.disp))
                    return st
                if mem.base == x86.X86_REG_RSP and mem.index == 0 and ('mem', mem.disp) in st:
                    st[full] = st[('mem', mem.disp)]
                    return st
    _read, written = ins.regs_access()
    for r in written:
        name = canon(ins.reg_name(r))
        if name not in ('rip', 'rflags', 'eflags'):
            st.pop(name, None)
    for op in ops:
        if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE and op.mem.base == x86.X86_REG_RSP:
            kill_slots(op.mem.disp, op.mem.disp + max(op.size, 1))
    if any(canon(ins.reg_name(r)) == 'rsp' for r in written) and m not in ('push', 'pop'):
        for key in [k for k in st if isinstance(k, tuple)]:
            del st[key]
    return st


def is_memcpy(ins, st):
    if ins.mnemonic != 'call':
        return False
    op = ins.operands[0]
    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
        return ins.address + ins.size + op.mem.disp == MEMCPY_SLOT
    if op.type == x86.X86_OP_REG:
        return st.get(canon(ins.reg_name(op.reg))) == one(('slot', MEMCPY_SLOT))
    return False


MOVES = {'mov', 'movzx', 'movups', 'movaps', 'movdqa', 'movdqu', 'movq', 'movd', 'movsd', 'movss'}


STATE_CAP = 48                   # distinct (taint, error-mark) states kept per instruction before meeting them


def path_rsi(ins, value):
    """rsi as set on this path by `lea rsi, [rsp + d]`; any other write (including a call) forgets it."""
    if ins.mnemonic == 'lea' and ins.operands[0].type == x86.X86_OP_REG and ins.reg_name(ins.operands[0].reg) == 'rsi' \
            and ins.operands[1].mem.base == x86.X86_REG_RSP and ins.operands[1].mem.index == 0:
        return ('rsp', ins.operands[1].mem.disp)
    if ins.mnemonic == 'call' or any(canon(ins.reg_name(r)) == 'rsi' for r in ins.regs_access()[1]):
        return None
    return value


def pc_step(ins, pc):
    """Path constants: registers whose full value this path set by `mov r32/r64, imm`, `xor r, r` or a
    same-width register copy; any other write, or a call for caller-saved registers, forgets them."""
    d = dict(pc)
    m = ins.mnemonic
    ops = ins.operands
    if m == 'call':
        for r in CALLER_SAVED:
            d.pop(r, None)
        return frozenset(d.items())
    if m == 'mov' and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[0].size in (4, 8):
        dst = canon(ins.reg_name(ops[0].reg))
        mask = (1 << (8 * ops[0].size)) - 1
        if ops[1].type == x86.X86_OP_IMM:
            d[dst] = ops[1].imm & mask
            return frozenset(d.items())
        if ops[1].type == x86.X86_OP_REG and ops[1].size == ops[0].size:
            src = canon(ins.reg_name(ops[1].reg))
            if src in d:
                d[dst] = d[src] & mask
            else:
                d.pop(dst, None)
            return frozenset(d.items())
    if m == 'xor' and len(ops) == 2 and ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg \
            and ops[0].size in (4, 8):
        d[canon(ins.reg_name(ops[0].reg))] = 0
        return frozenset(d.items())
    for r in ins.regs_access()[1]:
        d.pop(canon(ins.reg_name(r)), None)
    return frozenset(d.items())


def err_step(view, ins, err, st, pc=frozenset()):
    """Frame offsets whose head dword is known to be the error tag 2 (Err result block heads)."""
    err = set(err)
    m = ins.mnemonic
    ops = ins.operands

    def drop(lo, hi):
        for o in [o for o in err if lo < o + 8 and o < hi]:
            err.discard(o)

    if m == 'call':
        if is_memcpy(ins, st):
            dst, src, n = st.get('rdi'), st.get('rsi'), st.get('rdx')
            sizes = sorted(v[1] for v in n) if n and all(v[0] == 'imm' for v in n) else None
            if dst is None:
                return frozenset()
            for lo, hi in frame_ranges(dst, sizes[-1] if sizes else CALLEE_WINDOW):
                drop(lo, hi)
            if dst and src and sizes and len(dst) == len(src) == len(sizes) == 1:
                (d0,), (s0,) = tuple(dst), tuple(src)
                if d0[0] == 'rsp' and s0[0] == 'rsp' and s0[1] in err and sizes[0] >= 8:
                    err.add(d0[1])
            return frozenset(err)
        for r in ARG_REGS:
            for lo, hi in frame_ranges(st.get(r, ()), CALLEE_WINDOW):
                drop(lo, hi)
        direct = int(ins.op_str, 16) if ins.op_str.startswith('0x') else None
        rdi = st.get('rdi')
        if direct in ERR_WRITERS and rdi and len(rdi) == 1:
            (v,) = rdi
            if v[0] == 'rsp':
                err.add(v[1])
        return frozenset(err)
    for op in ops:
        if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE and op.mem.base == x86.X86_REG_RSP \
                and op.mem.index == 0:
            drop(op.mem.disp, op.mem.disp + max(op.size, 1))
    if m == 'mov' and len(ops) == 2 and ops[0].type == x86.X86_OP_MEM and ops[0].size in (4, 8) \
            and ops[0].mem.base == x86.X86_REG_RSP and ops[0].mem.index == 0:
        if (ops[1].type == x86.X86_OP_IMM and ops[1].imm == 2) or \
                (ops[1].type == x86.X86_OP_REG and dict(pc).get(canon(ins.reg_name(ops[1].reg))) == 2):
            err.add(ops[0].mem.disp)
    _read, written = ins.regs_access()
    if any(canon(ins.reg_name(r)) == 'rsp' for r in written):
        return frozenset()
    return frozenset(err)


def alias_sites(ins, st, assumed):
    """Record where the analysis relies on the no-alias assumption: a store through a base register
    whose value set is unknown, or a non-memcpy call given an argument register of unknown value.
    Neither is modelled as writing the frame."""
    if ins.mnemonic == 'call':
        if not is_memcpy(ins, st) and any(st.get(r) is None for r in ARG_REGS):
            assumed['calls_with_unknown_argument_registers'].add(ins.address)
        return
    for op in ins.operands:
        if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE and op.mem.base not in (
                x86.X86_REG_RSP, x86.X86_REG_RIP) and (op.mem.index != 0 or op.mem.base == 0 or
                                                       st.get(canon(ins.reg_name(op.mem.base))) is None):
            assumed['stores_through_unknown_bases'].add(ins.address)


def taint_flow(view, start, roots, sinks, known_dst=None, removed=(), assumed=None):
    """Must-taint of the chain byte, path-split. `roots` maps a call address to the frame offsets its
    return taints (the callee's output block + displacement). A state is (tainted frame offsets,
    tainted register bytes, frame offsets holding an Err head qword 2); each instruction keeps the
    set of distinct states of its feasible incoming paths (more than STATE_CAP are met into one by
    intersection). Only paths that start at a root are followed. At each memcpy in `sinks`, every
    state is classified: 'err' if the copied block's head is an Err mark, 'chn' if the copy carries
    the tainted byte to +CHN of the destination, 'lost' otherwise. With `assumed` (a dict of two
    sets), the sites where a live taint relies on the no-alias assumption are recorded."""
    entry_consts, succ = const_prop(view, start)
    preds = preds_of(succ)
    _s, _e, rows, index = view.insns(start)
    region = reachable(succ, [b for r in roots for b in succ[r]], removed=set(removed))
    region |= set(roots)
    seeds = {r: entry_consts[r] for r in roots}
    consts, _ = const_prop(view, start, seeds, region)
    state_in, state_out, collapsed = {}, {}, set()
    work = []
    for r, offsets in roots.items():
        state_out[r] = frozenset({(frozenset(offsets), frozenset(), frozenset(), None, frozenset())})
        work += feasible(view, start, r, consts.get(r))
    events = {}
    steps = 0
    while work:
        steps += 1
        need(steps < 2000000, 'taint analysis did not converge')
        a = work.pop()
        if a not in region or a in roots:
            continue
        incoming = set()
        for p in preds.get(a, []):
            if p in region and p in state_out:
                incoming |= {S for S in state_out[p] if a in feasible(view, start, p, consts.get(p), dict(S[4]))}
        if not incoming:
            continue
        if len(incoming) > STATE_CAP or a in collapsed:
            collapsed.add(a)
            mems, regs, errs, rsis, pcs = zip(*incoming)
            incoming = {(frozenset.intersection(*mems), frozenset.intersection(*regs), frozenset.intersection(*errs),
                         rsis[0] if len(set(rsis)) == 1 else None, frozenset.intersection(*pcs))}
        incoming = frozenset(incoming)
        if state_in.get(a) == incoming and a in state_out:
            continue
        state_in[a] = incoming
        ins = rows[index[a]]
        st = consts.get(a, {})
        out = set()
        for mem, regs, err, prsi, pc in incoming:
            if assumed is not None and (mem or regs):
                alias_sites(ins, st, assumed)
            rec = [] if a in sinks else None
            mem2, regs2 = taint_step(view, ins, (mem, regs), st, rec, (known_dst or {}).get(a))
            if rec is not None:
                ev = rec[0] if rec else None
                srcs = {prsi} if prsi else set(st.get('rsi') or {('unknown', 0)})
                is_err = all(v[0] == 'rsp' and v[1] in err for v in srcs)
                kind = 'err' if is_err else ('chn' if ev and CHN in ev['tainted_dst_offsets'] else 'lost')
                events.setdefault(a, {}).setdefault(kind, ev)
            out.add((mem2, regs2, err_step(view, ins, err, st, pc), path_rsi(ins, prsi), pc_step(ins, pc)))
        out = frozenset(out)
        if state_out.get(a) == out:
            continue
        state_out[a] = out
        work.extend({b for S in out for b in feasible(view, start, a, st, dict(S[4]))})
    return state_in, events, consts, succ


# Kill rules of taint_step. engine_mutants() switches each off in turn and requires a kill control to escape:
# 'store' = a move into a frame byte replaces its taint, 'call' = a non-memcpy callee may overwrite CALLEE_WINDOW
# bytes from each frame pointer argument, 'write' = any other instruction writing a frame byte clears it.
KILL_RULES = {'store': True, 'call': True, 'write': True}


def taint_step(view, ins, state, st, events, known=None):
    mem, regs = set(state[0]), set(state[1])     # regs: (register, byte index)
    m = ins.mnemonic
    ops = ins.operands

    def kill_reg(name):
        for item in [x for x in regs if x[0] == name]:
            regs.discard(item)

    if m == 'call':
        if is_memcpy(ins, st):
            dst, src, n = st.get('rdi') or (one(known) if known else None), st.get('rsi'), st.get('rdx')
            sizes = sorted(v[1] for v in n) if n and all(v[0] == 'imm' for v in n) else None
            single = dst and src and sizes and len(dst) == len(src) == len(sizes) == 1
            moved = set()
            if single:
                (d0,), (s0,), size = tuple(dst), tuple(src), sizes[0]
                if s0[0] == 'rsp':
                    moved = {o - s0[1] for o in mem if s0[1] <= o < s0[1] + size}
            if dst is None:
                mem = set()                                       # could write anywhere in the frame
            else:
                for lo, hi in frame_ranges(dst, sizes[-1] if sizes else CALLEE_WINDOW):
                    mem = {o for o in mem if not lo <= o < hi}
            if single and d0[0] == 'rsp':
                mem |= {d0[1] + d for d in moved}
            if events is not None:
                events.append({'dst': list(d0) if single else None, 'src': list(s0) if single else None,
                               'size': size if single else None, 'tainted_dst_offsets': sorted(moved)})
        elif KILL_RULES['call']:
            for r in ARG_REGS:
                for lo, hi in frame_ranges(st.get(r, ()), CALLEE_WINDOW):
                    mem = {o for o in mem if not lo <= o < hi}
        for r in CALLER_SAVED:
            kill_reg(r)
        return frozenset(mem), frozenset(regs)
    if m in MOVES and len(ops) == 2:
        dst, src = ops
        if dst.type == x86.X86_OP_MEM:
            loc = mem_operand(ins, dst)
            if loc[0] == 'rsp':
                d, size = loc[1], loc[2]
                if KILL_RULES['store']:
                    mem = {o for o in mem if not d <= o < d + size}
                if src.type == x86.X86_OP_REG:
                    name = canon(ins.reg_name(src.reg))
                    mem |= {d + k for (r, k) in regs if r == name and k < size}
            return frozenset(mem), frozenset(regs)
        if dst.type == x86.X86_OP_REG:
            name = canon(ins.reg_name(dst.reg))
            width = dst.size
            keep_upper = width < 4 and not name.startswith('xmm')
            if name.startswith('xmm') and m in ('movq', 'movd', 'movsd', 'movss'):
                keep_upper = False
            new = {x for x in regs if x[0] == name and keep_upper and x[1] >= width}
            if src.type == x86.X86_OP_MEM:
                loc = mem_operand(ins, src)
                if loc[0] == 'rsp':
                    n = src.size
                    new |= {(name, o - loc[1]) for o in mem if loc[1] <= o < loc[1] + n}
            elif src.type == x86.X86_OP_REG:
                sname = canon(ins.reg_name(src.reg))
                n = src.size
                new |= {(name, k) for (r, k) in regs if r == sname and k < n}
            kill_reg(name)
            regs |= new
            return frozenset(mem), frozenset(regs)
    # any other instruction: registers it writes lose their taint, rsp-relative memory it writes too
    _read, written = ins.regs_access()
    for r in written:
        kill_reg(canon(ins.reg_name(r)))
    for op in ops:
        if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE:
            loc = mem_operand(ins, op)
            if loc[0] == 'rsp' and KILL_RULES['write']:
                mem = {o for o in mem if not loc[1] <= o < loc[1] + max(op.size, 1)}
    if ins.prefix[0] in (0xF2, 0xF3) and m.startswith(('movs', 'stos', 'rep')):
        raise Fail(f'string move inside the analysed region at {ins.address:#x}')
    if any(canon(ins.reg_name(r)) == 'rsp' for r in written):
        return frozenset(), frozenset()            # epilogue or frame change: drop every fact (conservative)
    return frozenset(mem), frozenset(regs)


# ---------------------------------------------------------------- static records

def text_of(ins):
    return f'{ins.mnemonic} {ins.op_str}'.strip()


# 0x48d0280, the only caller of 0x478c610 outside Locus, builds these field names as error &str values:
# lea rax, [rip + name]; mov qword ptr [rsp + 0x10], rax; mov qword ptr [rsp + 0x18], len
GOSSIP_FIELDS = [(0x48d1169, 'root_node_ips'), (0x48d154a, 'try_new_peers'), (0x48d15b0, 'chain'),
                 (0x48d206b, 'reserved_peer_ips'), (0x48d2113, 'n_gossip_peers'), (0x48d2017, 'split_client_blocks')]
GOSSIP_CALLERS = {0x48d0280: ['call 0x50dbf7b in 0x50dbcb0'],
                  0x50dbcb0: ['call 0x57d263d in 0x57d25e0', 'call 0x57d304d in 0x57d2f80']}
# Round-3 review finding 1. GossipConfigInner.chain is the other operand of the join compare: the local
# expected byte r15b. RE-012-node115-startup-join-input-sources derives that the constructor 0x2af45f0 clones
# the record whose +0x42 the poll 0x2ad7140 carries to F+0x959; RE-012-node115-startup-join-chain-compare
# derives that 0x56467e9 is the only r15 definition reaching 0x5646ba8. Only the rows are checked here.
LOCAL_CHAIN_ROWS = [
    (0x2ad8679, 'mov byte ptr [rbx + 0x959], cl'),         # poll stores the local chain byte at F+0x959
    (0x2ad9ec1, 'movzx ecx, byte ptr [rbx + 0x959]'),      # and loads it for the join call
    (0x2ad9fcc, 'call qword ptr [rip + 0x3a0d3b6]'),       # slot 0x64e7388 -> join helper 0x56467d0
    (0x56467e9, 'mov r15d, ecx'),                          # the helper keeps it in r15
    (0x5646ba8, 'cmp byte ptr [rax + 0xb9a], r15b'),       # against the built state's +0xb9a
    (0x56450c3, 'call 0x57d25e0'),                         # 0x5644fd0 runs the startup config loader
    (0x5645c56, 'cmp bpl, byte ptr [rsp + 0x172]'),        # and compares two chain bytes (RE-012 decoder packet)
]
# Census of the path between the decoder's callers and that constructor (call edges only)
GOSSIP_UPSTREAM = {
    0x57d25e0: ['call 0x56450c3 in 0x5644fd0', 'call 0x57d2392 in 0x57d2200'],
    0x57d2f80: ['call 0x5a62925 in 0x5a628d0', 'call 0x5a84ae9 in 0x5a82670'],
    0x5644fd0: ['relative slot 0x64e74d0'],
    0x64e74d0: ['call via slot 0x2af46b4 in 0x2af45f0', 'call via slot 0x2cbbda8 in 0x2cbbbe0',
                'call via slot 0x5644c70 in 0x5644c40'],
}


def gossip_config_chain(view, thread_reach):
    """The other 0x478c610 caller 0x48d0280 decodes GossipConfigInner: its `chain` field has a named arm
    (duplicate check, call 0x48d06a0) and a positional arm (call 0x48d18f4). 0x48d0280 is entered only from
    0x50dbcb0, and neither is in the closures of the joined thread 0x4d99190, the join helper 0x56467d0 or
    the builder 0x3c13610 (direct and RELATIVE-slot calls): 0x48d0280 does not run there, so it is not the
    source of the peer byte [rax + 0xb9a]. The local operand r15b of that compare is a GossipConfigInner.chain
    byte (RE-012 packets; LOCAL_CHAIN_ROWS are checked here), and the census links the decoder's caller
    0x57d25e0 to 0x5644fd0 and that function's slot to the constructor 0x2af45f0."""
    _s, _e, rows, index = view.insns(0x48d0280)
    names = {}
    for at, name in GOSSIP_FIELDS:
        lea, ptr, size = rows[index[at]:index[at] + 3]
        va = lea.address + lea.size + lea.operands[1].mem.disp
        need(lea.mnemonic == 'lea' and lea.operands[1].mem.base == x86.X86_REG_RIP and
             text_of(ptr) == 'mov qword ptr [rsp + 0x10], rax' and size.mnemonic == 'mov' and
             size.operands[0].type == x86.X86_OP_MEM and size.operands[0].mem.disp == 0x18 and
             size.operands[1].type == x86.X86_OP_IMM and size.operands[1].imm == len(name),
             f'{at:#x}: field-name &str for {name}')
        off = view.img.offset(va)
        need(bytes(view.blob[off:off + len(name)]) == name.encode(), f'{va:#x} does not hold {name}')
        names[name] = [hex(at), hex(va)]
    after = view.img.offset(int(names['split_client_blocks'][1], 16) + len('split_client_blocks'))
    type_name = bytes(view.blob[after:after + len('struct GossipConfigInner')])
    need(type_name == b'struct GossipConfigInner', f'type string {type_name}')
    rows_ = [[hex(va), t, expect_insn(view, va, t)] for va, t in (
        (0x48d068d, 'cmp byte ptr [rsp + 0x40], 4'), (0x48d06a0, 'call 0x478c610'), (0x48d18f4, 'call 0x478c610'))]
    local = [[hex(va), t, expect_insn(view, va, t)] for va, t in LOCAL_CHAIN_ROWS]
    need(view.rel.get(0x64e7388) == 0x56467d0 and view.rel.get(0x64e74d0) == 0x5644fd0, 'join and loader slots')
    refs = census(view, set(GOSSIP_CALLERS) | set(GOSSIP_UPSTREAM))
    for t, want in list(GOSSIP_CALLERS.items()) + list(GOSSIP_UPSTREAM.items()):
        need(refs[t] == sorted(want), f'census {t:#x}: {refs[t]}')
    closures, positive = {}, {}
    for root in (0x4d99190, 0x56467d0, 0x3c13610):
        reach = thread_reach if root == 0x4d99190 else closure(view, root)[0]
        hit = sorted(hex(f) for f in GOSSIP_CALLERS if f in reach)
        need(not hit, f'gossip config decoder reachable from {root:#x}: {hit}')
        closures[hex(root)] = len(reach)
    # positive control: the same closure walk reaches 0x48d0280 from each caller of 0x50dbcb0
    for root in (0x57d25e0, 0x57d2f80):
        reach = closure(view, root)[0]
        need(0x48d0280 in reach and 0x478c610 in reach, f'closure of {root:#x} misses 0x48d0280')
        positive[hex(root)] = len(reach)
    return {'field_names': names, 'type_string_after_fields': type_name.decode(), 'chain_rows': rows_,
            'callers': {hex(t): refs[t] for t in sorted(GOSSIP_CALLERS)}, 'closure_sizes_without_them': closures,
            'closure_sizes_reaching_0x48d0280': positive, 'local_operand_rows': local,
            'upstream_callers': {hex(t): refs[t] for t in sorted(GOSSIP_UPSTREAM)}}


def expect_insn(view, va, text):
    ins = view.at(va)
    need(text_of(ins) == text, f'{va:#x}: expected "{text}", found "{text_of(ins)}"')
    return ins.bytes.hex()


def error_ctor_summary(view, fn=0x4892290):
    """`fn` copies rdi to rbx once at entry, never writes rbx again, and its only `ret` is reachable
    only through `mov byte ptr [rbx], 6`; its other exit is the no-return allocation-failure slot."""
    s, e, rows, index = view.insns(fn)
    succ, unresolved = cfg(view, fn)
    need(not unresolved, f'{fn:#x}: indirect jumps')
    rets = [i.address for i in rows if i.mnemonic == 'ret']
    stores = [i.address for i in rows if text_of(i) == f'mov byte ptr [rbx], {RESULT_BYTE[fn]}']
    rbx_writes = [i.address for i in rows if i.mnemonic not in ('push', 'pop') and
                  any(canon(i.reg_name(r)) == 'rbx' for r in i.regs_access()[1])]
    need(len(rets) == 1 and len(stores) == 1, f'{fn:#x}: rets {rets} stores {stores}')
    need(rbx_writes == [index and rows[[t for t in range(len(rows)) if text_of(rows[t]) == 'mov rbx, rdi'][0]].address],
         f'{fn:#x}: rbx writers {rbx_writes}')
    need(rets[0] in reachable(succ, [fn]) and rets[0] not in reachable(succ, [fn], removed={stores[0]}),
         f'{fn:#x}: ret not dominated by the tag store')
    after = rows[index[stores[0]] + 1:index[rets[0]]]
    need(all(i.mnemonic in ('add', 'pop') for i in after), f'{fn:#x}: instructions between store and ret')
    return {'function': hex(fn), 'rbx_from_rdi': hex(rbx_writes[0]), 'tag_store': hex(stores[0]), 'ret': hex(rets[0]),
            'result_byte': RESULT_BYTE[fn]}


def err_writer_summary(view, fn):
    """`fn` sets rbx from rdi, never otherwise writes rbx, and every `ret` is unreachable once its
    `mov qword ptr [rbx], 2` stores are removed (each return carries the Err head)."""
    s, e, rows, index = view.insns(fn)
    succ, unresolved = cfg(view, fn)
    need(not unresolved, f'{fn:#x}: indirect jumps')
    rets = [i.address for i in rows if i.mnemonic == 'ret']
    stores = {i.address for i in rows if text_of(i) == 'mov qword ptr [rbx], 2'}
    rbx_writes = [i.address for i in rows if i.mnemonic not in ('push', 'pop') and
                  any(canon(i.reg_name(r)) == 'rbx' for r in i.regs_access()[1])]
    need(len(rbx_writes) == 1 and text_of(view.at(rbx_writes[0])) == 'mov rbx, rdi', f'{fn:#x}: rbx writers')
    need(rets and stores and all(r in reachable(succ, [fn]) for r in rets), f'{fn:#x}: rets {rets}')
    need(not set(rets) & reachable(succ, [fn], removed=stores), f'{fn:#x}: a ret avoids the Err store')
    return {'function': hex(fn), 'rets': [hex(r) for r in rets], 'err_stores': sorted(hex(a) for a in stores)}


STAGES = ('summaries', 'census', 'join_compare', 'closure_body', 'abci_rows', 'locus_rows', 'locus_taint', 'exchange_taint',
          'abci_taint', 'box_return', 'box_a1')


def static_records(view, stages=STAGES):
    rec = {}
    if 'summaries' in stages:
        rec['error_ctor'] = error_ctor_summary(view)
        rec['err_writers'] = [err_writer_summary(view, fn) for fn in ERR_WRITERS]
    if 'census' in stages:
        refs = census(view, set(EXPECTED_REFS) | set(EXPECTED_SLOT_REFS))
        for t, want in list(EXPECTED_REFS.items()) + list(EXPECTED_SLOT_REFS.items()):
            need(refs[t] == sorted(want), f'census {t:#x}: {refs[t]}')
        rec['census'] = {hex(t): refs[t] for t in sorted(refs)}

        # the joined thread's decode chain never reaches the state.rs reader family
        reach, skipped = closure(view, 0x4d99190)
        hit = sorted(hex(t) for t in FAMILY_S if t in reach)
        need(not hit, f'closure of 0x4d99190 reaches family S: {hit}')
        for t in (0x4bacee0, 0x49da420, 0x4827e70, 0x49abeb0, 0x478c610):
            need(t in reach, f'closure of 0x4d99190 misses {t:#x}')
        rec['closure_from_0x4d99190'] = {'functions': len(reach), 'not_fde_starts_or_undecodable': skipped,
                                         'family_s_members_reached': hit,
                                         'family_p_members_reached': sorted(hex(t) for t in FAMILY_P if t in reach)}
        rec['gossip_config_chain'] = gossip_config_chain(view, reach)

    if 'join_compare' in stages:
        # the join helper's compare reads the value the builder slot returns; the builder slot and the
        # state.rs wrapper slot are census targets above
        join_rows = [(0x5646b9f, 'mov rdi, r12'), (0x5646ba2, 'call qword ptr [rip + 0xea07f8]'),
                     (0x5646ba8, 'cmp byte ptr [rax + 0xb9a], r15b'), (0x5646bb7, 'jne 0x5646c37')]
        rec['join_compare'] = [[hex(va), t, expect_insn(view, va, t)] for va, t in join_rows]
        need(view.rel.get(0x64e73a0) == 0x3c13610 and view.rel.get(0x64e73d0) == 0x564a680, 'builder and wrapper slots')
    if 'closure_body' in stages:
        closure_rows = [
            (0x4d99199, 'mov rbx, rsi'), (0x4d9919c, 'mov r14, rdi'), (0x4d9919f, 'mov r15, qword ptr [rsi + 8]'),
            (0x4d991a3, 'mov rax, qword ptr [rsi + 0x10]'), (0x4d991b0, 'mov qword ptr [rsp + 0x10], r15'),
            (0x4d991b5, 'mov qword ptr [rsp + 0x18], rax'), (0x4d991ba, 'mov byte ptr [rsp + 0x24], 0'),
            (0x4d991bf, 'mov byte ptr [rsp + 0x20], 1'), (0x4d991c4, 'mov word ptr [rsp + 0x22], 0x20'),
            (0x4d991cb, 'lea rdi, [rsp + 0x30]'), (0x4d991d0, 'mov rsi, rsp'), (0x4d991d5, 'call 0x4bacee0'),
            (0x4d991da, 'cmp byte ptr [rsp + 0x30], 9'), (0x4d991df, 'jne 0x4d991ea'), (0x4d991e1, 'mov al, 0x44'),
            (0x4d991e3, 'mov rcx, qword ptr [rsp + 0x38]'), (0x4d991e8, 'jmp 0x4d99233'), (0x4d99231, 'mov al, 0x38'),
            (0x4d99243, 'mov byte ptr [r14], al'), (0x4d99246, 'mov qword ptr [r14 + 8], rcx')]
        rec['closure_body'] = [[hex(va), t, expect_insn(view, va, t)] for va, t in closure_rows]

    if 'abci_rows' in stages:
        abci_rows = [
            (0x4bad4b5, 'lea rdi, [rsp + 0xa8]'), (0x4bad4c2, 'call 0x49da420'),
            (0x4bad4c7, 'cmp dword ptr [rsp + 0xa8], 2'), (0x4bad4cf, 'jne 0x4bad07f'),
            (0x4bad07f, 'mov edx, 0x27a8'), (0x4bad0a1, 'mov edi, 0x27a8'), (0x4bad0bf, 'mov qword ptr [rsp + 0x38], rax'),
            (0x4bad0c4, 'mov rdi, rax'), (0x4bad0c7, 'mov rsi, r12'), (0x4bad0ca, 'call r13'),
            (0x4bad81e, 'lea rdi, [rsp + 0xa8]'), (0x4bad82b, 'call 0x49da420'),
            (0x4bad830, 'cmp dword ptr [rsp + 0xa8], 2'), (0x4bad838, 'jne 0x4bada5c'),
            (0x4bada77, 'mov edi, 0x27a8'), (0x4bada7c, 'call qword ptr [rip + 0x19319fe]'),
            (0x4bada8b, 'mov r15, rax'), (0x4bada8e, 'lea rsi, [rsp + 0xa8]'), (0x4bada96, 'mov edx, 0x27a8'),
            (0x4bada9b, 'mov rdi, rax'), (0x4bada9e, 'call qword ptr [rip + 0x1931a64]'), (0x4badaa4, 'cmp ebp, 1'),
            (0x4badaa7, 'jne 0x4badb65'), (0x4badaad, 'mov qword ptr [rsp + 0x90], r15'),
            (0x4badab5, 'mov byte ptr [rsp + 0x88], 9'), (0x4badabd, 'jmp 0x4badb80'),
            (0x4bae010, 'movups xmm0, xmmword ptr [rsp + 0x88]'), (0x4bae024, 'movups xmmword ptr [rbx], xmm0'),
            (0x4bacf30, 'mov rbx, rdi'), (0x4bad48b, 'movabs rcx, 0x65676e6168637865')]
        rec['abci_state_de'] = [[hex(va), t, expect_insn(view, va, t)] for va, t in abci_rows]
        for va in (0x4bada7c, 0x4bad0a6):
            ins = view.at(va)
            slot = ins.address + ins.size + ins.operands[0].mem.disp
            need(view.rel.get(slot) == 0x6355830, f'allocation slot at {va:#x}')
        ins = view.at(0x4bada9e)
        need(ins.address + ins.size + ins.operands[0].mem.disp == MEMCPY_SLOT, 'box copy slot')
        ins = view.at(0x4bad097)
        need(text_of(ins).startswith('mov r13, qword ptr [rip') and
             ins.address + ins.size + ins.operands[1].mem.disp == MEMCPY_SLOT, 'map-arm memcpy register')
        need(expect_insn(view, 0x4bad08c, 'lea r12, [rsp + 0xa8]'), 'map-arm source')

    if 'locus_rows' in stages:
        s, e, rows, index = view.insns(0x49abeb0)
        lea = view.at(0x49ac763)
        table = lea.address + lea.size + lea.operands[1].mem.disp
        entry5 = table + struct.unpack_from('<i', view.blob, view.img.offset(table + 20))[0]
        need(entry5 == 0x49ad0e1, f'field table entry 5 -> {entry5:#x}')
        locus_rows = [
            (0x49ac745, 'call qword ptr [rip + 0x1b3766d]'), (0x49ac75b, 'movzx eax, byte ptr [rsp + 0x2f1]'),
            (0x49ac771, 'jmp rax'), (0x49ad0e1, 'cmp byte ptr [rsp + 0xf], 4'), (0x49ad0e6, 'jne 0x49afe9e'),
            (0x49ad0ec, 'lea rdi, [rsp + 0xc70]'), (0x49ad0f4, 'mov rsi, r15'), (0x49ad0f7, 'call 0x478c610'),
            (0x49ad104, 'movzx ecx, byte ptr [rsp + 0xc71]'), (0x49ad10c, 'mov byte ptr [rsp + 0xf], cl'),
            (0x49ad110, 'cmp bpl, 9'), (0x49aed9e, 'cmp edi, 5'), (0x49aedb9, 'mov esi, 5'),
            (0x49aedff, 'lea rdi, [rsp + 0x610]'), (0x49aee07, 'mov rsi, r15'), (0x49aee0a, 'call 0x478c610'),
            (0x49aee17, 'movzx r14d, byte ptr [rsp + 0x611]'), (0x49aee20, 'cmp al, 9'),
            (0x49aee28, 'cmp r14b, 4'), (0x49b06df, 'movzx eax, byte ptr [rsp + 0xf]'),
            (0x49b06e4, 'mov byte ptr [rsp + 0x280a], al'), (0x49b113a, 'mov byte ptr [rsp + 0x280a], r14b'),
            (0x49b11a9, 'lea rdi, [rsp + 0xc70]'), (0x49b11b1, 'lea rsi, [rsp + 0x1c70]'), (0x49b11b9, 'mov edx, 0xba0'),
            (0x49adab3, 'lea rsi, [rsp + 0x1c70]'), (0x49adabb, 'mov edx, 0xba0'), (0x49adac0, 'mov rdi, rbx'),
            (0x49abf00, 'mov rbx, rdi'), (0x49ac0a1, 'mov byte ptr [rsp + 0xf], 4'),
        (0x49ae783, 'cmp byte ptr [rsp + 0xf], 4'), (0x49ae788, 'jne 0x49ae823')]
        rec['locus'] = {'field_table': hex(table), 'entry5': hex(entry5),
                        'key_slot': hex(view.rel[view.at(0x49ac745).address + view.at(0x49ac745).size +
                                                 view.at(0x49ac745).operands[0].mem.disp]),
                        'rows': [[hex(va), t, expect_insn(view, va, t)] for va, t in locus_rows]}

    if 'locus_taint' in stages:
        rec.setdefault('locus', {})
        flows, no_alias = {}, {}
        for root, slot in ((0x49ad0f7, 0xc71), (0x49aee0a, 0x611)):
            assumed = new_assumed()
            _si, events, consts, succ = taint_flow(view, 0x49abeb0, {root: {slot}}, {0x49adac3}, assumed=assumed)
            ev = events.get(0x49adac3, {})
            need('chn' in ev and 'lost' not in ev and ev['chn']['dst'] == ['arg', 'rdi'],
                 f'chn from {root:#x} does not reach Locus output +0xb9a: {ev}')
            flows[hex(root)] = ev
            no_alias[hex(root)] = assumed_counts(assumed)
        rec['locus']['no_alias_assumption_sites'] = no_alias
        succ, unresolved = cfg(view, 0x49abeb0)
        need(not unresolved, f'unresolved indirect jumps in 0x49abeb0: {unresolved}')
        # paths from the entry that avoid both chn decodes reach the output copy only with an Err block
        _si, events, _c, _s = taint_flow(view, 0x49abeb0, {0x49abeb0: set()}, {0x49adac3},
                                         removed={0x49ad0f7, 0x49aee0a})
        ev = events.get(0x49adac3, {})
        need(set(ev) <= {'err'}, f'Locus output copy reachable without a chn decode and without an Err head: {ev}')
        rec['locus']['without_chn_decode'] = sorted(ev)
        rec['locus']['taint'] = flows

    if 'exchange_taint' in stages:
        rec['exchange'] = exchange_taint(view)
    if 'abci_taint' in stages:
        rec['abci_state_de_taint'] = abci_taint(view)
    if 'box_return' in stages:
        rec['box_return'] = box_return(view)
    if 'box_a1' in stages:
        rec['box_a1'] = box_a1(view)
    return rec


def exchange_taint(view):
    """Exchange decoder 0x49da420: the seq arm's Locus element (0x49da643, Locus at rsp+0x1098) and the
    map visitor's result (0x49da58c, rsp+0x4060) reach an output copy (0x49dc052 to [rsp+0xf8], or
    0x49dad20 to r14; both hold the entry rdi) with the chain byte at +0xb9a; every other path to
    those copies carries an Err head."""
    out = {}
    sinks = {0x49dc052: ['out', 'qword [rsp+0xf8]'], 0x49dad20: ['arg', 'rdi']}
    known = {0x49dc052: ('out', 'qword [rsp+0xf8]')}
    for root, offset, label in ((0x49da643, 0x1098 + CHN, 'seq element 0 (Locus)'),
                                (0x49da58c, 0x4060 + CHN, 'map visitor result')):
        assumed = new_assumed()
        _si, events, consts, succ = taint_flow(view, 0x49da420, {root: {offset}}, set(sinks), known, assumed=assumed)
        lost = {hex(k): ev for k, ev in events.items() if 'lost' in ev}
        good = sorted(hex(k) for k, ev in events.items() if 'chn' in ev and ev['chn']['dst'] == sinks[k])
        need(good and not lost, f'Locus chn does not reach Exchange output from {root:#x}: {events}')
        out[hex(root)] = {'from': label, 'tainted_offset': hex(offset), 'chn_reaches': good,
                          'sink_paths': {hex(k): events[k] for k in sorted(events)},
                          'no_alias_assumption_sites': assumed_counts(assumed)}
    _si, events, consts, succ = taint_flow(view, 0x49da420, {0x49da420: set()}, set(sinks), known,
                                           removed={0x49da643, 0x49da58c})
    kinds = sorted({kind for ev in events.values() for kind in ev})
    need(set(kinds) <= {'err'}, f'Exchange output copy reachable without a Locus source and without an Err head: {events}')
    out['without_locus_source'] = kinds
    need(not cfg(view, 0x49da420)[1], 'unresolved indirect jumps in 0x49da420')
    stores = [i.address for i in view.insns(0x49da420)[2]
              if i.mnemonic == 'mov' and i.op_str.startswith('qword ptr [rsp + 0xf8],')]
    need(stores == [0x49da60e] and text_of(view.at(0x49da60e)) == 'mov qword ptr [rsp + 0xf8], rdi',
         f'[rsp+0xf8] writers {stores}')
    need(const_prop(view, 0x49da420)[0][0x49da60e].get('rdi') == one(('arg', 'rdi')),
         'rdi at 0x49da60e is the entry output pointer')
    need(text_of(view.at(0x49dc04a)) == 'mov rdi, qword ptr [rsp + 0xf8]', 'output copy destination')
    need(text_of(view.at(0x49da57c)) == 'lea rdi, [rsp + 0x4060]' and text_of(view.at(0x49da58c)) == 'call 0x4827e70',
         'map visitor call')
    return out


def abci_taint(view):
    """AbciStateDe 0x4bacee0: both Exchange calls write rsp+0xa8; the chain byte at +0xb9a reaches the
    0x27a8-byte box through the copy of each arm, and no box copy runs without an Exchange call."""
    sinks = (0x4bada9e, 0x4bad0ca)
    assumed = new_assumed()
    _si, events, consts, succ = taint_flow(view, 0x4bacee0, {0x4bad4c2: {0xa8 + CHN}, 0x4bad82b: {0xa8 + CHN}},
                                           set(sinks), assumed=assumed)
    need(not cfg(view, 0x4bacee0)[1], 'unresolved indirect jumps in 0x4bacee0')
    for sink in sinks:
        ev = events.get(sink, {})
        need('chn' in ev and 'lost' not in ev and ev['chn']['dst'][0] == 'heap' and ev['chn']['src'] == ['rsp', 0xa8],
             f'box copy {sink:#x}: {ev}')
    need(not set(sinks) & reachable(succ, [0x4bacee0], removed={0x4bad4c2, 0x4bad82b}),
         'box copy reachable without an Exchange decode')
    out = {hex(a): events[a] for a in sorted(events)}
    out['no_alias_assumption_sites'] = assumed_counts(assumed)
    return out


def new_assumed():
    return {'stores_through_unknown_bases': set(), 'calls_with_unknown_argument_registers': set()}


def assumed_counts(assumed):
    return {k: len(v) for k, v in sorted(assumed.items())}


# ---------------------------------------------------------------- box provenance (review finding 1)
#
# Path-sensitive value flow, one function at a time. A path state maps registers and memory cells to
# facts:
#   ('imm', v) value | ('lo8', b) low byte | ('ne', k) low byte is not k | ('rsp', d) entry rsp + d |
#   ('a', reg, d) entry argument + d | ('heap', site) start of the allocation made at `site` |
#   ('box', sink) start of an allocation a callee returned after filling it | ('hin', object) an
#   address inside a heap object | ('slot', a) value of a GOT/RELATIVE slot |
#   ('x16', cells) 16-byte register copy of memory cells
# 'sp' holds the stack depth (rsp = entry rsp + d), so a frame cell keeps its identity across push, pop
# and rsp adjustments. ('filled', site) -> ('sink', memcpy address) records that a memcpy with known
# source and size filled the allocation. Cells ('c', base, offset, size) are tracked for the frame and
# for the block behind entry rdi only.
#
# Escapes. A pointer stored where a callee can find it (untracked memory, a cell a callee may read, a
# callee that is not summarised or that keeps it) is marked ('esc', value): every later call may read
# and write CALLEE_WINDOW bytes through it (a window from a frame address ends at the return address),
# and a heap object that escaped is no longer a known filled box.
#
# Refusals. A function is refused (Lossy) where a pointer fact would leave these forms: part of a
# pointer read or stored, a pointer register or pointer cell used by an instruction that is not
# modelled, an indexed address into a block holding pointers, an untracked stack-pointer update, a
# store at or above the return address, AVX registers or string instructions. A refused callee is
# treated as unknown; a refusal in 0x4bacee0 or 0x4d99190 fails the stage.
#
# Callees. Callees of at most SUMMARY_LIMIT instructions are summarised by the same analysis: the cells
# their exits leave behind rdi, rax, the byte ranges they may read and write through each argument,
# the arguments they let escape and the stack-argument bytes they read. Any other callee may read and
# write CALLEE_WINDOW bytes through every pointer it receives (and through every pointer stored there,
# transitively), keeps them, and reads the stack-argument bytes stack_args() finds (0x30 bytes when
# the target is unknown).
#
# Assumptions: stores through bases of unknown value and callees given pointers of unknown value write
# no tracked cell and no filled box; callees preserve rbx, rbp, r12-r15 and rsp (SysV ABI); A1 (only
# where applied, recorded): when 0x49da420 returns the Err head (dword 2), the error tag byte at +8 is
# not 9.

BOX_SINKS = {0x4bad0ca: 'map arm', 0x4bada9e: 'seq arm'}   # the box copies abci_taint follows
EXCHANGE_FN = 0x49da420
SUMMARY_LIMIT = 250
SUMMARY_DEPTH = 4
FLOW_CAP = 64                    # states per instruction before same-provenance states are joined
FLOW_STEPS = 300000
UNKNOWN_STACK_ARGS = ((8, 0x38),)  # stack-argument bytes an unknown indirect callee may read
FAR = 1 << 40
HIGH8 = {'ah', 'bh', 'ch', 'dh'}
MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: 0xFFFFFFFFFFFFFFFF}
XMM_MOVES = {'movups', 'movaps', 'movdqu', 'movdqa'}
XMM_ZERO = {'xorps', 'xorpd', 'pxor'}
NO_EFFECT = {'nop', 'endbr64', 'ud2', 'int3', 'hlt', 'lfence', 'mfence', 'sfence', 'pause', 'prefetcht0',
             'prefetcht1', 'prefetcht2', 'prefetchnta', 'prefetchw'}
OUT = ('a', 'rdi')
TRACKED = ('rsp', OUT)
# Rules of the box engine. box_engine_mutants() switches each off in turn and requires a control to escape
# or a direct check (engine_checks) to break. How a filled box stops being one: 'store' a store through a
# pointer into the object, 'argument' a callee that may write or keep an object it is given, 'escape' any
# later call once the object escaped, 'reach' a callee that may read a cell holding the object's pointer
# (fl_reach). Soundness of the verdicts: 'exit_tag' only a tag known to differ from 9 itself counts as an
# error exit (exit_kind), 'join_byte' a value whose low byte is unknown may be 9 when states are joined
# (fl_join).
BOX_RULES = {'store': True, 'argument': True, 'escape': True, 'reach': True, 'exit_tag': True, 'join_byte': True}


class Lossy(Fail):
    """A pointer fact would leave the modelled forms: the function is refused."""


class FlowCtx:
    def __init__(self, view, a1=True, not9=()):
        self.view, self.a1, self.not9 = view, a1, set(not9)
        self.summaries, self.stack, self.refused = {}, [], {}
        self.a1_edges, self.unknown_stores, self.unknown_calls = set(), set(), set()
        self.stack_arg_calls = set()


class FnFlow:
    def __init__(self, ctx, fn):
        self.ctx, self.fn = ctx, fn
        self.writes = {r: set() for r in ARG_REGS}
        self.reads = {r: set() for r in ARG_REGS}
        self.escapes, self.stack_reads = set(), set()
        view = ctx.view
        _s, _e, rows, _index = view.insns(fn)
        preds = preds_cached(view, fn)
        self.setter, self.a1_sites = {}, {}
        for k, ins in enumerate(rows):
            if ins.mnemonic not in ('je', 'jne'):
                continue
            j = flag_setter(rows, k, preds)
            if j is None:
                continue
            flag = rows[j]
            self.setter[ins.address] = flag
            call = rows[j - 1] if j >= 1 else None
            if call is not None and text_of(call) == f'call {EXCHANGE_FN:#x}' and \
                    preds.get(flag.address) == [call.address] and \
                    re.fullmatch(r'cmp dword ptr \[rsp \+ 0x[0-9a-f]+\], 2', text_of(flag)):
                self.a1_sites[ins.address] = flag

    def touch(self, base, lo, hi, kind='writes'):
        """This function may `kind` bytes [lo, hi) through an argument (hi None: unbounded)."""
        table = getattr(self, kind)
        if isinstance(base, tuple) and table.get(base[1]) is not None:
            if hi is None:
                table[base[1]] = None
            else:
                table[base[1]].add((lo, hi))

    def escape(self, st, v):
        """`v` was stored where a later callee may find it."""
        if not v:
            return
        if v[0] == 'x16':
            for _r, _s, w in v[1]:
                self.escape(st, w)
            return
        if v[0] == 'hin':
            v = v[1]
        if v[0] in ('rsp', 'a', 'heap', 'box'):
            if v[0] == 'a':
                self.escapes.add(v[1])
            st[('esc', v)] = ('esc',)


def lossy(fc, ins, what):
    raise Lossy(f'{fc.fn:#x}: {what} at {ins.address:#x} ({text_of(ins)})')


def fl_opaque(fc, st, ins, v):
    """`v` is used in a way the analysis does not follow (arithmetic, a part of it, an indexed address).
    An argument pointer is then read and written without bound and escapes, a heap object may be
    written and escapes; a frame or output-block pointer refuses the function."""
    if not v:
        return
    if v[0] == 'x16':
        for _r, _s, w in v[1]:
            fl_opaque(fc, st, ins, w)
        return
    p, o = fl_ptr(v), fl_obj(v)
    if p and p[0] in TRACKED:
        lossy(fc, ins, f'{p[0]} address used in a way not followed')
    if p:
        fc.touch(p[0], 0, None, 'reads')
        fc.touch(p[0], 0, None, 'writes')
        fc.escape(st, v)
    elif o:
        fl_spoil(st, o)
        fc.escape(st, o)


def flag_setter(rows, k, preds):
    """Index of the cmp/test whose flags the jcc rows[k] reads: walking back through a straight line (each
    instruction the only predecessor of the next) over at most four instructions that write no flags and
    nothing the cmp/test reads. None when there is no such cmp/test."""
    between, j = [], k
    while j > 0 and k - j <= 4 and preds.get(rows[j].address) == [rows[j - 1].address]:
        j -= 1
        ins = rows[j]
        if ins.mnemonic in ('cmp', 'test'):
            reads = {canon(ins.reg_name(r)) for r in ins.regs_access()[0]}
            reads_mem = any(op.type == x86.X86_OP_MEM for op in ins.operands)
            if any(names & reads or (reads_mem and mem_write) for names, mem_write in between):
                return None
            return j
        written = {canon(ins.reg_name(r)) for r in ins.regs_access()[1]}
        if 'rflags' in written or ins.mnemonic in ('call', 'ret') or ins.mnemonic.startswith('j'):
            return None
        between.append((written, any(op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE
                                     for op in ins.operands)))
    return None


def pointerish(v):
    if not v:
        return False
    if v[0] == 'x16':
        return any(pointerish(w) for _r, _s, w in v[1])
    return v[0] in ('rsp', 'a', 'heap', 'box', 'hin')


def fl_ptr(v):
    """(base, offset) of an address inside the frame or an argument block."""
    if v and v[0] == 'rsp':
        return 'rsp', v[1]
    if v and v[0] == 'a':
        return ('a', v[1]), v[2]
    return None


def fl_obj(v):
    """The heap object an address points into."""
    if v and v[0] in ('heap', 'box'):
        return v
    return v[1] if v and v[0] == 'hin' else None


def fl_sp(st):
    v = st.get('sp')
    need(v is not None, 'stack depth unknown')
    return v[1]


def fl_cells(st, base, lo, hi):
    return [(k, v) for k, v in st.items()
            if type(k) is tuple and k[0] == 'c' and k[1] == base and k[2] < hi and lo < k[2] + k[3]]


def fl_get(st, base, off, size):
    v = st.get(('c', base, off, size))
    if v is not None:
        return v
    for k, w in fl_cells(st, base, off, off + size):
        if k[2] <= off and off + size <= k[2] + k[3] and w[0] == 'imm':
            return 'imm', (w[1] >> (8 * (off - k[2]))) & MASK[size]
    return None


def fl_kill(st, base, lo, hi):
    for k, _v in fl_cells(st, base, lo, hi):
        del st[k]


def fl_forget(st, obj):
    """Drop every reference to heap object `obj` (and what is known about it)."""
    def refers(w):
        return w == obj or w == ('hin', obj)
    for k in list(st):
        w = st[k]
        if refers(w) or (type(k) is tuple and k[0] == 'esc' and refers(k[1])):
            del st[k]
        elif w[0] == 'x16' and any(refers(c[2]) for c in w[1]):
            st[k] = ('x16', tuple(c for c in w[1] if not refers(c[2])))
    if obj[0] == 'heap':
        st.pop(('filled', obj[1]), None)


def fl_spoil(st, obj):
    """Something may have written into heap object `obj`: it is no longer a known filled box."""
    if obj[0] == 'heap':
        st.pop(('filled', obj[1]), None)
    else:
        fl_forget(st, obj)


def fl_regval(st, name):
    full = canon(name)
    return ('rsp', fl_sp(st)) if full == 'rsp' else st.get(full)


def fl_byte(v):
    if v is None:
        return None
    if v[0] == 'imm':
        return 'imm', v[1] & 0xFF
    if v[0] == 'lo8':
        return 'imm', v[1]
    return v if v[0] == 'ne' else None


def fl_sized(v, size):
    """The value a register holding `v` gives when read at `size` bytes."""
    if v is None:
        return None
    if size == 1:
        return fl_byte(v)
    if v[0] == 'imm':
        return 'imm', v[1] & MASK[size]
    return v if size == 8 and v[0] in ('rsp', 'a', 'heap', 'box', 'hin', 'slot') else None


def fl_read(fc, ins, st, name, size):
    """Fact for reading general register `name` at `size` bytes; refuses to cut a pointer."""
    full = fl_regval(st, name)
    v = None if name in HIGH8 else fl_sized(full, size)
    if v is None and pointerish(full):
        fl_opaque(fc, st, ins, full)
    return v


def fl_reg(st, name, size, v):
    full = canon(name)
    if name in HIGH8 or size == 2:
        st.pop(full, None)
        return
    if size == 1:
        b = fl_byte(v)
        v = None if b is None else (('lo8', b[1]) if b[0] == 'imm' else b)
    elif size == 4:
        v = ('imm', v[1] & MASK[4]) if v and v[0] == 'imm' else (v if v and v[0] in ('lo8', 'ne') else None)
    if v is None:
        st.pop(full, None)
    else:
        st[full] = v


def fl_addr(ins, op, st):
    """Where a memory operand points: ('rsp', d) or (('a', reg), d) inside the frame or an argument
    block, ('any', base) for an indexed operand into one, ('obj', heap object), ('rip', address or None)
    for static or thread-local memory, None for a base of unknown value."""
    mem = op.mem
    if mem.segment != 0:
        return 'rip', None
    if mem.base == x86.X86_REG_RIP:
        return 'rip', ins.address + ins.size + mem.disp
    base = None
    if mem.base == x86.X86_REG_RSP:
        base = ('rsp', fl_sp(st))
    elif mem.base:
        base = st.get(canon(ins.reg_name(mem.base)))
    if mem.index:
        index = st.get(canon(ins.reg_name(mem.index)))
        ptrs = [v for v in (base, index) if pointerish(v)]
        if len(ptrs) > 1:
            raise Lossy(f'two pointers in one address at {ins.address:#x}')
        if not ptrs:
            return ('rip', None) if (not mem.base or (base and base[0] in ('imm', 'slot'))) else None
        p = fl_ptr(ptrs[0])
        return ('any', p[0]) if p else ('obj', fl_obj(ptrs[0]))
    if not mem.base:
        return 'rip', mem.disp
    p = fl_ptr(base)
    if p:
        return p[0], p[1] + mem.disp
    if fl_obj(base):
        return 'obj', fl_obj(base)
    return ('rip', None) if base and base[0] in ('imm', 'slot') else None


def fl_load(fc, st, ins, where, size, whole=True):
    """Value at `where` (a tracked cell). Records reads through argument pointers and of stack
    arguments. whole: a pointer cell must be read exactly; otherwise it must lie inside the read."""
    if where is None or where[0] in ('rip', 'obj'):
        return None
    if where[0] == 'any':
        fc.touch(where[1], 0, None, 'reads')
        if where[1] == 'rsp':
            fc.stack_reads.add((8, None))
        if where[1] in TRACKED:
            for _k, v in fl_cells(st, where[1], -FAR, FAR):
                fl_opaque(fc, st, ins, v)
        return None
    base, off = where
    fc.touch(base, off, off + size, 'reads')
    if base == 'rsp' and off + size > 8:
        fc.stack_reads.add((max(off, 8), off + size))
    if base not in TRACKED:
        return None
    for k, v in fl_cells(st, base, off, off + size):
        inside = off <= k[2] and k[2] + k[3] <= off + size
        if pointerish(v) and not (inside and (not whole or (k[2], k[3]) == (off, size))):
            fl_opaque(fc, st, ins, v)
    return fl_get(st, base, off, size)


def fl_store(fc, st, ins, where, size, value):
    if where is None:
        fc.ctx.unknown_stores.add(ins.address)
        fc.escape(st, value)
        return
    if where[0] == 'rip':
        fc.escape(st, value)
        return
    if where[0] == 'obj':
        if BOX_RULES['store']:
            fl_spoil(st, where[1])
        fc.escape(st, value)
        return
    if where[0] == 'any':
        fc.touch(where[1], 0, None)
        if where[1] in TRACKED:
            fl_kill(st, where[1], -FAR, FAR)
        fc.escape(st, value)
        return
    base, off = where
    fc.touch(base, off, off + size)
    if base == 'rsp' and off + size > 0:
        lossy(fc, ins, 'store at or above the return address')
    if base not in TRACKED:
        fc.escape(st, value)
        return
    fl_kill(st, base, off, off + size)
    if value is not None:
        st[('c', base, off, size)] = value


def fl_stack(fc, ins, st):
    """An instruction that writes rsp (other than call and ret)."""
    m, ops = ins.mnemonic, ins.operands
    sp = fl_sp(st)
    reg0 = canon(ins.reg_name(ops[0].reg)) if ops and ops[0].type == x86.X86_OP_REG else None
    if m == 'push' and len(ops) == 1:
        op = ops[0]
        if op.type == x86.X86_OP_REG:
            v = fl_read(fc, ins, st, ins.reg_name(op.reg), 8)
        elif op.type == x86.X86_OP_IMM:
            v = ('imm', op.imm & MASK[8])
        else:
            v = fl_load(fc, st, ins, fl_addr(ins, op, st), 8)
        st['sp'] = ('d', sp - 8)
        fl_store(fc, st, ins, ('rsp', sp - 8), 8, v)
        return
    if m == 'pop' and reg0:
        v = fl_load(fc, st, ins, ('rsp', sp), 8)
        fl_kill(st, 'rsp', -FAR, sp + 8)
        st['sp'] = ('d', sp + 8)
        fl_reg(st, ins.reg_name(ops[0].reg), 8, v)
        return
    if m in ('add', 'sub') and reg0 == 'rsp' and ops[1].type == x86.X86_OP_IMM:
        new = sp + (ops[1].imm if m == 'add' else -ops[1].imm)
    elif m == 'mov' and reg0 == 'rsp' and ops[1].type == x86.X86_OP_REG and \
            (fl_regval(st, ins.reg_name(ops[1].reg)) or ('',))[0] == 'rsp':
        new = fl_regval(st, ins.reg_name(ops[1].reg))[1]
    elif m == 'lea' and reg0 == 'rsp' and (fl_addr(ins, ops[1], st) or ('',))[0] == 'rsp':
        new = fl_addr(ins, ops[1], st)[1]
    elif m == 'leave' and (st.get('rbp') or ('',))[0] == 'rsp':
        new = st['rbp'][1]
        v = fl_load(fc, st, ins, ('rsp', new), 8)
        fl_reg(st, 'rbp', 8, v)
        new += 8
    else:
        lossy(fc, ins, 'stack pointer update')
    if new > sp:
        fl_kill(st, 'rsp', -FAR, new)              # released stack
    st['sp'] = ('d', new)


def fl_xmm(fc, ins, st):
    """16-byte moves; True when handled."""
    m, ops = ins.mnemonic, ins.operands
    if len(ops) != 2:
        return False
    dst, src = ops
    if m in XMM_ZERO and dst.type == src.type == x86.X86_OP_REG and dst.reg == src.reg:
        st[ins.reg_name(dst.reg)] = ('x16', ((0, 8, ('imm', 0)), (8, 8, ('imm', 0))))
        return True
    if m not in XMM_MOVES:
        return False
    if dst.type == x86.X86_OP_REG and src.type == x86.X86_OP_MEM:
        where = fl_addr(ins, src, st)
        name = ins.reg_name(dst.reg)
        fl_load(fc, st, ins, where, 16, whole=False)
        if where and where[0] in TRACKED:
            base, off = where
            st[name] = ('x16', tuple(sorted((k[2] - off, k[3], v) for k, v in fl_cells(st, base, off, off + 16))))
        else:
            st.pop(name, None)
        return True
    if dst.type == x86.X86_OP_MEM and src.type == x86.X86_OP_REG:
        v = st.get(ins.reg_name(src.reg))
        where = fl_addr(ins, dst, st)
        if where and where[0] in TRACKED:
            fl_store(fc, st, ins, where, 16, None)
            for rel, size, val in (v[1] if v and v[0] == 'x16' else ()):
                st[('c', where[0], where[1] + rel, size)] = val
        else:
            fl_store(fc, st, ins, where, 16, None)
            fc.escape(st, v)
        return True
    if dst.type == src.type == x86.X86_OP_REG:
        v = st.get(ins.reg_name(src.reg))
        if v is None:
            st.pop(ins.reg_name(dst.reg), None)
        else:
            st[ins.reg_name(dst.reg)] = v
        return True
    return False


def fl_moves(fc, ins, st):
    """mov, movabs, movzx, lea, xor, add, sub with two operands; True when handled."""
    m, ops = ins.mnemonic, ins.operands
    if len(ops) != 2 or m not in ('mov', 'movabs', 'movzx', 'lea', 'xor', 'add', 'sub'):
        return False
    dst, src = ops
    if dst.type == x86.X86_OP_MEM:
        if m != 'mov':
            return False
        size = dst.size
        if src.type == x86.X86_OP_IMM:
            v = ('imm', src.imm & MASK[size])
        else:
            v = fl_read(fc, ins, st, ins.reg_name(src.reg), size)
        fl_store(fc, st, ins, fl_addr(ins, dst, st), size, v)
        return True
    if dst.type != x86.X86_OP_REG or ins.reg_name(dst.reg).startswith('xmm'):
        return False
    name, size = ins.reg_name(dst.reg), dst.size
    v = None
    if m in ('mov', 'movabs'):
        if src.type == x86.X86_OP_IMM:
            v = ('imm', src.imm & MASK[size])
        elif src.type == x86.X86_OP_REG:
            v = fl_read(fc, ins, st, ins.reg_name(src.reg), src.size)
        else:
            where = fl_addr(ins, src, st)
            if where and where[0] == 'rip':
                v = ('slot', where[1]) if size == 8 and where[1] is not None else None
            else:
                v = fl_load(fc, st, ins, where, size)
    elif m == 'movzx':
        if src.type == x86.X86_OP_REG:
            w = fl_read(fc, ins, st, ins.reg_name(src.reg), src.size)
        else:
            w = fl_load(fc, st, ins, fl_addr(ins, src, st), src.size)
        v = w if w and (w[0] == 'imm' or (w[0] == 'ne' and src.size == 1)) else None
        size = 8                                   # zero-extended: the whole register is known
    elif m == 'lea':
        where = fl_addr(ins, src, st)
        base = st.get(canon(ins.reg_name(src.mem.base))) if src.mem.base not in (0, x86.X86_REG_RIP,
                                                                                 x86.X86_REG_RSP) else None
        if size != 8 or (where and where[0] == 'any'):
            # part of an address, or an indexed address: the pointers in it are not followed
            for r in (src.mem.base, src.mem.index):
                if r and r != x86.X86_REG_RIP:
                    fl_opaque(fc, st, ins, fl_regval(st, ins.reg_name(r)))
        elif where is None:
            v = None
        elif where[0] == 'rip':
            v = ('imm', where[1]) if where[1] is not None else None
        elif where[0] == 'rsp':
            if where[1] >= 0:
                lossy(fc, ins, 'address at or above the return address taken')
            v = ('rsp', where[1])
        elif where[0] == 'obj':
            v = base if src.mem.disp == 0 and base == where[1] else ('hin', where[1])
        else:
            v = ('a', where[0][1], where[1])
    elif m == 'xor' and src.type == x86.X86_OP_REG and src.reg == dst.reg and size in (4, 8):
        v = ('imm', 0)
    elif m in ('add', 'sub') and src.type == x86.X86_OP_IMM and size == 8:
        w, k = fl_regval(st, name), src.imm if m == 'add' else -src.imm
        if w and w[0] == 'rsp':
            v = ('rsp', w[1] + k)
        elif w and w[0] == 'a':
            v = ('a', w[1], w[2] + k)
        elif w and w[0] == 'imm':
            v = ('imm', (w[1] + k) & MASK[8])
        elif fl_obj(w):
            v = w if k == 0 else ('hin', fl_obj(w))
    else:
        return False                               # xor/add/sub of two values: generic
    fl_reg(st, name, size, v)
    return True


def fl_step(fc, ins, st):
    """States after `ins` (several when a summarised call has several exits)."""
    m, ops = ins.mnemonic, ins.operands
    read_regs, write_regs = ins.regs_access()
    if any(ins.reg_name(r).startswith(('ymm', 'zmm')) for r in list(read_regs) + list(write_regs)):
        lossy(fc, ins, 'AVX register')
    if m == 'call':
        return fl_call(fc, ins, st)
    if m == 'ret' or m in NO_EFFECT or m.startswith('j'):
        return [st]
    if m in ('cmp', 'test'):
        for op in ops:
            if op.type == x86.X86_OP_MEM:
                where = fl_addr(ins, op, st)
                if where and where[0] not in ('rip', 'obj', 'any'):
                    fc.touch(where[0], where[1], where[1] + max(op.size, 1), 'reads')
                    if where[0] == 'rsp' and where[1] + op.size > 8:
                        fc.stack_reads.add((max(where[1], 8), where[1] + op.size))
                elif where and where[0] == 'any':
                    fc.touch(where[1], 0, None, 'reads')
        return [st]
    written = {canon(ins.reg_name(r)) for r in write_regs}
    if 'rsp' in written:
        fl_stack(fc, ins, st)
        return [st]
    if fl_xmm(fc, ins, st) or fl_moves(fc, ins, st):
        return [st]
    if ins.prefix[0] in (0xF2, 0xF3) and m.startswith(('movs', 'stos', 'cmps', 'scas', 'lods', 'rep')):
        lossy(fc, ins, 'string instruction')
    if m.startswith('cmov') and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[0].size == 8:
        # a select: one state keeps the destination, the other takes the source
        dst, src = ops
        kept = dict(st)
        if src.type == x86.X86_OP_REG:
            v = fl_read(fc, ins, st, ins.reg_name(src.reg), 8)
        else:
            v = fl_load(fc, st, ins, fl_addr(ins, src, st), 8)
        fl_reg(st, ins.reg_name(dst.reg), 8, v)
        return [kept, st]
    # not modelled: a pointer used here is not followed
    explicit = [op.reg for op in ops if op.type == x86.X86_OP_REG and op.access & capstone.CS_AC_READ]
    for r in explicit + list(ins.regs_read):
        name = ins.reg_name(r)
        if canon(name) not in ('rflags', 'rip', 'rsp'):
            fl_opaque(fc, st, ins, st.get(name) if name.startswith('xmm') else fl_regval(st, name))
    for op in ops:
        if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_READ:
            fl_opaque(fc, st, ins, fl_load(fc, st, ins, fl_addr(ins, op, st), max(op.size, 1)))
    stores = [(fl_addr(ins, op, st), max(op.size, 1)) for op in ops
              if op.type == x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE]
    for name in written:
        st.pop(name, None)
    for where, size in stores:
        fl_store(fc, st, ins, where, size, None)
    return [st]


def fl_translate(v, args):
    """A callee's exit value in the caller's terms (None when it cannot be expressed)."""
    if v is None or v[0] in ('rsp', 'x16'):
        return None
    if v[0] == 'a':
        base = args.get(v[1])
        p = fl_ptr(base)
        if p:
            return ('rsp', p[1] + v[2]) if p[0] == 'rsp' else ('a', p[0][1], p[1] + v[2])
        o = fl_obj(base)
        if o:
            return base if v[2] == 0 else ('hin', o)
        if base and base[0] == 'imm':
            return 'imm', (base[1] + v[2]) & MASK[8]
        return base if base and base[0] == 'slot' and v[2] == 0 else None
    return v


def fl_ranges(summary, kind, r):
    """Byte ranges a summarised callee may `kind` (reads/writes) through argument r; None = unbounded."""
    return None if summary is None else summary[kind].get(r)


def fl_regions(summary, kind, r, p):
    """(base, lo, hi) regions a callee may `kind` through argument r, which holds pointer p."""
    ranges = fl_ranges(summary, kind, r)
    if ranges is None:
        return [(p[0], p[1], None)]
    return [(p[0], p[1] + lo, p[1] + hi) for lo, hi in ranges]


def fl_window(base, lo, hi):
    """End of a region; an unbounded window from a frame address ends at the return address."""
    if hi is not None:
        return hi
    return min(lo + CALLEE_WINDOW, 0) if base == 'rsp' and lo < 0 else lo + CALLEE_WINDOW


def fl_reach(fc, st, regions):
    """A callee may read `regions` [(base, lo, hi | None)]: it may then read, write and keep every pointer
    stored in a tracked cell there (transitively), and write every heap object found there. Returns the
    exposed pointers."""
    seen, todo, exposed = set(), list(regions), []
    while todo:
        base, lo, hi = todo.pop()
        fc.touch(base, lo, hi, 'reads')
        hi = fl_window(base, lo, hi)
        if (base, lo, hi) in seen:
            continue
        seen.add((base, lo, hi))
        if base == 'rsp' and hi > 8:
            fc.stack_reads.add((max(lo, 8), hi))
        if base not in TRACKED:
            continue
        for _k, v in fl_cells(st, base, lo, hi):
            for w in ([c[2] for c in v[1]] if v[0] == 'x16' else [v]):
                p, o = fl_ptr(w), fl_obj(w)
                if p:
                    exposed.append(p)
                    fc.escape(st, w)
                    todo.append((p[0], p[1], None))
                elif o and BOX_RULES['reach']:
                    fl_spoil(st, o)
                    if o[0] == 'heap':
                        fc.escape(st, o)
    return exposed


def stack_args(view, fn):
    """Byte ranges above the return address (entry-rsp offsets >= 8, its stack arguments) that `fn`
    reads, following push/pop/rsp/rbp updates over its CFG. None when they cannot be bounded."""
    if fn is None:
        return None
    cache = view.__dict__.setdefault('stack_args', {})
    if fn not in cache:
        try:
            s, _e = view.fde(fn)
            cache[fn] = stack_args_scan(view, fn) if s == fn else None
        except Fail:
            cache[fn] = None
    return cache[fn]


def stack_args_scan(view, fn):
    """Per instruction and stack depth, the registers that hold entry-rsp offsets (a copy of rsp or rbp, a
    stack-probe bound) are kept as the intersection over paths. A je/jne after `cmp` of two such registers
    is decided, so a stack-probe loop ends at its bound. More than 64 depths at one instruction, an
    indexed frame operand, a frame address at or above the return address, or an rsp update that is not
    followed give None."""
    succ, unresolved = cfg(view, fn)
    if unresolved:
        return None
    _s, _e, rows, index = view.insns(fn)
    preds = preds_cached(view, fn)
    seen, work, reads = {fn: {0: {}}}, [(fn, 0)], set()
    while work:
        a, sp = work.pop()
        held = dict(seen[a][sp], rsp=sp)
        ins = rows[index[a]]
        m, ops = ins.mnemonic, ins.operands

        def name(op):
            return canon(ins.reg_name(op.reg)) if op.type == x86.X86_OP_REG else None

        def frame_off(mem):
            base = canon(ins.reg_name(mem.base)) if mem.base else None
            if mem.index:
                return 'bad' if base in held or canon(ins.reg_name(mem.index)) in held else None
            return held[base] + mem.disp if base in held else None
        for op in ops:
            if op.type != x86.X86_OP_MEM:
                continue
            off = frame_off(op.mem)
            if off == 'bad':
                return None
            if off is None:
                continue
            if m == 'lea':
                if off >= 0:
                    return None
            elif off + max(op.size, 1) > 8:
                reads.add((max(off, 8), off + max(op.size, 1)))
        written = {canon(ins.reg_name(r)) for r in ins.regs_access()[1]}
        reg0 = name(ops[0]) if ops else None
        nsp, nheld = sp, {r: o for r, o in held.items() if r != 'rsp'}
        if m == 'call':
            for r in CALLER_SAVED:
                nheld.pop(r, None)
        elif m == 'ret' or m.startswith('j'):
            pass
        elif m == 'push':
            nsp = sp - 8
        elif m == 'pop':
            nsp = sp + 8
            nheld.pop(reg0, None)
        elif m == 'leave':
            if 'rbp' not in held:
                return None
            nsp = held['rbp'] + 8
            nheld.pop('rbp', None)
        elif 'rsp' in written:
            if m in ('add', 'sub') and reg0 == 'rsp' and ops[1].type == x86.X86_OP_IMM:
                nsp = sp + (ops[1].imm if m == 'add' else -ops[1].imm)
            elif m == 'mov' and reg0 == 'rsp' and name(ops[1]) in held:
                nsp = held[name(ops[1])]
            elif m == 'lea' and reg0 == 'rsp' and frame_off(ops[1].mem) not in (None, 'bad'):
                nsp = frame_off(ops[1].mem)
            else:
                return None
        else:
            for r in written:
                nheld.pop(r, None)
            if reg0 and ops[0].size == 8 and len(ops) == 2:
                if m == 'mov' and name(ops[1]) in held:
                    nheld[reg0] = held[name(ops[1])]
                elif m == 'lea' and frame_off(ops[1].mem) not in (None, 'bad'):
                    nheld[reg0] = frame_off(ops[1].mem)
                elif m in ('add', 'sub') and reg0 in held and ops[1].type == x86.X86_OP_IMM:
                    nheld[reg0] = held[reg0] + (ops[1].imm if m == 'add' else -ops[1].imm)
        targets = succ[a]
        if m in ('je', 'jne') and len(targets) == 2:
            j = flag_setter(rows, index[a], preds)
            flag = rows[j] if j is not None else None
            if flag is not None and flag.mnemonic == 'cmp' and len(flag.operands) == 2 and \
                    all(o.type == x86.X86_OP_REG and o.size == 8 for o in flag.operands):
                x, y = (canon(flag.reg_name(o.reg)) for o in flag.operands)
                if x in held and y in held:
                    taken = int(ins.op_str, 16)
                    eq = held[x] == held[y]
                    targets = [taken if (m == 'je') == eq else next(t for t in targets if t != taken)]
        for t in targets:
            depths = seen.setdefault(t, {})
            if nsp not in depths:
                if len(depths) >= 64:
                    return None
                depths[nsp] = dict(nheld)
                work.append((t, nsp))
            else:
                merged = {r: o for r, o in depths[nsp].items() if nheld.get(r) == o}
                if merged != depths[nsp]:
                    depths[nsp] = merged
                    work.append((t, nsp))
    return tuple(sorted(reads))


def fl_call(fc, ins, st):
    """A call, or a jmp that leaves the function (tail call)."""
    ctx, view = fc.ctx, fc.ctx.view
    op = ins.operands[0]
    slot = target = None
    if op.type == x86.X86_OP_IMM:
        target = op.imm
    elif op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
        slot = ins.address + ins.size + op.mem.disp
        target = view.rel.get(slot)
    elif op.type == x86.X86_OP_REG:
        v = st.get(canon(ins.reg_name(op.reg)))
        if v and v[0] == 'slot':
            slot, target = v[1], view.rel.get(v[1])
    elif op.type == x86.X86_OP_MEM:
        fl_load(fc, st, ins, fl_addr(ins, op, st), 8)
    sp = fl_sp(st)
    tail = ins.mnemonic == 'jmp'
    shift = sp if tail else sp - 8                 # callee entry rsp, in this frame's terms
    args = {r: st.get(r) for r in ARG_REGS}
    fl_kill(st, 'rsp', -FAR, sp)                   # the callee's frame
    for r in CALLER_SAVED:
        st.pop(r, None)
    if slot == MEMCPY_SLOT:
        dst, src, n = args['rdi'], args['rsi'], args['rdx']
        size = n[1] if n and n[0] == 'imm' else None
        d, s0 = fl_ptr(dst), fl_ptr(src)
        moved = []
        if s0:
            fc.touch(s0[0], s0[1], None if size is None else s0[1] + size, 'reads')
            hi = s0[1] + size if size is not None else fl_window(s0[0], s0[1], None)
            if s0[0] == 'rsp' and hi > 8:
                fc.stack_reads.add((max(s0[1], 8), hi))
            for k, v in (fl_cells(st, s0[0], s0[1], hi) if s0[0] in TRACKED else ()):
                inside = s0[1] <= k[2] and k[2] + k[3] <= hi
                if size is not None and inside:
                    moved.append((k[2] - s0[1], k[3], v))
                elif pointerish(v):
                    if size is not None:
                        fl_opaque(fc, st, ins, v)
                    else:
                        fc.escape(st, v)
        obj = fl_obj(dst)
        if dst and dst[0] == 'heap':
            st.pop(('filled', dst[1]), None)
            if s0 and size is not None:
                st[('filled', dst[1])] = ('sink', ins.address)
            for _r, _z, v in moved:
                fc.escape(st, v)
        elif obj:
            fl_spoil(st, obj)
            for _r, _z, v in moved:
                fc.escape(st, v)
        elif d:
            fc.touch(d[0], d[1], None if size is None else d[1] + size)
            hi = d[1] + size if size is not None else fl_window(d[0], d[1], None)
            if d[0] == 'rsp' and hi > 0:
                lossy(fc, ins, 'memcpy at or above the return address')
            if d[0] in TRACKED:
                fl_kill(st, d[0], d[1], hi)
                for rel, sz, v in moved:
                    st[('c', d[0], d[1] + rel, sz)] = v
            else:
                for _r, _z, v in moved:
                    fc.escape(st, v)
        else:
            ctx.unknown_stores.add(ins.address)
            for _r, _z, v in moved:
                fc.escape(st, v)
        if dst is not None:
            st['rax'] = dst
        return [st]
    if target == ALLOC:
        fl_forget(st, ('heap', ins.address))       # earlier object from this site: references dropped
        st['rax'] = ('heap', ins.address)
        return [st]
    summary = fl_summary(ctx, target) if target is not None else None
    if summary is None and any(args[r] is None for r in ARG_REGS):
        ctx.unknown_calls.add(ins.address)
    # stack arguments
    stack = summary['stack'] if summary is not None else stack_args(view, target)
    if stack is None:
        stack = UNKNOWN_STACK_ARGS
    regions, writes = [], []
    for lo, hi in stack:
        hi = FAR if hi is None else hi
        regions.append(('rsp', shift + lo, shift + hi))
        if summary is None:
            writes.append(('rsp', shift + lo, min(shift + hi, 0) if shift + lo < 0 else shift + hi))
    if stack:
        ctx.stack_arg_calls.add(ins.address)
    # what the callee can reach: its ranges through each pointer argument, every escaped value and,
    # transitively, pointers stored in what it can read
    for r in ARG_REGS:
        v = args[r]
        p, o = fl_ptr(v), fl_obj(v)
        if p:
            regions += fl_regions(summary, 'reads', r, p)
            writes += fl_regions(summary, 'writes', r, p)
            if summary is None or r in summary['escapes']:
                fc.escape(st, v)
        elif o:
            if (summary is None or fl_ranges(summary, 'writes', r) != () or r in summary['escapes']) and \
                    BOX_RULES['argument']:
                fl_spoil(st, o)
            if summary is None or r in summary['escapes']:
                fc.escape(st, v)
    for k in [k for k in st if type(k) is tuple and k[0] == 'esc']:
        v = k[1]
        if fl_obj(v):
            if BOX_RULES['escape']:
                fl_spoil(st, fl_obj(v))
        else:
            p = fl_ptr(v)
            regions.append((p[0], p[1], None))
            writes.append((p[0], p[1], None))
    for p in fl_reach(fc, st, regions):
        writes.append((p[0], p[1], None))
    for base, lo, hi in writes:
        fc.touch(base, lo, hi)
        fl_kill(st, base, lo, fl_window(base, lo, hi))
    if summary is None:
        return [st]
    rdi = fl_ptr(args['rdi'])
    outs = []
    for cells, rax, escaped in summary['exits']:
        s2 = dict(st)
        new = []
        if rdi and rdi[0] in TRACKED:
            for (off, size), v in cells:
                v2 = fl_translate(v, args)
                if v2 is not None:
                    new.append((('c', rdi[0], rdi[1] + off, size), v2, v))
        rax2 = fl_translate(rax, args)
        for _k, v2, v in new + [(None, rax2, rax)]:
            if v2 is not None and v[0] in ('heap', 'box', 'hin'):
                fl_forget(s2, fl_obj(v2))          # a new object from the callee
        for k, v2, _v in new:
            s2[k] = v2
        if rax2 is not None:
            s2['rax'] = rax2
        for o in escaped:
            fc.escape(s2, o)
        outs.append(s2)
    return outs


def fl_operand(ins, op, st):
    if op.type == x86.X86_OP_IMM:
        return ('imm', op.imm & MASK[op.size]), None
    if op.type == x86.X86_OP_REG:
        name = ins.reg_name(op.reg)
        return (None, None) if name in HIGH8 else (fl_sized(fl_regval(st, name), op.size), ('reg', name, op.size))
    where = fl_addr(ins, op, st)
    if where is None or where[0] not in TRACKED:
        return None, None
    return fl_get(st, where[0], where[1], op.size), ('cell', where[0], where[1], op.size)


def fl_compare(flag, st):
    """True when the cmp operands are equal (test: the value is zero), False when not, None if unknown."""
    a_op, b_op = flag.operands
    va, _ = fl_operand(flag, a_op, st)
    nonzero = va is not None and va[0] in ('rsp', 'box') and a_op.size == 8
    if flag.mnemonic == 'test':
        if not (a_op.type == b_op.type == x86.X86_OP_REG and a_op.reg == b_op.reg):
            return None
        return (va[1] == 0) if va and va[0] == 'imm' else (False if nonzero else None)
    vb, _ = fl_operand(flag, b_op, st)
    if va and vb and va[0] == vb[0] == 'imm':
        return va[1] == vb[1]
    if va and vb and va[0] == vb[0] == 'rsp' and a_op.size == 8:
        return va[1] == vb[1]                      # two frame addresses (a stack-probe bound)
    if va and vb and va[0] == vb[0] == 'a' and va[1] == vb[1] and a_op.size == 8:
        return va[2] == vb[2]
    if va and vb and vb[0] == 'imm' and va[0] == 'ne' and a_op.size == 1 and va[1] == vb[1]:
        return False
    return False if nonzero and vb == ('imm', 0) else None


def fl_refine(fc, a, flag, st, edge_eq):
    a_op, b_op = flag.operands
    va, loc = fl_operand(flag, a_op, st)
    vb = fl_operand(flag, b_op, st)[0] if flag.mnemonic == 'cmp' else ('imm', 0)
    if flag.mnemonic == 'test' and not (b_op.type == a_op.type == x86.X86_OP_REG and a_op.reg == b_op.reg):
        loc = None
    new = None
    if loc and vb and vb[0] == 'imm' and not (va and va[0] == 'imm'):
        if loc[-1] == 1:
            if edge_eq:
                new = ('imm', vb[1])
            elif va is None or vb[1] == 9:
                new = ('ne', vb[1])
        elif edge_eq and (loc[0] == 'cell' or loc[2] == 8):
            new = ('imm', vb[1])
    if new is not None:
        if loc[0] == 'reg':
            fl_reg(st, loc[1], loc[2], new)
        elif not any(pointerish(v) for _k, v in fl_cells(st, loc[1], loc[2], loc[2] + loc[3])):
            fl_kill(st, loc[1], loc[2], loc[2] + loc[3])
            st[('c', loc[1], loc[2], loc[3])] = new
    if fc.ctx.a1 and edge_eq and a in fc.a1_sites:
        cmp = fc.a1_sites[a]
        where = fl_addr(cmp, cmp.operands[0], st)
        if where and where[0] == 'rsp' and not fl_cells(st, 'rsp', where[1] + 8, where[1] + 9):
            st[('c', 'rsp', where[1] + 8, 1)] = ('ne', 9)
            fc.ctx.a1_edges.add(a)


def fl_edges(fc, a, ins, st):
    succ = cfg(fc.ctx.view, fc.fn)[0][a]
    if a not in fc.setter or len(succ) != 2:
        return [(b, st) for b in succ]
    flag, taken = fc.setter[a], int(ins.op_str, 16)
    fall = succ[0] if succ[1] == taken else succ[1]
    eq = fl_compare(flag, st)
    out = []
    for edge_eq in (True, False):
        if eq is not None and eq != edge_eq or (edge_eq and a in fc.ctx.not9):
            continue
        st2 = dict(st)
        fl_refine(fc, a, flag, st2, edge_eq)
        out.append((taken if (ins.mnemonic == 'je') == edge_eq else fall, st2))
    return out


def fl_key(S):
    """Facts that a join must never mix: stack depth, argument-block cells, filled boxes, heap values."""
    return frozenset((k, v) for k, v in S if k == 'sp' or (type(k) is tuple and (
        k[0] == 'filled' or (k[0] == 'c' and k[1] != 'rsp'))) or v[0] in ('heap', 'box', 'hin'))


def fl_join(values, byte):
    if all(v == values[0] for v in values):
        return values[0]

    def may_be_9(v):
        b = fl_byte(v)
        if b is None:
            return BOX_RULES['join_byte']
        return b == ('imm', 9) or (b[0] == 'ne' and b[1] != 9)
    if byte and not any(may_be_9(v) for v in values):
        return 'ne', 9                              # every joined byte is known to differ from 9
    return None


def fl_meet(states):
    """Join states that agree on their provenance facts; other facts survive when all agree (or all differ
    from 9, for bytes); escapes are united."""
    groups = {}
    for S in states:
        groups.setdefault(fl_key(S), []).append(dict(S))
    out = set()
    for group in groups.values():
        keys = set.intersection(*(set(d) for d in group))
        joined = {k: ('esc',) for d in group for k in d if type(k) is tuple and k[0] == 'esc'}
        for k in keys:
            byte = (type(k) is str and k != 'sp') or (k[0] == 'c' and k[3] == 1)
            v = fl_join([d[k] for d in group], byte)
            if v is not None:
                joined[k] = v
        out.add(frozenset(joined.items()))
    return out


def fl_run(ctx, fn, init, trace=None):
    """Exit states (at `ret` and tail calls) of `fn` from `init`, and its FnFlow (footprints, escapes)."""
    view = ctx.view
    succ, unresolved = cfg(view, fn)
    need(not unresolved, f'{fn:#x}: unresolved indirect jumps {unresolved}')
    s, e, rows, index = view.insns(fn)
    preds = preds_cached(view, fn)
    fc = FnFlow(ctx, fn)
    ctx.stack.append(fn)
    try:
        entry = frozenset(dict(init, sp=('d', 0)).items())
        state_in, produced, exits, joined = {fn: {entry}}, {}, set(), set()
        work, steps = [fn], 0
        while work:
            steps += 1
            need(steps < FLOW_STEPS, f'{fn:#x}: value flow did not converge')
            a = work.pop()
            ins = rows[index[a]]
            out = set(produced.get(a, ()))
            tail = ins.mnemonic == 'jmp' and not succ[a]
            for S in state_in[a]:
                for st in fl_step(fc, ins, dict(S)):
                    if ins.mnemonic == 'ret':
                        exits.add(frozenset(st.items()))
                    elif tail:
                        exits.update(frozenset(x.items()) for x in fl_call(fc, ins, st))
                    else:
                        out.update((b, frozenset(x.items())) for b, x in fl_edges(fc, a, ins, st))
            if out == produced.get(a, set()) and a in produced:
                continue
            produced[a] = out
            for b in sorted({b for b, _ in out}):         # a fixed order: joins do not depend on hashing
                incoming = {S for p in preds.get(b, []) for bb, S in produced.get(p, ()) if bb == b}
                if b == fn:
                    incoming.add(entry)
                if len(incoming) > FLOW_CAP or b in joined:
                    joined.add(b)
                    incoming = fl_meet(incoming)
                if state_in.get(b) != incoming:
                    state_in[b] = incoming
                    work.append(b)
        if trace is not None:
            trace.update(produced)
        return exits, fc, joined
    finally:
        ctx.stack.pop()


def fl_boxed(S):
    """Exit cells behind rdi, rax and the escaped heap objects, each filled allocation turned into
    ('box', memcpy address)."""
    st = dict(S)

    def boxed(v):
        if v and v[0] == 'heap' and ('filled', v[1]) in st:
            return 'box', st[('filled', v[1])][1]
        if v and v[0] == 'hin':
            return 'hin', boxed(v[1])
        return v
    cells = tuple(sorted(((k[2], k[3]), boxed(v)) for k, v in st.items()
                         if type(k) is tuple and k[0] == 'c' and k[1] == OUT))
    escaped = tuple(sorted({boxed(k[1]) for k in st if type(k) is tuple and k[0] == 'esc' and
                            k[1][0] in ('heap', 'box')}))
    return cells, boxed(st.get('rax')), escaped


def fl_summary(ctx, fn):
    if fn in ctx.summaries:
        return ctx.summaries[fn]
    if len(ctx.stack) > SUMMARY_DEPTH:
        return None                                 # not cached: a shallower call may summarise it
    ctx.summaries[fn] = None                        # recursion guard; failures stay unsummarised
    if fn == EXCHANGE_FN:
        return None
    try:
        s, _e = ctx.view.fde(fn)
        if s != fn or len(ctx.view.insns(fn)[2]) > SUMMARY_LIMIT:
            return None
        exits, fc, _j = fl_run(ctx, fn, {r: ('a', r, 0) for r in ARG_REGS})
    except Fail as exc:
        ctx.refused[fn] = str(exc)
        return None
    ctx.summaries[fn] = fl_make_summary(exits, fc)
    return ctx.summaries[fn]


def fl_make_summary(exits, fc):
    def ranges(table):
        return {r: (None if f is None else tuple(sorted(f))) for r, f in table.items()}
    escapes = set(fc.escapes)
    for S in exits:                                  # an argument pointer still marked escaped at an exit
        escapes |= {k[1][1] for k, _v in S if type(k) is tuple and k[0] == 'esc' and k[1][0] == 'a'}
    stack = tuple(sorted({(lo, hi) for lo, hi in fc.stack_reads}, key=lambda r: (r[0], r[1] or FAR)))
    return {'exits': frozenset(fl_boxed(S) for S in exits), 'writes': ranges(fc.writes),
            'reads': ranges(fc.reads), 'escapes': frozenset(escapes), 'stack': stack}


def exit_kind(S):
    """('ok', sink) when the exit returns tag 9 with a box filled by a BOX_SINKS copy, ('err', tag) for any
    tag known not to be 9, ('bad', reason) otherwise."""
    st = dict(S)
    tag, box = fl_get(st, OUT, 0, 1), fl_get(st, OUT, 8, 8)
    ne = tag == ('ne', 9) if BOX_RULES['exit_tag'] else bool(tag) and tag[0] == 'ne'
    if tag and (ne or (tag[0] == 'imm' and tag[1] != 9)):
        return 'err', 'not 9' if tag[0] == 'ne' else tag[1]
    if tag != ('imm', 9):
        return 'bad', f'tag {tag}'
    if box and box[0] == 'heap' and ('filled', box[1]) in st:
        box = ('box', st[('filled', box[1])][1])
    if box and box[0] == 'box' and box[1] in BOX_SINKS:
        return 'ok', box[1]
    return 'bad', f'tag 9 with +8 = {box}'


def kinds_of(exits):
    out = {}
    for S in exits:
        kind, what = exit_kind(S)
        out.setdefault(kind, set()).add(what if kind != 'ok' else hex(what))
    return {k: sorted(v, key=str) for k, v in sorted(out.items())}


def summary_tags(summary):
    """Byte 0 behind rdi at each exit of a summary ('-' when unknown); None for an unsummarised callee."""
    if summary is None:
        return None
    tags = set()
    for cells, _rax, _esc in summary['exits']:
        st = {('c', OUT, off, size): v for (off, size), v in cells}
        b = fl_byte(fl_get(st, OUT, 0, 1))
        tags.add('-' if b is None else (b[1] if b[0] == 'imm' else f'not {b[1]}'))
    return sorted(tags, key=str)


A1_BRANCHES = {0x4bad51f: 'cmp r13b, 9', 0x4bad873: 'cmp al, 9'}   # compare the copied Exchange error byte


def box_a1(view):
    """Where A1 matters: without it 0x4bacee0 has exits the check rejects; holding only the two branches
    that compare the copied Exchange error byte with 9 to their not-9 side removes all of them."""
    init = {r: ('a', r, 0) for r in ARG_REGS}
    setters = FnFlow(FlowCtx(view), 0x4bacee0).setter
    for a, text in A1_BRANCHES.items():
        need(a in setters and text_of(setters[a]) == text, f'{a:#x}: flags from {setters.get(a)}')
    without = kinds_of(fl_run(FlowCtx(view, a1=False), 0x4bacee0, init)[0])
    need('bad' in without, 'without A1 every exit passes: A1 is not needed')
    held = kinds_of(fl_run(FlowCtx(view, a1=False, not9=A1_BRANCHES), 0x4bacee0, init)[0])
    need('bad' not in held, f'without A1, with {sorted(hex(a) for a in A1_BRANCHES)} held to not 9: {held.get("bad")}')
    return {'exits_without_a1': without, 'exits_without_a1_error_byte_branches_not_9': held,
            'error_byte_branches': {hex(a): t for a, t in A1_BRANCHES.items()}}


def box_return(view):
    """Every exit of 0x4bacee0 that may return tag 9 (Ok) carries at +8 an allocation that one of the box
    copies 0x4bad0ca/0x4bada9e filled; 0x4d99190 returns exactly that box under tag 0x44."""
    rec = {}
    ctx = FlowCtx(view, a1=True)
    init = {r: ('a', r, 0) for r in ARG_REGS}
    exits, fc, joined = fl_run(ctx, 0x4bacee0, init)
    kinds = kinds_of(exits)
    need('bad' not in kinds, f'0x4bacee0 exit that may return tag 9 without a checked box: {kinds.get("bad")}')
    need(kinds.get('ok') == sorted(hex(a) for a in BOX_SINKS), f'0x4bacee0 Ok exits {kinds.get("ok")}')
    rec['abci_state_de_exits'] = kinds
    rec['a1_edges'] = sorted(hex(a) for a in ctx.a1_edges)
    rec['joined_instructions'] = len(joined)
    # the closure: 0x4bacee0 as summarised above, then 0x4d99190's own exits
    ctx.summaries[0x4bacee0] = fl_make_summary(exits, fc)
    cexits = fl_run(ctx, 0x4d99190, init)[0]
    closure = {}
    for S in cexits:
        st = dict(S)
        tag, box = fl_get(st, OUT, 0, 1), fl_get(st, OUT, 8, 8)
        need(tag in (('imm', 0x44), ('imm', 0x38)), f'0x4d99190 exit tag {tag}')
        if tag == ('imm', 0x44):
            need(box and box[0] == 'box' and box[1] in BOX_SINKS, f'0x4d99190 returns tag 0x44 with +8 = {box}')
            closure.setdefault('0x44', set()).add(hex(box[1]))
        else:
            closure.setdefault('0x38', set()).add('-')
    need(sorted(closure.get('0x44', ())) == sorted(hex(a) for a in BOX_SINKS), f'0x4d99190 boxes {closure}')
    rec['closure_exits'] = {k: sorted(v) for k, v in sorted(closure.items())}
    rec['summaries'] = {hex(f): summary_tags(s) for f, s in sorted(ctx.summaries.items()) if f != 0x4bacee0}
    rec['refused'] = {hex(f): why for f, why in sorted(ctx.refused.items())}
    rec['stack_argument_calls'] = sorted(hex(a) for a in ctx.stack_arg_calls)
    rec['no_alias_assumption_sites'] = {'stores_through_unknown_bases': len(ctx.unknown_stores),
                                        'unsummarised_calls_with_unknown_argument_registers': len(ctx.unknown_calls)}
    return rec


# ---------------------------------------------------------------- emulation

def run_decoder(img, entry, real, data, depth=0x400):
    r = P.Run(img, real)
    m = r.m
    m.memory.reset()
    m.memory.put_bytes(P.INP, data)
    for off, size, value in ((0x00, 8, P.INP), (0x08, 8, len(data)), (0x10, 8, P.INP), (0x18, 8, len(data)),
                             (0x20, 1, 1), (0x22, 2, depth), (0x24, 1, 0)):
        m.memory.write(P.DE + off, size, value)       # the reader as 0x4d99190 lays it out
    m.run(entry, {X.RDI: P.RES, X.RSI: P.DE})
    consumed = len(data) - m.memory.read(P.DE + 0x18, 8)
    tag, val = m.memory.read(P.RES, 1), m.memory.read(P.RES + 1, 1)
    note = '-'
    if tag == 7:
        some, length = m.memory.read(P.RES + 16, 1), m.memory.read(P.RES + 17, 1)
        need(some in (0, 1), 'utf8 option')
        note = f'utf8 valid_up_to {m.memory.read(P.RES + 8, 8)} error_len {length if some else "-"}'
    elif r.fmt:
        need(len(r.fmt) == 1 and tag == 6, f'formatter calls {r.fmt} tag {tag}')
        tmpl, first = r.fmt[0]
        note = P.template_text(img, tmpl)
        if note.startswith('unknown variant'):
            p, n = m.memory.read(first, 8), m.memory.read(first + 8, 8)
            note += ' | name ' + (m.memory.bytes_at(p, n).hex() or '-')
        else:
            note += ' | ' + P.unexpected_text(m, first)
    elif tag in (0, 1):
        note = P.io_text(img, m.memory.read(P.RES + 8, 8))
    elif tag == 2:
        disc = m.memory.read(P.RES + 1, 1)
        note = f'marker {disc:#04x}'
        if disc in P.FIX_RANGES:
            note += f' payload {m.memory.read(P.RES + 2, 1)}'
    elif tag == 4:
        note = f'length {m.memory.read(P.RES + 4, 4)}'
    elif tag != 9:
        note = 'raw ' + m.memory.bytes_at(P.RES, 16).hex()
    return dict(tag=tag, value=val if tag == 9 else None, consumed=consumed, note=note)


def emulate(img):
    for slot, target in P.SLOTS.items():
        need(img.relative()[slot] == target, f'slot {slot:#x}')
    real = REAL_P | set(P.SLOTS.values())
    lines = ['# decoder\tcase\tinput_hex\ttag\tvalue\tconsumed\tnote']
    for name, data in P.corpus():
        try:
            r = run_decoder(img, 0x478c610, real, data)
        except X.Halt as exc:
            lines.append(f'0x478c610\t{name}\t{data.hex() or "-"}\thalt\t-\t-\t{exc}')
            continue
        val = '-' if r['value'] is None else str(r['value'])
        lines.append(f'0x478c610\t{name}\t{data.hex() or "-"}\t{r["tag"]}\t{val}\t{r["consumed"]}\t{r["note"]}')
    text = '\n'.join(lines) + '\n'
    # row-for-row comparison with the 0x2f35c20 rows of the prior packet
    prior = [ln.split('\t', 1)[1] for ln in (PRIOR_DIR / 'vectors.tsv').read_text().splitlines()
             if ln.startswith('0x2f35c20\t')]
    mine = [ln.split('\t', 1)[1] for ln in text.splitlines() if ln.startswith('0x478c610\t')]
    diffs = [(a, b) for a, b in zip(prior, mine) if a != b]
    need(len(prior) == len(mine) == 128, f'row counts {len(prior)} {len(mine)}')
    # depth budget: the corpus runs with 1024 as in the prior packet; the closure starts at 0x20.
    # Probe four inputs at 0, 1 and 0x20 in both copies.
    probes = {}
    real_s = P.REAL_B | set(P.SLOTS.values())
    for name, data in (('fixstr Mainnet', b'\xa7Mainnet'), ('fixint 3', b'\x03'),
                       ('fixmap1 Mainnet:nil', b'\x81\xa7Mainnet\xc0'), ('fixarray1 [Mainnet]', b'\x91\xa7Mainnet')):
        for depth in (0, 1, 0x20):
            row = {}
            for entry, rset in ((0x478c610, real), (0x2f35c20, real_s)):
                try:
                    row[hex(entry)] = run_decoder(img, entry, rset, data, depth)
                except X.Halt as exc:
                    row[hex(entry)] = {'halt': str(exc)}
            probes[f'{name} depth {depth}'] = row
    # a probe agrees when both copies return the same result, or both stop at an unmodelled indirect call
    # (the halting addresses differ because the copies are compiled separately)
    differing = sorted(k for k, row in probes.items() if row['0x478c610'] != row['0x2f35c20'] and
                       not ('halt' in row['0x478c610'] and 'halt' in row['0x2f35c20']))
    return text, {'rows': len(mine), 'rows_differing_from_0x2f35c20': len(diffs), 'diffs': diffs[:5],
                  'depth_probes': probes, 'depth_probes_differing': differing}


# ---------------------------------------------------------------- mutation controls

def mutated(view, patches):
    blob = bytearray(view.blob)
    for va, raw in patches:
        off = view.img.offset(va)
        blob[off:off + len(raw)] = raw
    img = X.Image(bytes(blob))
    return View(img)


CONTROLS = [
    # the positional chn store goes to +0x2809 instead of +0x280a
    ('M1 positional chn store moved', [(0x49b113a, bytes.fromhex('4488b42409280000'))], 'chn from 0x49aee0a',
     'locus_taint'),
    # the Locus tail copy at 0x49da91f copies 0xb70 bytes (drops the chn byte)
    ('M2 Locus tail copy shortened', [(0x49da917, bytes.fromhex('ba700b0000'))], 'Locus chn does not reach',
     'exchange_taint'),
    # the box copy reads rsp+0xb0 instead of rsp+0xa8
    ('M3 box copy source shifted', [(0x4bada8e, bytes.fromhex('488db424b0000000'))], 'box copy 0x4bada9e',
     'abci_taint'),
    # field table entry 5 points at entry 6's arm
    ('M4 field table entry 5 retargeted', 'table5', 'field table entry 5', 'locus_rows'),
    # the closure maps tag 9 to 0x45
    ('M5 closure success tag', [(0x4d991e1, bytes.fromhex('b045'))], '0x4d991e1', 'closure_body'),
    # the end-of-map `chn` presence check compares against 5, so an absent chn (4) passes as a value
    ('M6 missing chn accepted', [(0x49ae783, bytes.fromhex('807c240f05'))], 'without a chn decode', 'locus_taint'),
    # kill side (review finding 2). The 7-byte `mov eax, dword ptr [rsp + 0xf8]` after the positional store
    # becomes `mov byte ptr [rsp + 0x280a], al`: a later store overwrites the chain byte
    ('K1 chn byte overwritten by a store', [(0x49b1142, bytes.fromhex('8884240a280000'))],
     'chn from 0x49aee0a does not reach', 'locus_taint'),
    # ... or `xor byte ptr [rsp + 0x280a], al`: a non-move instruction rewrites it in place
    ('K2 chn byte rewritten in place', [(0x49b1142, bytes.fromhex('3084240a280000'))],
     'chn from 0x49aee0a does not reach', 'locus_taint'),
    # the 15 bytes `movzx eax, word [r15 + 0x22]; cmp ax, -1; jne 0x49adaac` after the named-arm store become
    # `lea rdi, [rsp + 0x7f]; call 0x487d520; jmp 0x49adaac`: a callee given a frame pointer below the byte
    ('K3 callee clobbers the chn byte', 'k3', 'chn from 0x49ad0f7 does not reach', 'locus_taint'),
    # box provenance (review finding 1). The map arm's success exit reads its box from [rsp+0x40], not [rsp+0x38]
    ('M9 map-arm exit reads another slot', [(0x4badc95, bytes.fromhex('488b442440'))], 'without a checked box',
     'box_return'),
    # the seq arm stores r12 (a frame address) as the box instead of r15
    ('M10 seq-arm exit stores another register', [(0x4badaad, bytes.fromhex('4c89a42490000000'))],
     'without a checked box', 'box_return'),
    # visit_bytes 0x5453c10 returns Ok: `call 0x4892290` -> `mov byte ptr [rbx], 9; nop`
    ('M11 visit_bytes returns tag 9', [(0x5453c75, bytes.fromhex('c603096690'))], 'without a checked box',
     'box_return'),
    # the Exchange-from-u8 decoder 0x55fd890 returns Ok (head 0, not 2), so the bin arm boxes its value
    ('M12 bin-arm Exchange decode succeeds', [(0x55fd8fd, bytes.fromhex('48c70300000000'))], 'without a checked box',
     'box_return'),
    # after the seq-arm fill, `cmp ebp, 1; jne` (0x4badaa4, 9 bytes) is replaced so that the filled box
    # is written or escapes before 0x4badaad returns it: a summarised callee writes through it
    # (mov rdi, r15; call 0x4892290; nop), its pointer is stored in the reader object and a call follows
    # (mov [r14+0x40], r15; call 0x4892290), or a store writes into it (mov byte ptr [r15], 0; nop)
    ('M13 callee writes the filled box', [(0x4badaa4, bytes.fromhex('4c89ffe8e447ceff90'))], 'without a checked box',
     'box_return'),
    ('M14 filled box escapes before a call', [(0x4badaa4, bytes.fromhex('4d897e40e8e347ceff'))], 'without a checked box',
     'box_return'),
    ('M15 store into the filled box', [(0x4badaa4, bytes.fromhex('41c607000f1f440000'))], 'without a checked box',
     'box_return'),
    # round-3 review finding 2. The result block gets tag 9 and the filled box, then a summarised callee given
    # the block reads the box pointer at +8 and writes through it (see m16_patch)
    ('M16 callee writes through the box pointer it reads', 'm16', 'without a checked box', 'box_return'),
    # `cmp ebp, 1; jne 0x4badb65` -> `cmp al, 5; jne 0x4badb65; nop` and, at that error exit,
    # `mov byte ptr [rsp + 0x88], 4` -> `mov byte ptr [rsp + 0x88], al; nop`: the exit's tag is then known
    # only to differ from 5, so it may be 9 with no box at +8
    ('M17 error tag known only not 5', [(0x4badaa4, bytes.fromhex('3c050f85b900000090')),
                                        (0x4badb65, bytes.fromhex('8884248800000090'))], 'without a checked box',
     'box_return'),
]

# 0x61d4740 (FDE of 12 bytes): reads the qword at [rdi + 8] and stores esi through it
REACH_CALLEE = 0x61d4740
REACH_CALLEE_ROWS = ['endbr64', 'mov rax, qword ptr [rdi + 8]', 'mov dword ptr [rax + 8], esi', 'ret']


def m16_patch(view):
    """lea rdi, [rsp + 0x88]; mov byte ptr [rdi], 9; mov qword ptr [rdi + 8], r15; call 0x61d4740; 5-byte nop
    over the 25 bytes 0x4badaa4..0x4badabd (cmp ebp, 1; jne; and the two result stores), before the original
    jmp 0x4badb80. The callee's FDE must hold exactly the four rows that read [rdi + 8] and write through it."""
    s, e, rows, _index = view.insns(REACH_CALLEE)
    need(s == REACH_CALLEE and [text_of(i) for i in rows] == REACH_CALLEE_ROWS, f'{REACH_CALLEE:#x}: rows')
    call_at = 0x4badaa4 + 15
    raw = bytes.fromhex('488dbc2488000000c607094c897f08') + b'\xe8' + \
        struct.pack('<i', REACH_CALLEE - (call_at + 5)) + bytes.fromhex('0f1f440000')
    need(len(raw) == 25, 'M16 patch length')
    return [(0x4badaa4, raw)]


def k3_patch():
    """lea rdi, [rsp + 0x7f]; call 0x487d520; jmp 0x49adaac at 0x49b06eb (exactly the 15 bytes it replaces)."""
    call_at, jmp_at = 0x49b06eb + 5, 0x49b06eb + 10
    raw = bytes.fromhex('488d7c247f') + b'\xe8' + struct.pack('<i', 0x487d520 - (call_at + 5)) + \
        b'\xe9' + struct.pack('<i', 0x49adaac - (jmp_at + 5))
    return [(0x49b06eb, raw)]


def run_controls(view, controls=None):
    results = []
    for name, patch, expect, stage in (CONTROLS if controls is None else controls):
        if patch == 'table5':
            lea = view.at(0x49ac763)
            table = lea.address + lea.size + lea.operands[1].mem.disp
            six = struct.unpack_from('<i', view.blob, view.img.offset(table + 24))[0]
            patch = [(table + 20, struct.pack('<i', six))]
        elif patch == 'k3':
            patch = k3_patch()
        elif patch == 'm16':
            patch = m16_patch(view)
        for va, raw in patch:                          # code patches must replace whole instructions
            try:
                s, e = view.fde(va)
            except Exception:
                continue                               # data patch (jump-table entry)
            index = view.insns(s)[3]
            need(va in index and (va + len(raw) in index or va + len(raw) == e),
                 f'control {name}: patch at {va:#x} splits an instruction')
        try:
            static_records(mutated(view, patch), (stage,))
            results.append([name, 'NOT CAUGHT'])
        except Fail as exc:
            results.append([name, 'caught' if expect in str(exc) else f'caught by another check: {exc}'])
    return results


def engine_mutants(view):
    """Switch each taint kill rule off in turn and run the K controls: the rule is exercised when at least
    one of them is no longer caught (review finding 2: V1 store kill, V2 callee clobber, V5 other writes)."""
    kills = [c for c in CONTROLS if c[0].startswith('K')]
    out = {}
    for rule in sorted(KILL_RULES):
        KILL_RULES[rule] = False
        try:
            results = run_controls(view, kills)
        finally:
            KILL_RULES[rule] = True
        out[rule] = sorted(name.split()[0] for name, outcome in results if outcome != 'caught')
    return out


def engine_checks(view):
    """Direct checks of the verdict rules on synthetic states (round-3 review finding 2): exit_kind, fl_join
    and fl_reach. Each row is [check, holds]."""
    site, sink = 0x4bada7c, 0x4bada9e
    heap, filled = ('heap', site), (('filled', site), ('sink', sink))

    def exit_state(tag, box=None, *extra):
        cells = [] if tag is None else [(('c', OUT, 0, 1), tag)]
        if box is not None:
            cells.append((('c', OUT, 8, 8), box))
        return frozenset(cells + list(extra))
    rows = [
        ('exit: tag 9 with the filled box is Ok', exit_kind(exit_state(('imm', 9), heap, filled)) == ('ok', sink)),
        ('exit: tag 9 with an allocation not marked filled is rejected',
         exit_kind(exit_state(('imm', 9), heap))[0] == 'bad'),
        ('exit: tag 9 with a frame address is rejected', exit_kind(exit_state(('imm', 9), ('rsp', -0x40)))[0] == 'bad'),
        ('exit: a tag known not to be 9 is an error exit', exit_kind(exit_state(('ne', 9))) == ('err', 'not 9')),
        ('exit: tag 4 is an error exit', exit_kind(exit_state(('imm', 4))) == ('err', 4)),
        ('exit: a tag known only not to be 5 is rejected', exit_kind(exit_state(('ne', 5)))[0] == 'bad'),
        ('exit: an unknown tag is rejected', exit_kind(exit_state(None))[0] == 'bad'),
        ('join: bytes 4 and not-9 give not 9', fl_join([('imm', 4), ('ne', 9)], True) == ('ne', 9)),
        ('join: bytes 4 and 9 give unknown', fl_join([('imm', 4), ('imm', 9)], True) is None),
        ('join: byte 4 and a byte known only not to be 5 give unknown', fl_join([('imm', 4), ('ne', 5)], True) is None),
        ('join: byte 4 and a frame address (low byte unknown) give unknown',
         fl_join([('imm', 4), ('rsp', -0x40)], True) is None),
        ('join: byte 4 and an allocation give unknown', fl_join([('imm', 4), heap], True) is None),
        ('join: equal values are kept', fl_join([heap, heap], False) == heap),
        ('join: different values that are not bytes give unknown', fl_join([('imm', 4), ('imm', 5)], False) is None),
    ]
    # fl_reach: a callee that may read the frame cell holding the filled box's pointer spoils and exposes it
    fc = FnFlow(FlowCtx(view), REACH_CALLEE)
    for lo, hi, spoiled in ((-0x88, -0x78, True), (-0x78, -0x70, False)):
        st = {'sp': ('d', 0), ('c', 'rsp', -0x80, 8): heap, filled[0]: filled[1]}
        fl_reach(fc, st, [('rsp', lo, hi)])
        got = filled[0] not in st and ('esc', heap) in st
        rows.append((f'reach: a callee that may read [{lo:#x}, {hi:#x}) '
                     f'{"spoils and exposes" if spoiled else "leaves"} the box whose pointer is at -0x80',
                     got == spoiled and (spoiled or filled[0] in st)))
    return [[name, bool(ok)] for name, ok in rows]


BOX_CONTROLS = ('M13', 'M14', 'M15', 'M16', 'M17')


def box_engine_mutants(view):
    """Switch each box-engine rule off in turn and rerun M13-M17 and the direct checks: the rule is exercised
    when at least one control is no longer caught or one check no longer holds."""
    controls = [c for c in CONTROLS if c[0].split()[0] in BOX_CONTROLS]
    out = {}
    for rule in sorted(BOX_RULES):
        BOX_RULES[rule] = False
        try:
            results = run_controls(view, controls)
            checks = engine_checks(view)
        finally:
            BOX_RULES[rule] = True
        out[rule] = sorted(name.split()[0] for name, outcome in results if outcome != 'caught') + \
            [f'check: {name}' for name, holds in checks if not holds]
    return out


def main():
    write = sys.argv[1:] == ['--write']
    img = X.load_image()
    view = View(img)
    records = static_records(view)
    records['noreturn_callees'] = sorted(hex(f) for f, ok in NORETURN.items() if ok)
    text, emu = emulate(img)
    records['emulation'] = emu
    records['controls'] = run_controls(view)
    records['engine_checks'] = engine_checks(view)
    records['engine_mutants'] = engine_mutants(view)
    records['box_engine_mutants'] = box_engine_mutants(view)
    blob = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        (HERE / 'records.json').write_text(blob)
        (HERE / 'vectors.tsv').write_text(text)
        print('wrote records.json and vectors.tsv')
    ok = True
    for name, outcome in records['controls']:
        print(f'{"PASS" if outcome == "caught" else "FAIL"}  control {name}: {outcome}')
        ok &= outcome == 'caught'
    for name, holds in records['engine_checks']:
        print(f'{"PASS" if holds else "FAIL"}  check {name}')
        ok &= holds
    for rule, escaped in records['engine_mutants'].items():
        print(f'{"PASS" if escaped else "FAIL"}  kill rule {rule!r} off: kill controls that escape {escaped}')
        ok &= bool(escaped)
    for rule, escaped in records['box_engine_mutants'].items():
        print(f'{"PASS" if escaped else "FAIL"}  box rule {rule!r} off: box controls that escape {escaped}')
        ok &= bool(escaped)
    print(f'{"PASS" if emu["rows_differing_from_0x2f35c20"] == 0 else "FAIL"}  0x478c610 rows equal the 0x2f35c20 rows '
          f'({emu["rows"]} rows, {emu["rows_differing_from_0x2f35c20"]} differ)')
    ok &= emu['rows_differing_from_0x2f35c20'] == 0
    probes_ok = not emu['depth_probes_differing']
    print(f'{"PASS" if probes_ok else "FAIL"}  depth probes agree between the copies ({len(emu["depth_probes"])} probes, '
          f'differing: {emu["depth_probes_differing"]})')
    ok &= probes_ok
    for name in ('records.json', 'vectors.tsv'):
        want = blob if name == 'records.json' else text
        same = (HERE / name).exists() and (HERE / name).read_text() == want
        print(f'{"PASS" if same else "FAIL"}  {name} equals the regenerated output')
        ok &= same
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL {exc}')
        sys.exit(1)
