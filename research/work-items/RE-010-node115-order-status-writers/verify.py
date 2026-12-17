#!/usr/bin/env python3
"""RE-010 #3924. Writers of order item tags 0 (filled) and 1 (resting) in node #115.

Re-derives the claims of README.md from the pinned ELF:

* the four status writers 0x2d3abc0, 0x2d3aeb0 (ordinary) and 0x5a22c10,
  0x5a22910 (timed copies): exact FDEs, the single tag store, the 256-entry
  divisor tables;
* a whole-.text census of their rel32 callers (18 call sites in 12
  functions) and, per site, the instructions that place the 0x30-byte output
  at +8 of a 0x70-byte item whose word at +0 is 0x1a2;
* emulated vectors: tools/x86_115.py interprets every writer on constructed
  placement outputs and metadata, then interprets the item converter
  0x420ca80 on each successful item;
* corruption controls: patched code or call bytes must change the tables.

The ELF is read as data; the binary is never run.

    python3 research/work-items/RE-010-node115-order-status-writers/verify.py
    python3 research/work-items/RE-010-node115-order-status-writers/verify.py --write

The default mode compares sites.tsv and vectors.tsv with the derived tables
and then requires every control to fail. MIT.
"""
import argparse
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

WRITERS = {  # entry -> (kind, FDE end, fill stride, the two tag immediates' addresses)
    0x2d3abc0: ('perp', 0x2d3aea7, 0x278, 0x2d3ad8f, 0x2d3ae59),
    0x5a22c10: ('perp', 0x5a22ef0, 0x278, 0x5a22ddf, 0x5a22ea2),
    0x2d3aeb0: ('spot', 0x2d3b1ab, 0x288, 0x2d3b13f, 0x2d3afee),
    0x5a22910: ('spot', 0x5a22c0b, 0x288, 0x5a22b9f, 0x5a22a47),
}
TABLES = (0x5ed748, 0x60d448, 0x91b7c0)
ITEM_CONVERTER = (0x420ca80, 0x420cb9f)
TAIL = ['movzx ecx, byte ptr [rsi + 0x50]', 'mov byte ptr [rdi + 0x11], cl', 'movups xmm1, xmmword ptr [rsi + 0x40]',
        'movups xmmword ptr [rdi + 1], xmm1', 'movsd qword ptr [rdi + 0x18], xmm0', 'mov byte ptr [rdi], al']
SLOTS = {0x64e4ea8: 0x4524e40, 0x64df830: 0x1680c10, 0x64df848: 0x1681e40, 0x64df620: 0x1680cbf}
H = X.HEAP_BASE
OUT, PAY, FILLS, META, ROWS, TOKENS, ITEM, REPLY = (H, H + 0x100, H + 0x1000, H + 0x40000, H + 0x41000, H + 0x50000,
                                                    H + 0x60000, H + 0x60100)
C1 = bytes(range(0x10, 0x20))
C2 = bytes([0xff] * 16)
U64 = 2 ** 64 - 1


class Fail(Exception):
    pass


class Panic(Exception):
    pass


def need(value, why):
    if not value:
        raise Fail(why)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sweep(img, blob, start, end):
    """Linear decode of one complete FDE body as (va, text) rows."""
    off = img.offset(start)
    rows, at = [], start
    for ins in MD.disasm(bytes(blob[off:off + end - start]), start):
        need(ins.address == at, 'decode gap at %#x' % at)
        rows.append((ins.address, ('%s %s' % (ins.mnemonic, ins.op_str)).strip()))
        at += ins.size
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return rows


# ---------------------------------------------------------------- static part

def check_writers(img, blob):
    facts = []
    for entry, (kind, end, _, resting_at, filled_at) in WRITERS.items():
        need(img.exact_fde(entry) == (entry, end), 'FDE of %#x' % entry)
        rows = sweep(img, blob, entry, end)
        texts = [t for _, t in rows]
        stores = [va for va, t in rows if t.startswith('mov byte ptr [rdi], ')]
        need(len(stores) == 1, '%#x has %d tag stores' % (entry, len(stores)))
        k = [va for va, _ in rows].index(stores[0])
        need(texts[k - 5:k + 1] == TAIL, '%#x tag store tail' % entry)
        at = {va: t for va, t in rows}
        need(at.get(resting_at) == 'mov al, 1', '%#x resting tag at %#x' % (entry, resting_at))
        need(at.get(filled_at) == 'xor eax, eax', '%#x filled tag at %#x' % (entry, filled_at))
        oid = 'r9' if kind == 'perp' else 'r10'
        need(texts[[va for va, _ in rows].index(resting_at) - 1] == 'movq xmm0, %s' % oid, '%#x resting oid' % entry)
        need(texts[[va for va, _ in rows].index(filled_at) - 1] == 'mov qword ptr [rdi + 0x28], %s' % oid,
             '%#x filled oid' % entry)
        facts.append('writer\t%#x\t%s\t%#x..%#x\tstore %#x\tresting %#x\tfilled %#x' % (
            entry, kind, entry, end, stores[0], resting_at, filled_at))
    for table in TABLES:
        values = struct.unpack('<256d', bytes(blob[img.offset(table):img.offset(table) + 2048]))
        x = 1.0
        for k, v in enumerate(values):
            need(v == x, 'table %#x entry %d' % (table, k))
            x *= 10.0
        facts.append('table\t%#x\t256 entries x[k+1] = x[k] * 10.0, first inexact power %d' % (
            table, next(k for k, v in enumerate(values) if v != float(10 ** k))))
    return facts


NEIGHBOURS = {  # FDE -> {address: instruction}; context named in README.md, not part of the census
    (0x5862ce0, 0x5862e99): {  # batchModify rows: one 0x70-byte result of 0x555f0d0 per 0x50-byte row
        0x5862da3: 'call 0x555f0d0', 0x5862dfe: 'movaps xmmword ptr [r13], xmm0', 0x5862e06: 'add r13, 0x70',
        0x5862e0a: 'add r12, 0x50'},
    (0x2c28f20, 0x2c2c46b): {  # order consumer: tags 2 and 3 stored without a writer
        0x2c29a47: 'mov word ptr [rax + rcx], 0x1a2', 0x2c29a4d: 'mov byte ptr [rax + rcx + 8], 3',
        0x2c29ee0: 'mov word ptr [rax + rcx], 0x1a2', 0x2c29ee6: 'mov byte ptr [rax + rcx + 8], 3',
        0x2c2a66b: 'movzx eax, byte ptr [rsp + 0x3c1]', 0x2c2a673: 'mov byte ptr [rsp + 0x360], al',
        0x2c2b427: 'movzx eax, byte ptr [rsp + 0x360]', 0x2c2b42f: 'xor al, 3',
        0x2c2b6fd: 'mov byte ptr [rsp + 0x288], al', 0x2c2b704: 'mov word ptr [rsp + 0x280], 0x1a2'},
}


def check_neighbours(img, blob):
    facts = []
    for (start, end), expected in NEIGHBOURS.items():
        need(img.exact_fde(start) == (start, end), 'FDE of %#x' % start)
        at = dict(sweep(img, blob, start, end))
        for va, text in expected.items():
            need(at.get(va) == text, '%#x is not %r' % (va, text))
        facts.append('context\t%#x..%#x\t%d instructions' % (start, end, len(expected)))
    return facts


def census(img, blob):
    """Every rel32 call or jmp in .text whose target is a writer."""
    text = img.named['.text']
    base, off, size = text['address'], text['offset'], text['size']
    buf = np.frombuffer(bytes(blob[off:off + size]), dtype=np.uint8)
    hits = []
    for opcode, kind in ((0xE8, 'call'), (0xE9, 'jmp')):
        idx = np.nonzero(buf[:-5] == opcode)[0]
        rel = buf[idx + 1].astype(np.int64) | buf[idx + 2].astype(np.int64) << 8 | \
            buf[idx + 3].astype(np.int64) << 16 | buf[idx + 4].astype(np.int64) << 24
        target = base + idx + 5 + np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        for entry in WRITERS:
            for i in idx[target == entry]:
                hits.append((base + int(i), kind, entry))
    rows = []
    for va, kind, entry in sorted(hits):
        try:
            start, end = img.fde(va)
        except X.EvidenceError:
            continue
        body = sweep(img, blob, start, end)
        if va not in {a for a, _ in body}:
            continue  # an E8/E9 byte inside another instruction
        need(kind == 'call', 'tail jump to a writer at %#x' % va)
        rows.append((va, entry, start, end, body))
    for slot, addend in img.relative().items():
        need(addend not in WRITERS, 'relocation %#x names writer %#x' % (slot, addend))
    return rows


def disp(text, base='rsp'):
    """Displacement of [base + d] in an operand text, or None."""
    marker = '[%s + ' % base
    if marker not in text:
        return 0 if '[%s]' % base in text else None
    return int(text.split(marker)[1].split(']')[0], 16)


def site_shape(va, body):
    """Where the 0x30-byte output lands: +8 of a Result whose word at +0 is 0x1a2."""
    vas = [a for a, _ in body]
    texts = [t for _, t in body]
    k = vas.index(va)
    lea = [t for t in texts[k - 4:k] if t.startswith('lea rdi, [rsp')]
    if not lea and 'mov rdi, rbp' in texts[k - 4:k]:
        # 0x2703230: lea rbp, [rsp + d] before a drop call that preserves the callee-saved rbp.
        back = [n for n in range(k - 12, k) if texts[n].startswith('lea rbp, [rsp')]
        need(back and not any(texts[n].startswith(('mov rbp,', 'lea rbp,', 'pop rbp', 'xchg'))
                              for n in range(back[-1] + 1, k)), 'site %#x: rbp is not a stack slot' % va)
        lea = [texts[back[-1]]]
    need(lea, 'site %#x: output is not a stack slot' % va)
    out = disp(lea[-1])
    window = texts[k + 1:k + 16]
    ends = [n for n, t in enumerate(window) if t.startswith('jmp ') or t == 'ret']
    window = window[:ends[0] + 1] if ends else window  # the basic-block path after the call
    loads = [n for n, t in enumerate(window) if t.startswith('movups xmm') and disp(t) in (out, out + 0x10, out + 0x20)
             and ', xmmword ptr [rsp' in t]
    need(len(loads) == 3, 'site %#x: %d output loads' % (va, len(loads)))
    regs = {}
    for n in loads:
        regs[window[n].split(',')[0].split()[1]] = disp(window[n]) - out
    stores = {}
    for t in window[loads[-1] + 1:]:
        if t.startswith('movups xmmword ptr [') and t.split(', ')[-1] in regs:
            dst = t.split('[')[1].split(']')[0]
            stores.setdefault(regs[t.split(', ')[-1]], dst)
    need(sorted(stores) == [0, 0x10, 0x20], 'site %#x: output stores %s' % (va, stores))
    base, _, low = stores[0].partition(' + ')
    staged = int(low, 16) if low else 0
    need(all(stores[d] == ('%s + %#x' % (base, staged + d) if staged + d else base) for d in (0x10, 0x20)),
         'site %#x: output stores are not contiguous: %s' % (va, stores))
    if base == 'rax':  # collector: staged at rsp + d, then the shared join stores ax
        lead = [t for t in window if t.startswith('lea rax, [rsp + ')]
        need(len(lead) == 1, 'site %#x: staging base' % va)
        staged += disp(lead[0])
        tail = [t for t in window if t.startswith('mov ax, ')]
        need(tail == ['mov ax, 0x1a2'], 'site %#x: collector word' % va)
        jump = [t for t in window if t.startswith('jmp ')][0]
        join = int(jump.split()[1], 16)
        j = vas.index(join)
        jtexts = texts[j:j + 12]
        word = [t for t in jtexts if t.startswith('mov word ptr [') and t.endswith('], ax')]
        need(len(word) == 1 and any('0x70' in t and t.startswith('imul') for t in jtexts),
             'site %#x: join %#x' % (va, join))
        copy = [t for t in jtexts if t.startswith('movaps xmm0, xmmword ptr [rsp + ')]
        need(copy and disp(copy[0]) + 6 == staged, 'site %#x: staged item' % va)
        return 'collector', out, '%#x: %s; item +2.. from rsp+%#x' % (join, word[0], disp(copy[0]))
    need(base == 'rsp', 'site %#x: output copied to [%s]' % (va, base))
    word = [t for t in window if t == 'mov word ptr [rsp + %#x], 0x1a2' % (staged - 8)]
    if word:  # stack Result returned to the caller
        ret = [t for t in window if t in ('mov r13w, 0x1a2', 'mov bp, 0x1a2')]
        need(len(ret) == 1, 'site %#x: returned Result' % va)
        return 'returned', out, '%s; %s' % (word[0], ret[0])
    # consumer: staged at rsp + d (item +8 = d), then pushed with stride 0x70
    rest = texts[k + 1:k + 40]
    push = [n for n, t in enumerate(rest) if t.startswith('mov word ptr [rax + rcx], 0x1a2')]
    need(push and rest[push[0] - 1].startswith('imul rcx, ') and rest[push[0] - 1].endswith(', 0x70'),
         'site %#x: push' % va)
    copy = [t for t in rest[push[0]:push[0] + 8] if t.startswith('movups xmmword ptr [rax + rcx + 2], ')]
    src = [t for t in rest[push[0]:push[0] + 5] if t.startswith('movups xmm0, xmmword ptr [rsp + ')]
    need(copy and src and disp(src[0]) + 6 == staged, 'site %#x: pushed item' % va)
    return 'consumer', out, '%#x: mov word ptr [rax + rcx], 0x1a2; item +2.. from rsp+%#x' % (
        vas[k + 1 + push[0]], disp(src[0]))


def site_table(img, blob):
    rows = []
    for va, entry, start, end, body in census(img, blob):
        shape, out, how = site_shape(va, body)
        rows.append('%#x\t%#x\t%#x..%#x\t%s\trsp+%#x\t%s' % (va, entry, start, end, shape, out, how))
    return rows


# ---------------------------------------------------------------- emulation

def machine(img, rel, patches):
    m = X.Machine(img, patches)
    m.memory.reset()
    for slot, target in SLOTS.items():
        need(rel.get(slot) == target, 'slot %#x' % slot)
        m.memory.statics[slot] = target
    m.events = []

    def report(mm):
        mm.events.append('report %d %s:%d:%d' % ((mm.regs[X.RDI] & 0xff,) + img.location(mm.regs[X.RSI], rel)))

    def unwrap(mm):
        raise Panic('unwrap_failed %s:%d:%d' % img.location(mm.regs[X.RDI], rel))

    def overflow(mm):
        raise Panic('sub_overflow %s:%d:%d' % img.location(mm.regs[X.RDI], rel))

    def bounds(mm):
        raise Panic('bounds_check %d %d %s:%d:%d' % ((mm.regs[X.RDI], mm.regs[X.RSI]) +
                                                       img.location(mm.regs[X.RDX], rel)))
    m.slots = {0x4524e40: report, 0x1680c10: unwrap, 0x1681e40: overflow, 0x1680cbf: bounds}
    return m


PERP_META = (0, [0, 1, 2, 3, 4, 5, 6])  # dex, szDecimals byte +0x1d per asset
HIP3_META = (11, [0, 0, 0, 0, 0, 6])
SPOT_META = ([(0, 3), (1, 3), (2, 3), (4, 4), (3, 2), (0, 9), (9, 0)],  # (base, quote) token indexes
             [(2, 8), (0, 8), (5, 6), (8, 8), (200, 255)])  # token bytes +0x48, +0x49
PERP_CASES = [  # name, oid, cloid, fills (asset, size, notional), meta
    ('empty', 77, C1, [], PERP_META),
    ('empty_no_cloid', 78, None, [], PERP_META),
] + [('single_d%d' % d, 100 + d, C1, [(d, 123456789, 123456789 * 31415)], PERP_META) for d in range(7)] + [
    ('sum', 110, C1, [(2, 100, 300), (2, 50, 160)], PERP_META),
    ('truncate', 111, None, [(3, 7, 22)], PERP_META),
    ('equal', 112, C2, [(1, 300, 300)], PERP_META),
    ('mixed', 113, C1, [(1, 100, 300), (2, 50, 160)], PERP_META),
    ('mixed_third', 114, C1, [(1, 1, 3), (1, 1, 3), (4, 1, 3)], PERP_META),
    ('zero_size', 115, C1, [(1, 0, 300)], PERP_META),
    ('size_above', 116, C1, [(1, 301, 300)], PERP_META),
    ('saturate', 117, C1, [(5, U64, U64), (5, 5, 7)], PERP_META),
    ('saturate_mixed', 118, C1, [(5, U64, 1), (6, 5, 7)], PERP_META),
    ('oid_max', U64, C2, [(6, 1, 10 ** 18)], PERP_META),
    ('hip3', 119, C1, [(110005, 10, 1000)], HIP3_META),
    ('dex_mismatch', 120, C1, [(110005, 10, 1000)], (10, HIP3_META[1])),
    ('index_out', 121, C1, [(7, 10, 1000)], PERP_META),
    ('decimals_7', 122, C1, [(1, 10, 1000)], (0, [0, 7])),
]
SPOT_CASES = [
    ('empty', 77, C1, [], SPOT_META),
    ('single_pair0', 201, C1, [(0, 12345, 12345 * 2500)], SPOT_META),
    ('single_pair1', 202, None, [(1, 12345, 12345 * 2500)], SPOT_META),
    ('single_pair2', 203, C2, [(2, 12345, 12345 * 2500)], SPOT_META),
    ('wide_decimals', 204, C1, [(3, 12345, 12345 * 2500)], SPOT_META),
    ('sum', 205, C1, [(0, 100, 300), (0, 50, 160)], SPOT_META),
    ('mixed', 206, C1, [(0, 100, 300), (1, 50, 160)], SPOT_META),
    ('zero_size', 207, C1, [(0, 0, 300)], SPOT_META),
    ('size_above', 208, C1, [(0, 301, 300)], SPOT_META),
    ('saturate', 209, C1, [(2, U64, U64), (2, 5, 7)], SPOT_META),
    ('pair_out', 210, C1, [(7, 10, 1000)], SPOT_META),
    ('quote_out', 211, C1, [(5, 10, 1000)], SPOT_META),
    ('base_out', 212, C1, [(6, 10, 1000)], SPOT_META),
    ('decimals_under', 213, C1, [(4, 10, 1000)], SPOT_META),
]


def run_writer(img, rel, entry, case, patches):
    kind, _, stride, _, _ = WRITERS[entry]
    name, oid, cloid, fills, meta = case
    m = machine(img, rel, patches)
    q = lambda a, v: m.memory.write(a, 8, v)  # noqa: E731
    q(PAY, len(fills))
    q(PAY + 8, FILLS)
    q(PAY + 0x10, len(fills))
    q(PAY + 0x38, oid)
    m.memory.write(PAY + 0x40, 1, int(cloid is not None))
    if cloid is not None:
        m.memory.put_bytes(PAY + 0x41, cloid)
    key = 0x248 if kind == 'perp' else 0x258
    for k, (asset, size, notional) in enumerate(fills):
        for n, v in enumerate((asset, size, notional)):
            q(FILLS + stride * k + key + 8 * n, v)
    if kind == 'perp':
        dex, decimals = meta
        q(META + 8, ROWS)
        q(META + 0x10, len(decimals))
        q(META + 0x50, dex)
        for k, d in enumerate(decimals):
            m.memory.write(ROWS + 32 * k + 0x1d, 1, d)
    else:
        pairs, tokens = meta
        q(META + 8, ROWS)
        q(META + 0x10, len(pairs))
        q(META + 0x20, TOKENS)
        q(META + 0x28, len(tokens))
        for k, (base, quote) in enumerate(pairs):
            q(ROWS + 32 * k, base)
            q(ROWS + 32 * k + 8, quote)
        for k, (b48, b49) in enumerate(tokens):
            m.memory.write(TOKENS + 0x158 * k + 0x48, 1, b48)
            m.memory.write(TOKENS + 0x158 * k + 0x49, 1, b49)
    try:
        ret = m.run(entry, {X.RDI: OUT, X.RSI: PAY, X.RDX: META})
    except Panic as p:
        return None, 'panic ' + p.args[0], m.events
    need(ret == OUT, '%#x returns %#x' % (entry, ret))
    return m.memory.bytes_at(OUT, 0x30), None, m.events


def run_item(img, rel, status, patches):
    """0x420ca80 on a 0x70-byte item: word 0x1a2 at +0, the status at +8."""
    m = machine(img, rel, patches)
    m.memory.write(ITEM, 2, 0x1a2)
    m.memory.put_bytes(ITEM + 8, status)
    ret = m.run(ITEM_CONVERTER[0], {X.RDI: REPLY, X.RSI: 0, X.RDX: ITEM})
    need(ret == REPLY and not m.events, 'item converter')
    return m.memory.bytes_at(REPLY, 0x30)


def status_fields(out):
    """tag, cloid presence, cloid bytes, words at +0x18, +0x20, +0x28 and the untouched-marker map."""
    tag = out[0]
    words = [out[o:o + 8].hex() for o in (0x18, 0x20, 0x28)]
    return [str(tag), str(out[1]), out[2:0x12].hex(), out[0x12:0x18].hex()] + words


def vector_table(img, rel, patches=None, only=None):
    rows = []
    for entry, (kind, *_rest) in WRITERS.items():
        if only and entry not in only:
            continue
        for case in PERP_CASES if kind == 'perp' else SPOT_CASES:
            out, panic, events = run_writer(img, rel, entry, case, patches)
            fills = ';'.join('%d,%d,%d' % f for f in case[3]) or '-'
            head = [hex(entry), kind, case[0], str(case[1]), case[2].hex() if case[2] else '-', fills]
            if out is None:
                rows.append('\t'.join(head + [panic] + ['-'] * 8 + [','.join(events) or '-']))
                continue
            reply = run_item(img, rel, out, patches)
            rows.append('\t'.join(head + ['ok'] + status_fields(out) + [reply.hex(), ','.join(events) or '-']))
    return rows


HEADER = ('writer\tkind\tcase\toid\tcloid\tfills\tresult\ttag\tcloid_present\tcloid_bytes\tpad\tword18\tword20\t'
          'word28\treply\tdiagnostics')

# ---------------------------------------------------------------- controls

CONTROLS = [  # (name, {va: byte}, writers to re-run or None for the static census)
    ('perp resting tag 1 -> 0', {0x2d3ad90: 0}, (0x2d3abc0,)),
    ('perp filled tag via mov al, 1', {0x2d3ae59: 0xb0, 0x2d3ae5a: 1}, (0x2d3abc0,)),
    ('perp size above notional test ja -> jb', {0x2d3ac08: 0x82}, (0x2d3abc0,)),
    ('perp mixed key test jne -> je', {0x2d3ac97: 0x84}, (0x2d3abc0,)),
    ('perp filled oid at +0x20', {0x2d3ae58: 0x20}, (0x2d3abc0,)),
    ('perp price table + 8', {0x2d3ae22: 0x2a}, (0x2d3abc0,)),
    ('timed perp resting tag 1 -> 0', {0x5a22de0: 0}, (0x5a22c10,)),
    ('timed perp size above notional test ja -> jb', {0x5a22c58: 0x82}, (0x5a22c10,)),
    ('spot resting tag 1 -> 0', {0x2d3b140: 0}, (0x2d3aeb0,)),
    ('spot price decimals use the base byte +0x48', {0x2d3af70: 0x48}, (0x2d3aeb0,)),
    ('spot price decimals add instead of subtract', {0x2d3af86: 0x00}, (0x2d3aeb0,)),
    ('timed spot resting tag 1 -> 0', {0x5a22ba0: 0}, (0x5a22910,)),
    ('timed spot filled oid at +0x20', {0x5a22a46: 0x20}, (0x5a22910,)),
    ('item converter filled oid at +0x20', {0x420cad7: 0x20}, (0x2d3abc0,)),
    ('item converter resting copies at +0x20', {0x420cb6e: 0x20}, (0x2d3aeb0,)),
    ('a consumer call no longer reaches 0x2d3abc0', {0x2c2a5db: 0x00}, None),
    ('a collector writes word 0x1a3', {0x2703788: 0xa3}, None),
]


def run_controls(img, rel, blob, sites, vectors):
    lines = []
    for name, patch, only in CONTROLS:
        for va, value in patch.items():
            need(img.blob[img.offset(va)] != value, 'control %s does not change %#x' % (name, va))
        if only is None:
            patched = bytearray(blob)
            for va, value in patch.items():
                patched[img.offset(va)] = value
            try:
                changed = site_table(img, patched) != sites
            except Fail:
                changed = True
        else:
            expected = [r for r in vectors if int(r.split('\t')[0], 16) in only]
            try:
                changed = vector_table(img, rel, patch, only) != expected
            except (Fail, X.Halt):
                changed = True
        need(changed, 'control not rejected: ' + name)
        lines.append('rejected\t' + name)
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = X.load_image()
    blob = img.blob
    rel = img.relative()
    facts = check_writers(img, blob)
    facts += check_neighbours(img, blob)
    sites = site_table(img, blob)
    vectors = vector_table(img, rel)
    for path, rows, header in ((HERE / 'sites.tsv', sites, 'site\twriter\tfunction\tshape\toutput\titem'),
                               (HERE / 'vectors.tsv', vectors, HEADER)):
        text = header + '\n' + '\n'.join(rows) + '\n'
        if args.write:
            path.write_text(text)
        need(path.read_text() == text, '%s differs from the derived table' % path.name)
    controls = run_controls(img, rel, blob, sites, vectors)
    ok = [r for r in vectors if r.split('\t')[6] == 'ok']
    print('target', X.SHA256)
    print('\n'.join(facts))
    print('call sites %d in %d functions: %s' % (len(sites), len({r.split('\t')[2] for r in sites}), ', '.join(
        '%s %d' % (s, sum(r.split('\t')[3] == s for r in sites)) for s in ('consumer', 'collector', 'returned'))))
    print('vectors %d: %d items (tag 0: %d, tag 1: %d), %d panics' % (
        len(vectors), len(ok), sum(r.split('\t')[7] == '0' for r in ok), sum(r.split('\t')[7] == '1' for r in ok),
        len(vectors) - len(ok)))
    twins = {}
    for r in vectors:
        f = r.split('\t')
        twins.setdefault((f[1], f[2]), set()).add('\t'.join(f[3:]))
    need(all(len(v) == 1 for v in twins.values()), 'timed copies differ from the ordinary writers')
    print('timed copies equal the ordinary writers on all %d cases' % len(twins))
    print('\n'.join(controls))
    print('controls rejected %d of %d' % (len(controls), len(CONTROLS)))


if __name__ == '__main__':
    try:
        main()
    except Fail as e:
        sys.exit('FAIL: %s' % e)
