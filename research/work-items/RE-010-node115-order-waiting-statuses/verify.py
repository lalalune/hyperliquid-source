#!/usr/bin/env python3
"""RE-010 #3924. Node #115 order items with tags 2 (waitingForFill) and 3
(waitingForTrigger): which order-consumer paths write them.

Static part, for the three consumers 0x2c28f20, 0x5561980 and 0x55650b0: the
perp and spot group jump tables, the two direct tag-3 stores and the two
`xor al, 3` tags of each consumer.

Emulated part, for the ordinary consumer 0x2c28f20: tools/x86_115.py runs the
four TP/SL arms (perp and spot, normalTpsl and positionTpsl) from a constructed
frame at a fixed instruction to the function epilogue 0x2c29882. The
normalTpsl runs start after the parent placement, or at the arm entry for a
failing parent and for groups without a row; the empty-group word 0x6e and
the parent-failure exits are checked in the bytes. Placement,
payload drops, vector growth and the book calls after the loops are served by
recording hooks; everything else is the target's code. The returned item vector
is read from the output slot. Corrupted target bytes must change the items.
The ELF is read as data and interpreted; it is never executed.

    python3 -B research/work-items/RE-010-node115-order-waiting-statuses/verify.py [--write]

The default mode requires vectors.tsv to equal the derived table. MIT.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
# consumer -> (FDE end, perp group table, spot group table)
CONSUMERS = {0x2c28f20: (0x2c2c46b, 0x60a768, 0x60a758), 0x5561980: (0x55650a3, 0x926b78, 0x926b68),
             0x55650b0: (0x55687d3, 0x926b98, 0x926b88)}
# consumer -> (direct tag-3 stores, xor sites with their source byte and staging slot)
STORES = {
    0x2c28f20: ((0x2c29a4d, 0x2c29ee6), ((0x2c2b42f, 0x360, 0x2f0), (0x2c2b7fb, 0x2f0, 0x168))),
    0x5561980: ((0x5562510, 0x55629df), ((0x5563a22, 0x1a0, 0x290), (0x5563ecf, 0x38, 0x1a0))),
    0x55650b0: ((0x5565c40, 0x556610f), ((0x5567152, 0x1a0, 0x290), (0x55675ff, 0x38, 0x1a0))),
}
# Ordinary consumer: group arms by grouping tag (0 na, 1 normalTpsl, 2 positionTpsl, 3 priority).
ARMS = {'perp': (0x2c29666, 0x2c29894, 0x2c29953, 0x2c29666), 'spot': (0x2c2956b, 0x2c29cfe, 0x2c29ddf, 0x2c2956b)}
STATIC = [  # (va, capstone text): the parent byte, the loops' placement checks and the item stores
    (0x2c2a5da, 'call 0x2d3abc0'), (0x2c2a66b, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x2c2a673, 'mov byte ptr [rsp + 0x360], al'),
    (0x2c2a695, 'cmp qword ptr [rsp + 0x230], 1'), (0x2c2a69e, 'jne 0x2c2b422'),
    (0x2c2abaf, 'call 0x2d3aeb0'), (0x2c2ac40, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x2c2ac48, 'mov byte ptr [rsp + 0x2f0], al'),
    (0x2c2ac6a, 'cmp r15, 1'), (0x2c2ac6e, 'jne 0x2c2b7ee'),
    (0x2c2b6a2, 'call 0x2c6a640'), (0x2c2b6a7, 'cmp word ptr [rsp + 0x1b0], 0x1a2'), (0x2c2b6fd, 'mov byte ptr [rsp + 0x288], al'),
    (0x2c2ba77, 'call 0x2c6b3b0'), (0x2c2ba7c, 'cmp word ptr [rsp + 0x1b0], 0x1a2'), (0x2c2bacd, 'mov byte ptr [rsp + 0x288], al'),
    (0x2c29c74, 'call 0x2c6a640'), (0x2c29c79, 'cmp word ptr [rsp + 0x370], 0x1a2'), (0x2c29c83, 'jne 0x2c2ad55'),
    (0x2c2a106, 'call 0x2c6b3b0'), (0x2c2a10b, 'cmp word ptr [rsp + 0x370], 0x1a2'),
    (0x2c2ae34, 'call 0x2c31910'), (0x2c2af5a, 'call qword ptr [rip + 0x38bcbb0]'),
]
EPILOGUE, PAYLOAD_RESTS = 0x2c29882, 0x51
PLACE = {'perp': 0x2c6a640, 'spot': 0x2c6b3b0}
DROPS = (0x2c85af0, 0x2c89630)
RECORDED = {0x2753ed0: 'state', 0x23d2790: 'pair', 0x23dfa20: 'link', 0x23d2e50: 'pair', 0x23df180: 'link',
            0x2c31910: 'cancel', 0x2c31ae0: 'cancel', 0x2324d70: 'drop-items',
            0x27881a0: 'children', 0x22c1bb0: 'convert'}  # the last two: before the parent placement
# Groups without a row store word 0x6e at [rsp+0x70]: the whole batch
# (0x2c292bc, item allocated inline through the malloc slot), and through the
# one-item slot 0x64e7b10 normalTpsl with no row or a first row of tag 2 (perp
# 0x2c2991b, spot 0x2c29d7a) and positionTpsl with a row count of 0 (perp
# 0x2c2a267, spot 0x2c2a852).
EMPTY_WORD = 0x6e
EMPTY_STORES = (0x2c292bc, 0x2c2991b, 0x2c29d7a, 0x2c2a267, 0x2c2a852)
EMPTY_BRANCHES = [  # (va, capstone text)
    (0x2c28f3c, 'cmp qword ptr [rcx + 0x10], 0'), (0x2c28f41, 'je 0x2c292bc'),
    (0x2c298f9, 'cmp qword ptr [rsp + 0x230], 0'), (0x2c29902, 'je 0x2c2991b'),
    (0x2c29910, 'cmp qword ptr [r13], 2'), (0x2c29915, 'jne 0x2c2a2d4'),
    (0x2c29d5e, 'test r15, r15'), (0x2c29d61, 'je 0x2c29d7a'),
    (0x2c29d6f, 'cmp qword ptr [r13], 2'), (0x2c29d74, 'jne 0x2c2a8b7'),
    (0x2c299e5, 'cmp qword ptr [rsp + 0x230], 0'), (0x2c299ee, 'je 0x2c2a267'),
    (0x2c29e78, 'test r15, r15'), (0x2c29e7b, 'je 0x2c2a852'),
]
# The parent placement of normalTpsl and its failure exit: the placement result
# at [rsp+0x1b0] is copied to [rsp+0x70] and becomes the only item.
PARENT_FAILURE = [
    (0x2c2a540, 'call 0x2c6a640'), (0x2c2a545, 'cmp word ptr [rsp + 0x1b0], 0x1a2'), (0x2c2a54f, 'jne 0x2c2b007'),
    (0x2c2b037, 'movaps xmm0, xmmword ptr [rsp + 0x1b0]'), (0x2c2b06f, 'movaps xmmword ptr [rsp + 0x70], xmm0'),
    (0x2c2b074, 'lea rsi, [rsp + 0x70]'), (0x2c2b079, 'mov rdi, r12'), (0x2c2b087, 'call 0x2324d70'),
    (0x2c2ab16, 'call 0x2c6b3b0'), (0x2c2ab1b, 'cmp word ptr [rsp + 0x1b0], 0x1a2'), (0x2c2ab2d, 'jne 0x2c2b36c'),
    (0x2c2b39c, 'movaps xmm0, xmmword ptr [rsp + 0x1b0]'), (0x2c2b3d4, 'movaps xmmword ptr [rsp + 0x70], xmm0'),
    (0x2c2b3d9, 'lea rsi, [rsp + 0x70]'), (0x2c2b3de, 'mov rdi, r12'), (0x2c2b3ec, 'call 0x2324d70'),
]
ONE_ITEM_CALLS = (0x2c2b07c, 0x2c2b3e1)  # call qword ptr [rip + ...] -> slot 0x64e7b10
SLOT_ONE_ITEM, SLOT_GROW_ITEMS, SLOT_GROW_IDS, SLOT_FREE, SLOT_MALLOC = 0x64e7b10, 0x64e7b18, 0x64e5048, 0x64df4a0, 0x64df480
MIN = 1 << 63
H = X.HEAP_BASE
OUTP = X.STACK_TOP - 0x400
PARENT_OID = 777


class Fail(Exception):
    pass


def need(value, why):
    if not value:
        raise Fail(why)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sweep(img, start, end):
    out, at = {}, start
    for ins in MD.disasm(bytes(img.blob[img.offset(start):img.offset(end)]), start):
        need(ins.address == at, 'decode gap at %#x' % at)
        out[at] = ('%s %s' % (ins.mnemonic, ins.op_str)).strip()
        at += ins.size
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return out


def static_facts(img):
    facts, data = {}, img.blob
    for consumer, (end, perp, spot) in CONSUMERS.items():
        need(img.exact_fde(consumer) == (consumer, end), 'FDE of %#x' % consumer)
        body = sweep(img, consumer, end)
        arms = {}
        for kind, table in (('perp', perp), ('spot', spot)):
            arm = tuple(table + struct.unpack_from('<i', data, img.offset(table + 4 * i))[0] for i in range(4))
            need(arm[0] == arm[3] and len(set(arm)) == 3 and all(a in body for a in arm), 'table %#x' % table)
            refs = [a for a, t in body.items() if t.startswith('lea ') and 'rip' in t
                    and a + 7 + int(t.split('rip ')[1].split(']')[0].replace(' ', ''), 16) == table]
            need(len(refs) == 1, 'references to table %#x: %s' % (table, refs))
            arms[kind] = arm
        direct, xors = STORES[consumer]
        need([a for a, t in body.items() if t == 'mov byte ptr [rax + rcx + 8], 3'] == list(direct), 'direct stores')
        for a in direct:
            prev = max(b for b in body if b < a)
            need(body[prev] == 'mov word ptr [rax + rcx], 0x1a2', 'store before %#x' % a)
        need([a for a, t in body.items() if t == 'xor al, 3'] == [x for x, _, _ in xors], 'xor sites')
        for at, source, slot in xors:
            prev = max(b for b in body if b < at)
            need(body[prev] == 'movzx eax, byte ptr [rsp + %#x]' % source, 'xor source at %#x' % at)
            need(body[at + 2] == 'mov byte ptr [rsp + %#x], al' % slot, 'xor result at %#x' % at)
        facts['consumer %#x' % consumer] = {
            'arms by grouping 0..3': {k: ['%#x' % a for a in v] for k, v in arms.items()},
            'direct tag-3 stores': ['%#x' % a for a in direct],
            'xor al, 3 (source byte, slot)': ['%#x [rsp+%#x] -> [rsp+%#x]' % x for x in xors]}
        if consumer == 0x2c28f20:
            need(arms == ARMS, 'ordinary arms')
            for va, text in STATIC + EMPTY_BRANCHES + PARENT_FAILURE:
                need(body.get(va) == text, '%#x is %s' % (va, body.get(va)))
            stores = [a for a, t in body.items() if t == 'mov word ptr [rsp + 0x70], %#x' % EMPTY_WORD]
            need(stores == list(EMPTY_STORES), 'empty-group stores %s' % [hex(a) for a in stores])
            # The batch-level store allocates the 0x70-byte item inline (malloc slot);
            # each arm store, and each failure copy, calls the one-item constructor.
            need(body[0x2c292c3] == 'mov edi, 0x70' and body[0x2c292c8] == 'call qword ptr [rip + %#x]' % (
                SLOT_MALLOC - 0x2c292ce), 'batch-level item allocation')
            for call in [min(b for b in body if b > at and body[b].startswith('call ')) for at in stores[1:]] + list(
                    ONE_ITEM_CALLS):
                size = min(b for b in body if b > call) - call
                need(body[call] == 'call qword ptr [rip + %#x]' % (SLOT_ONE_ITEM - call - size),
                     'one-item call at %#x: %s' % (call, body[call]))
            facts['consumer %#x' % consumer]['empty-group word %#x stores' % EMPTY_WORD] = ['%#x' % a for a in stores]
    rel = img.relative()
    need(rel.get(SLOT_ONE_ITEM) == 0x420cba0, 'one-item slot')
    return facts


# --- emulation from a constructed frame ---------------------------------------

def machine(img, patches, plan, log):
    m = X.Machine(img, patches)
    m.memory.statics.update(img.relative())
    rel = img.relative()
    m.real = frozenset({rel[SLOT_ONE_ITEM]})
    m.memory.reset()
    heap = {'next': H + 0x10000}

    def alloc(n):
        at = heap['next']
        heap['next'] += -(-n // 16) * 16 + 16
        need(heap['next'] < H + X.HEAP_SIZE, 'heap')
        return at
    queue = list(plan)

    def place(mm):
        need(queue, 'more placements than planned')
        out, (kind, value) = mm.regs[X.RDI], queue.pop(0)
        mm.memory.put_bytes(out, b'\x5a' * 0x70)
        mm.memory.write(out, 2, 0x1a2 if kind == 'ok' else value)
        if kind == 'ok':
            mm.memory.write(out + 0x40, 8, value)
        log.append(('place', kind, value))

    def record(name, va):
        def hook(mm):
            r = mm.regs
            log.append((name, r[X.RDI], r[X.RSI], r[X.RDX], r[X.RCX]))
            if name == 'state':
                r[X.RAX] = 0x5157A7E
            if name == 'cancel':
                mm.memory.write(r[X.RDI], 2, 0x1a2)
        return hook

    def grow(size):
        def hook(mm):
            v = mm.regs[X.RDI]
            cap, ptr = mm.memory.read(v, 8), mm.memory.read(v + 8, 8)
            new = max(4, 2 * cap)
            at = alloc(new * size)
            if cap:
                mm.memory.copy(at, ptr, cap * size)
            mm.memory.write(v, 8, new)
            mm.memory.write(v + 8, 8, at)
        return hook

    def malloc(mm):
        mm.regs[X.RAX] = alloc(mm.regs[X.RDI])
    for kind, va in PLACE.items():
        m.calls[va] = place
    for va in DROPS:
        m.calls[va] = lambda mm: None
    for va, name in RECORDED.items():
        m.calls[va] = record(name, va)
    m.slots[rel[SLOT_GROW_ITEMS]], m.slots[rel[SLOT_GROW_IDS]] = grow(0x70), grow(8)
    m.slots[rel[SLOT_FREE]], m.slots[rel[SLOT_MALLOC]] = (lambda mm: None), malloc
    ctx = alloc(0x4000)  # spot book rows at +0x3ae0, count at +0x3ae8
    m.memory.write(ctx + 0x3ae8, 8, 4)
    m.memory.write(ctx + 0x3ae0, 8, alloc(4 * 0x120))
    user = alloc(0x20)
    m.memory.put_bytes(user, bytes(range(0x14)))
    return m, alloc, ctx, user


def drive(m, entry, regs, frame, limit=400000):
    m.regs = [X.POISON] * 16
    rsp = X.STACK_TOP - 0x2000
    m.regs[X.RSP] = rsp
    for reg, value in regs.items():
        m.regs[reg] = value
    for off, value in frame:
        if isinstance(value, bytes):
            m.memory.put_bytes(rsp + off, value)
        else:
            m.memory.write(rsp + off, 8, value)
    pc = entry
    while pc != EPILOGUE:
        limit -= 1
        need(limit > 0, 'step limit')
        row = m.cache.get(pc)
        if row is None:
            row = m.cache[pc] = X.decode(m.read_code, pc)
        pc = m.step(row)


def rows(m, alloc, count, stop):
    """count rows of tag 0, then with stop a row of tag 2. The range handed to
    the target ends after the last row (before round 3 it left the tag-2 row
    outside, so that row was never read)."""
    base = alloc(0x48 * (count + 1))
    for i in range(count + 1):
        m.memory.put_bytes(base + 0x48 * i, bytes([0x30 + i]) * 0x48)
        m.memory.write(base + 0x48 * i, 8, 2 if (i == count and stop) else 0)
        m.memory.write(base + 0x48 * i + 0x28, 8, 0)
    return base, base + 0x48 * (count + stop)


def items(m):
    cap, ptr, n = (m.memory.read(OUTP + 8 * k, 8) for k in range(3))
    need(n <= cap and n < 16, 'output vector %d of %d' % (n, cap))
    out = []
    for i in range(n):
        word, tag = m.memory.read(ptr + 0x70 * i, 2), m.memory.read(ptr + 0x70 * i + 8, 1)
        out.append('parent' if (word, tag) == (0x1a2, 0xee) else 'ok:%d' % tag if word == 0x1a2 else 'err:%x' % word)
    return out


def calls(log):
    out = []
    for name, *args in log:
        if name == 'pair':
            out.append('pair(%d,%d)' % (args[2], args[3]))
        elif name == 'link':
            out.append('link(%d)' % args[2])
        elif name == 'cancel':
            out.append('cancel(%d)' % args[3])
        elif name == 'drop-items':
            out.append('drop-items')
    return ' '.join(out) or '-'


def normal_tpsl(img, kind, rests, plan, stop=False, patches=None):
    """Parent placed; the run starts at the movzx of payload byte +0x51."""
    log = []
    m, alloc, ctx, user = machine(img, patches, plan, log)
    base, end = rows(m, alloc, len(plan), stop)
    parent = alloc(4 * 0x70)
    m.memory.write(parent, 2, 0x1a2)
    m.memory.write(parent + 8, 1, 0xee)
    payload = bytearray(b'\x5a' * 0x70)
    payload[PAYLOAD_RESTS] = rests
    payload[0x38:0x40] = PARENT_OID.to_bytes(8, 'little')
    frame = [(0x370, bytes(payload)), (0x10, user), (0x18, ctx), (0x220, OUTP), (0x30, 4), (0x38, parent), (0x40, 1)]
    regs = {X.RBX: base}
    total = len(plan) + 1 + stop  # parent, children and the tag-2 row
    if kind == 'perp':  # [rsp+0x20]: builder option, None
        frame += [(0x20, MIN), (0x8, 2), (0x168, end), (0x230, total), (0x28, 0x2828)]
        entry = 0x2c2a66b
    else:  # [rsp+0x8]: builder option, None; [rsp+0x20]: spot index
        frame += [(0x8, MIN), (0x20, 0), (0x28, end)]
        regs.update({X.R15: total, X.R12: OUTP})
        entry = 0x2c2ac40
    drive(m, entry, regs, frame)
    return items(m), calls(log), sum(1 for e in log if e[0] == 'place')


def position_tpsl(img, kind, plan, count, stop=False, patches=None):
    log = []
    m, alloc, ctx, user = machine(img, patches, plan, log)
    base, end = rows(m, alloc, count, stop)
    frame = [(0x240, MIN), (0x248, 0x2480), (0x250, 0), (0x258, 0x2580), (0x260, bytes(0x14)), (0x10, user),
             (0x18, ctx), (0x230, count + stop), (0x8, 0x88), (0x220, OUTP), (0x158, 0x1580), (0x28, 0x2828)]
    regs = {X.R13: base, X.RDX: end}
    entry = ARMS[kind][2]
    if kind == 'spot':
        regs = {X.R13: base, X.RDX: 0, X.R15: count + stop, X.RBP: end, X.R12: OUTP, X.R14: 0x1414, X.RDI: 0}
        frame.append((0x28, end))
    drive(m, entry, regs, frame)
    return items(m), calls(log), sum(1 for e in log if e[0] == 'place')


def normal_tpsl_arm(img, kind, plan, count, stop=False, patches=None):
    """normalTpsl from the arm entry (perp 0x2c29894, spot 0x2c29cfe): the group
    has count rows of tag 0, then with stop a row of tag 2. The parent placement
    must fail; the success path after it is the normal_tpsl run."""
    log = []
    m, alloc, ctx, user = machine(img, patches, plan, log)
    base, end = rows(m, alloc, count, stop)
    frame = [(0x240, MIN), (0x248, 0x2480), (0x250, 0), (0x258, 0x2580), (0x260, bytes(0x18)), (0x10, user),
             (0x18, ctx), (0x220, OUTP), (0x28, 0x2828)]
    if kind == 'perp':  # rows: r13 .. rdx, capacity [rsp+8], count [rsp+0x230]
        frame += [(0x230, count + stop), (0x8, 0x88)]
        regs = {X.R13: base, X.RDX: end}
    else:  # rows: r13 .. rsi, capacity r14, count r15; output r12
        regs = {X.R13: base, X.RSI: end, X.R15: count + stop, X.R14: 0x1414, X.R12: OUTP}
    drive(m, ARMS[kind][1], regs, frame)
    return items(m), calls(log), sum(1 for e in log if e[0] == 'place')


OK1, OK2, OK3, ERR = ('ok', 101), ('ok', 102), ('ok', 103), ('err', 0x77)
CASES = [  # (arm, case, rests, plan, count, stop)
    ('normalTpsl', 'two children, parent filled', 0, [OK1, OK2], 2, False),
    ('normalTpsl', 'two children, parent rests', 1, [OK1, OK2], 2, False),
    ('normalTpsl', 'one child, parent filled', 0, [OK1], 1, False),
    ('normalTpsl', 'one child, parent rests', 1, [OK1], 1, False),
    ('normalTpsl', 'second child fails, parent rests', 1, [OK1, ERR], 2, False),
    ('normalTpsl', 'first child fails, parent filled', 0, [ERR, OK2], 2, False),
    ('normalTpsl', 'first child fails, parent rests', 1, [ERR, OK2], 2, False),
    ('normalTpsl', 'rows end at a tag-2 row', 1, [OK1], 1, True),
    ('normalTpsl', 'rests byte 2', 2, [OK1, OK2], 2, False),
    ('positionTpsl', 'two orders', None, [OK1, OK2], 2, False),
    ('positionTpsl', 'three orders', None, [OK1, OK2, OK3], 3, False),
    # One planned result per row: `placed` counts the placements the target makes.
    ('positionTpsl', 'second order fails', None, [OK1, ERR, OK3], 3, False),
    ('positionTpsl', 'first order fails', None, [ERR, OK2], 2, False),
    ('positionTpsl', 'rows end at a tag-2 row', None, [OK1], 1, True),
    # From the arm entry (rests '-'): the parent placement fails, or the group has no row.
    ('normalTpsl', 'parent fails, two children', None, [ERR, OK2, OK3], 3, False),
    ('normalTpsl', 'parent fails, no child', None, [ERR], 1, False),
    ('normalTpsl', 'no parent row', None, [], 0, False),
    ('normalTpsl', 'parent row has tag 2', None, [], 0, True),
    ('positionTpsl', 'no rows', None, [], 0, False),
    ('positionTpsl', 'first row has tag 2', None, [], 0, True),
]


def plan_text(plan):
    return ','.join('ok' if k == 'ok' else 'err:%x' % v for k, v in plan) or '-'


def run_case(img, kind, case, patches=None):
    arm, _, rests, plan, count, stop = case
    if arm == 'normalTpsl' and rests is None:
        return normal_tpsl_arm(img, kind, plan, count, stop, patches)
    if arm == 'normalTpsl':
        return normal_tpsl(img, kind, rests, plan, stop, patches)
    return position_tpsl(img, kind, plan, count, stop, patches)


def derive(img):
    out = []
    for kind in ('perp', 'spot'):
        for case in CASES:
            try:
                got, called, placed = run_case(img, kind, case)
            except (Fail, X.Halt, X.EvidenceError, X.Panicked) as e:
                raise Fail('%s %s %s: %s' % (kind, case[0], case[1], e))
            rows_ = case[4] + case[5] + (1 if case[0] == 'normalTpsl' and case[2] is not None else 0)
            out.append((kind, case[0], case[1], '-' if case[2] is None else str(case[2]), str(rows_),
                        plan_text(case[3]), str(placed), ','.join(got) or '-', called))
    return out


def table(results):
    return ('kind\tgrouping\tcase\trests\trows\tplacements\tplaced\titems\tcalls\n'
            + ''.join('\t'.join(r) + '\n' for r in results))


CONTROLS = [  # (name, kind, patch, (grouping, case))
    ('perp xor al, 2 at 0x2c2b42f', 'perp', {0x2c2b430: 0x02}, ('normalTpsl', 'two children, parent filled')),
    ('spot xor al, 2 at 0x2c2b7fb', 'spot', {0x2c2b7fc: 0x02}, ('normalTpsl', 'two children, parent rests')),
    ('perp parent byte +0x50 at 0x2c2a66b', 'perp', {0x2c2a66f: 0xc0}, ('normalTpsl', 'two children, parent rests')),
    ('spot parent byte +0x50 at 0x2c2ac40', 'spot', {0x2c2ac44: 0xc0}, ('normalTpsl', 'two children, parent rests')),
    ('perp direct tag 2 at 0x2c29a4d', 'perp', {0x2c29a51: 0x02}, ('positionTpsl', 'two orders')),
    ('spot direct tag 2 at 0x2c29ee6', 'spot', {0x2c29eea: 0x02}, ('positionTpsl', 'two orders')),
    ('perp jne -> je after positionTpsl placement 0x2c29c83', 'perp', {0x2c29c84: 0x84}, ('positionTpsl', 'three orders')),
    ('perp jne -> je after the parent placement 0x2c2a54f', 'perp', {0x2c2a550: 0x84}, ('normalTpsl', 'parent fails, two children')),
    ('spot jne -> je after the parent placement 0x2c2ab2d', 'spot', {0x2c2ab2e: 0x84}, ('normalTpsl', 'parent fails, no child')),
    ('perp empty-group word 0x6f at 0x2c2991b', 'perp', {0x2c29920: 0x6f}, ('normalTpsl', 'no parent row')),
    ('spot first-row tag check cmp 3 at 0x2c29d6f', 'spot', {0x2c29d73: 0x03}, ('normalTpsl', 'parent row has tag 2')),
    ('spot positionTpsl empty-group word 0x6f at 0x2c2a852', 'spot', {0x2c2a857: 0x6f}, ('positionTpsl', 'no rows')),
]


def checks(img, results):
    expected = {(r[0], r[1], r[2]): (r[7], r[8]) for r in results}
    by_name = {(c[0], c[1]): c for c in CASES}
    need(len(by_name) == len(CASES), 'cases must be unique per grouping')
    log, accepted = [], []
    for name, kind, patch, case in CONTROLS:
        try:
            got, called, _ = run_case(img, kind, by_name[case], patch)
            same = (','.join(got) or '-', called) == expected[(kind,) + case]
            verdict = 'ACCEPTED' if same else 'rejected: %s' % ','.join(got)
        except (Fail, X.Halt, X.EvidenceError, X.Panicked) as e:
            verdict = 'rejected: stops (%s)' % str(e)[:60]
        if verdict == 'ACCEPTED':
            accepted.append(name)
        log.append('control %-55s %s' % (name, verdict))
    return log, accepted


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    img = X.Image(data)
    facts = static_facts(img)
    results = derive(img)
    path = HERE / 'vectors.tsv'
    if args.write:
        path.write_text(table(results))
    need(path.read_text() == table(results), 'vectors.tsv differs from the derived table')
    log = ['input %s %s' % (BINARY.relative_to(ROOT), PIN)]
    for key, value in sorted(facts.items()):
        log.append('%s:' % key)
        log += ['  %s: %s' % (k, v) for k, v in value.items()]
    log.append('vectors: %d rows (%d cases x perp, spot)' % (len(results), len(CASES)))
    ctl, accepted = checks(img, results)
    log += ctl
    log.append('controls %d rejected %d accepted' % (len(ctl) - len(accepted), len(accepted)))
    print('\n'.join(log))
    if accepted:
        raise SystemExit('corruption accepted: %s' % accepted)


if __name__ == '__main__':
    main()
