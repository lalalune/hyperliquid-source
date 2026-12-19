#!/usr/bin/env python3
"""RE-010 #3924. Node #115: how the order consumers link the children of a
resting normalTpsl parent. The ordinary consumer 0x2c28f20 calls 0x23dfa20
(perp) or 0x23df180 (spot); the timed consumers 0x5561980 and 0x55650b0 call
0x58edb20 (perp) or 0x58ee320 (spot).

Static part: the FDE extents of the four functions and of the six lookups they
call, the equality of each perp/spot pair outside internal branch
displacements, the oid hash, and in each consumer the only call of each link
function with the instructions that set up its arguments.

Emulated part: tools/x86_115.py runs each function from its entry to its
return on a constructed book: the oid index (an IndexMap whose hashbrown table
the target probes), the slab of resting orders, and the per-user map of orders
kept off the book (sorted VecDeque or BTreeMap at each of its two levels). The
lookups run as target code; only memcmp, the vector growth slot and the
deallocation slot are served by hooks. The result is read back from the
records, and every heap byte the run changed is attributed to a record field.
Corrupted target bytes must change the result. The ELF is read as data and
interpreted; it is never executed.

    python3 -B research/work-items/RE-010-node115-tpsl-parent-link/verify.py [--write]

The default mode requires vectors.tsv to equal the derived table. MIT.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
# Link functions: the ordinary consumer's pair and the pair both timed consumers call.
LINK = {'perp': (0x23dfa20, 0x23e02b6), 'spot': (0x23df180, 0x23dfa16),
        'timed perp': (0x58edb20, 0x58ee311), 'timed spot': (0x58ee320, 0x58eeb11)}
KINDS = tuple(LINK)
CONSUMERS = {0x2c28f20: 0x2c2c46b, 0x5561980: 0x55650a3, 0x55650b0: 0x55687d3}
# Lookups that run as target code (oid index probe, user deque search, oid deque
# search) for the ordinary pair, then for the timed pair.
LOOKUPS = {0x26f5c10: 0x26f5d04, 0x24c6ea0: 0x24c7067, 0x24c68e0: 0x24c6a14,
           0x4ef4010: 0x4ef414f, 0x57f7bd0: 0x57f7d97, 0x57fbf50: 0x57fc084}
CALLEES = {'perp': {0x26f5c10, 0x24c6ea0, 0x24c68e0}, 'timed perp': {0x4ef4010, 0x57f7bd0, 0x57fbf50}}
SLOT_MEMCMP, SLOT_GROW, SLOT_FREE = 0x64dfb50, 0x64e5048, 0x64df4a0
GROW_TARGET, FREE_TARGET = 0x43bbcd0, 0x635de30
UNWIND_RESUME = 0x63f0a50  # landing pad exit, outside every FDE
MEMCMP_MARK = X.MARK_BASE + 0x100
FX = 0xf1357aea2e62a9c5
MASK64 = (1 << 64) - 1
MIN = 1 << 63
H = X.HEAP_BASE
# Argument set-up before each call in 0x2c28f20: the rests byte of the parent's
# placement payload ([rsp+0x370]; byte +0x51 = [rsp+0x3c1], staged at [rsp+0x360] /
# [rsp+0x2f0]), the parent oid (payload +0x38 = [rsp+0x3a8]), the child-oid Vec
# copied from [rsp+0x50..0x68] to [rsp+0x70], the book in rbx and the user at
# [rsp+0x10].
CALL_SITES = {
    'perp': [(0x2c2a66b, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x2c2a673, 'mov byte ptr [rsp + 0x360], al'),
             (0x2c2a712, 'cmp byte ptr [rsp + 0x360], 0'), (0x2c2a71a, 'je 0x2c2b7a8'),
             (0x2c2a720, 'mov rdx, qword ptr [rsp + 0x3a8]'), (0x2c2a728, 'mov rax, qword ptr [rsp + 0x60]'),
             (0x2c2a72d, 'mov qword ptr [rsp + 0x80], rax'), (0x2c2a735, 'movups xmm0, xmmword ptr [rsp + 0x50]'),
             (0x2c2a73a, 'movaps xmmword ptr [rsp + 0x70], xmm0'), (0x2c2a73f, 'lea rcx, [rsp + 0x70]'),
             (0x2c2a744, 'mov rdi, rbx'), (0x2c2a747, 'mov rsi, qword ptr [rsp + 0x10]'),
             (0x2c2a74c, 'call 0x23dfa20')],
    'spot': [(0x2c2ac40, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x2c2ac48, 'mov byte ptr [rsp + 0x2f0], al'),
             (0x2c2acf8, 'cmp byte ptr [rsp + 0x2f0], 0'), (0x2c2ad00, 'je 0x2c2bb73'),
             (0x2c2ad06, 'mov rdx, qword ptr [rsp + 0x3a8]'), (0x2c2ad0e, 'mov rax, qword ptr [rsp + 0x60]'),
             (0x2c2ad13, 'mov qword ptr [rsp + 0x80], rax'), (0x2c2ad1b, 'movups xmm0, xmmword ptr [rsp + 0x50]'),
             (0x2c2ad20, 'movaps xmmword ptr [rsp + 0x70], xmm0'), (0x2c2ad25, 'lea rcx, [rsp + 0x70]'),
             (0x2c2ad2a, 'mov rdi, rbx'), (0x2c2ad2d, 'mov rsi, qword ptr [rsp + 0x10]'),
             (0x2c2ad32, 'call 0x23df180')],
}
# The timed consumers 0x5561980 and 0x55650b0 (same layout, 0x3730 apart) read the
# same payload bytes, stage the rests byte at [rsp+0x1a0] (perp) / [rsp+0x38]
# (spot), copy the Vec from [rsp+0x60..0x78] to [rsp+0x80] and pass the user
# from [rsp].
TIMED_SITES = {
    'timed perp': [(0x556314e, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x5563156, 'mov byte ptr [rsp + 0x1a0], al'),
                   (0x5563203, 'cmp byte ptr [rsp + 0x1a0], 0'), (0x556320b, 'je 0x5563d9b'),
                   (0x5563211, 'mov rdx, qword ptr [rsp + 0x3a8]'), (0x5563219, 'mov rax, qword ptr [rsp + 0x70]'),
                   (0x556321e, 'mov qword ptr [rsp + 0x90], rax'), (0x5563226, 'movups xmm0, xmmword ptr [rsp + 0x60]'),
                   (0x556322b, 'movaps xmmword ptr [rsp + 0x80], xmm0'), (0x5563233, 'lea rcx, [rsp + 0x80]'),
                   (0x556323b, 'mov rdi, rbx'), (0x556323e, 'mov rsi, qword ptr [rsp]'),
                   (0x5563242, 'call 0x58edb20')],
    'timed spot': [(0x55636c9, 'movzx eax, byte ptr [rsp + 0x3c1]'), (0x55636d1, 'mov byte ptr [rsp + 0x38], al'),
                   (0x5563786, 'cmp byte ptr [rsp + 0x38], 0'), (0x556378b, 'je 0x5564263'),
                   (0x5563791, 'mov rdx, qword ptr [rsp + 0x3a8]'), (0x5563799, 'mov rax, qword ptr [rsp + 0x70]'),
                   (0x556379e, 'mov qword ptr [rsp + 0x90], rax'), (0x55637a6, 'movups xmm0, xmmword ptr [rsp + 0x60]'),
                   (0x55637ab, 'movaps xmmword ptr [rsp + 0x80], xmm0'), (0x55637b3, 'lea rcx, [rsp + 0x80]'),
                   (0x55637bb, 'mov rdi, rbx'), (0x55637be, 'mov rsi, qword ptr [rsp]'),
                   (0x55637c2, 'call 0x58ee320')],
}
# Layout read by the function (offsets in bytes).
BOOK_SIZE, SLAB_ENTRY, RECORD = 0x120, 0x110, 0xd8
USER_ELEM, OID_ELEM, USER_VALUE = 0x70, 0xe0, 0x58
# BTreeMap nodes: (leaf size, parent_idx, len); keys/values as read by the target;
# an internal node adds 12 edges after the leaf part.
USER_NODE, OID_NODE = (0x4b0, 0x4ac, 0x4ae), (0x9b0, 0x9a8, 0x9aa)


class Fail(Exception):
    pass


def need(value, why):
    if not value:
        raise Fail(why)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


RIP = re.compile(r'\[rip ([+-]) (0x[0-9a-f]+)\]')


def sweep(img, start, end):
    """(address, mnemonic, operands) with rip-relative operands made absolute."""
    out, at = [], start
    for ins in MD.disasm(bytes(img.blob[img.offset(start):img.offset(end)]), start):
        need(ins.address == at, 'decode gap at %#x' % at)
        nxt = at + ins.size
        ops = RIP.sub(lambda m: '[%#x]' % (nxt + int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)),
                      ins.op_str)
        out.append((at, ins.mnemonic, ops))
        at = nxt
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return out


def pair_equal(img, first, second):
    """Two bodies of one size whose instructions differ only in internal branch
    targets (shifted by the distance between them). Returns (instructions,
    shifted instructions, direct external call targets)."""
    (pa, pe), (sa, se) = first, second
    need(pe - pa == se - sa, 'sizes differ')
    one, two = sweep(img, pa, pe), sweep(img, sa, se)
    need(len(one) == len(two), 'instruction counts differ')
    shifted, external = 0, set()
    for (a, m1, o1), (b, m2, o2) in zip(one, two):
        need(a - pa == b - sa and m1 == m2, 'bodies differ at +%#x' % (a - pa))
        if o1 == o2:
            if m1 == 'call' and o1.startswith('0x'):
                external.add(int(o1, 16))
            continue
        x, y = re.findall(r'0x[0-9a-f]+', o1), re.findall(r'0x[0-9a-f]+', o2)
        need(len(x) == len(y) and re.sub(r'0x[0-9a-f]+', '#', o1) == re.sub(r'0x[0-9a-f]+', '#', o2),
             'operands differ at +%#x' % (a - pa))
        for u, v in zip(x, y):
            u, v = int(u, 16), int(v, 16)
            need(u == v or (pa <= u < pe and u - pa == v - sa), 'operand %#x / %#x at +%#x' % (u, v, a - pa))
        shifted += 1
    return one, shifted, external


def static_facts(img):
    facts = {}
    for va, end in list(LOOKUPS.items()) + list(LINK.values()) + list(CONSUMERS.items()):
        need(img.exact_fde(va) == (va, end), 'FDE of %#x' % va)
    for perp_kind, spot_kind in (('perp', 'spot'), ('timed perp', 'timed spot')):
        (pa, pe), (sa, sb) = LINK[perp_kind], LINK[spot_kind]
        body, shifted, external = pair_equal(img, LINK[perp_kind], LINK[spot_kind])
        need(external == CALLEES[perp_kind] | {UNWIND_RESUME}, 'callees %s' % sorted(map(hex, external)))
        # The oid hash: inlined twice in the ordinary pair, inside the index
        # lookup 0x4ef4010 for the timed pair.
        hashes = []
        for lo, hi in [(pa, pe)] + [(c, LOOKUPS[c]) for c in sorted(CALLEES[perp_kind])]:
            text = [(a, '%s %s' % (m, o)) for a, m, o in sweep(img, lo, hi)]
            hashes += [a for (a, t), (_, u), (_, v) in zip(text, text[1:], text[2:])
                       if t.endswith(', 0xf1357aea2e62a9c5') and u.startswith('imul ') and v.startswith('rol ')
                       and v.endswith(', 0x14')]
        need(len(hashes) == (2 if perp_kind == 'perp' else 1), 'hash sequences %s' % hashes)
        facts['%s / %s' % (perp_kind, spot_kind)] = {
            perp_kind: '%#x..%#x (%d B, %d instructions)' % (pa, pe, pe - pa, len(body)),
            spot_kind: '%#x..%#x (same size and instructions)' % (sa, sb),
            'differences': '%d instructions, internal branch targets only (shifted by %#x)' % (shifted, pa - sa),
            'direct calls': ' '.join('%#x' % c for c in sorted(external)),
            'oid hash (movabs K, imul, rol 0x14)': ' '.join('%#x' % a for a in hashes),
        }
    rel = img.relative()
    need(rel.get(SLOT_GROW) == GROW_TARGET and rel.get(SLOT_FREE) == FREE_TARGET, 'slots')
    need(SLOT_MEMCMP not in rel, 'memcmp slot is an import (GLOB_DAT), not a relative slot')
    sites = {}
    for consumer, end in CONSUMERS.items():
        body = {a: ('%s %s' % (m, o)).strip() for a, m, o in sweep(img, consumer, end)}
        if consumer == 0x2c28f20:
            expect = CALL_SITES
        else:
            shift = consumer - 0x5561980
            inside = lambda m: ('%#x' % (int(m.group(0), 16) + shift)  # noqa: E731
                                if 0x5561980 <= int(m.group(0), 16) < CONSUMERS[0x5561980] else m.group(0))
            expect = {k: [(va + shift, re.sub(r'0x[0-9a-f]{7}', inside, t)) for va, t in v]
                      for k, v in TIMED_SITES.items()}
        for kind, rows in expect.items():
            for va, text in rows:
                need(body.get(va) == text, '%#x is %s' % (va, body.get(va)))
            target = LINK[kind][0]
            calls = [a for a, t in body.items() if t == 'call %#x' % target]
            need(calls == [rows[-1][0]], 'calls of %#x in %#x: %s' % (target, consumer, calls))
            sites['%#x' % consumer] = sites.get('%#x' % consumer, '') + ' %s %#x' % (kind.split()[-1], calls[0])
        others = [t for t in body.values() if any(t == 'call %#x' % LINK[k][0] for k in LINK)]
        need(len(others) == 2, 'link calls in %#x: %s' % (consumer, others))
    facts['call sites (only calls of a link function in each consumer)'] = {k: v.strip() for k, v in sites.items()}
    return facts


# --- book construction ---------------------------------------------------------

USERS = {'A': bytes(range(0x40, 0x54))}
USERS['B'] = USERS['A'][:19] + b'\x60'  # differs from A in the last byte only
USERS['C'] = USERS['A'][:3] + b'\x00' + USERS['A'][4:]  # sorts before A
ORDER = re.compile(r'^(\d+)(?:\^(\d+))?(?:\[([\d;]*)\])?(\*?)$')


def parse_order(text):
    m = ORDER.match(text)
    need(m, 'order token %r' % text)
    kids = [int(c) for c in m.group(3).split(';') if c] if m.group(3) is not None else []
    return {'oid': int(m.group(1)), 'parent': int(m.group(2)) if m.group(2) else None,
            'children': kids, 'tag2': bool(m.group(4))}


def render_order(o):
    out = str(o['oid'])
    if o['parent'] is not None:
        out += '^%d' % o['parent']
    if o['children']:
        out += '[%s]' % ';'.join(str(c) for c in o['children'])
    return out + ('*' if o['tag2'] else '')


def parse_state(text):
    """Tokens: index=OID>SLOT,..  sN=USER:ORDER  sN=vacant  USER=ORDER,..
    users=deque@R|btree|btree2  oids=deque@R|btree|btree2 (layout only)."""
    st = {'index': [], 'slab': {}, 'trig': [], 'users': 'deque@0', 'oids': 'deque@0'}
    for tok in text.split():
        key, _, value = tok.partition('=')
        if key == 'index':
            st['index'] = [tuple(int(x) for x in e.split('>')) for e in value.split(',')]
        elif key in ('users', 'oids'):
            st[key] = value
        elif re.fullmatch(r's\d+', key):
            if value == 'vacant':
                st['slab'][int(key[1:])] = None
            else:
                user, _, order = value.partition(':')
                st['slab'][int(key[1:])] = (user, parse_order(order))
        else:
            need(key in USERS, 'token %r' % tok)
            st['trig'].append((key, [parse_order(o) for o in value.split(',')]))
    return st


def render_state(st):
    out = []
    for slot in sorted(st['slab']):
        e = st['slab'][slot]
        out.append('s%d=%s' % (slot, 'vacant' if e is None else '%s:%s' % (e[0], render_order(e[1]))))
    for user, orders in st['trig']:
        out.append('%s=%s' % (user, ','.join(render_order(o) for o in orders)))
    return ' '.join(out)


def fx(oid):
    h = oid * FX & MASK64
    return (h << 20 | h >> 44) & MASK64


class World:
    def __init__(self, m):
        self.m, self.next, self.records, self.stale_records = m, H + 0x1000, {}, []

    def alloc(self, n, fill=0x5a):
        at = self.next
        self.next += -(-n // 16) * 16 + 16
        need(self.next < H + X.HEAP_SIZE, 'heap')
        self.m.memory.put_bytes(at, bytes([fill]) * n)
        return at

    def w(self, at, n, v):
        self.m.memory.write(at, n, v)

    def vec(self, values, cap=None):
        cap = len(values) if cap is None else cap
        ptr = self.alloc(8 * cap) if cap else 8
        for i, v in enumerate(values):
            self.w(ptr + 8 * i, 8, v)
        return cap, ptr, len(values)

    def record(self, at, order, name):
        """An order record: +0x10/+0x18 parent Option<u64>, +0x30 children Vec<u64>."""
        self.w(at, 4, 0)
        self.w(at + 0x10, 8, 1 if order['parent'] is not None else 0)
        self.w(at + 0x18, 8, order['parent'] or 0)
        cap, ptr, n = self.vec(order['children'])
        for k, v in zip((0x30, 0x38, 0x40), (cap, ptr, n)):
            self.w(at + k, 8, v)
        self.records[name] = (at, order)

    def oid_value(self, at, order, name):
        """A W value: tag 2 puts the record at +8, any other first dword at +0."""
        if order['tag2']:
            self.w(at, 4, 2)
            self.record(at + 8, order, name)
        else:
            self.record(at, order, name)

    def deque(self, keys, elem, rot, put):
        n = len(keys)
        cap = n + 1
        head = rot % cap
        buf = self.alloc(elem * cap)
        for i, k in enumerate(keys):
            put(buf + elem * ((head + i) % cap), i)
        return cap, buf, head, n

    def btree(self, count, node, two, put):
        """Leaf root, or with two levels a root holding the middle key above
        two leaves. node = (leaf size, parent_idx offset, len offset); edges of an
        internal node follow the leaf part. put(node, slot, i) writes entry i."""
        leaf, pidx, length = node
        if not count:
            return 0, 0
        if not two or count < 3:
            root = self.alloc(leaf)
            self.w(root, 8, 0)
            for i in range(count):
                put(root, i, i)
            self.w(root + length, 2, count)
            return root, 0
        mid = count // 2
        root = self.alloc(leaf + 8 * 12)
        self.w(root, 8, 0)
        put(root, 0, mid)
        self.w(root + length, 2, 1)
        for idx, rng in enumerate((range(mid), range(mid + 1, count))):
            child = self.alloc(leaf)
            self.w(child, 8, root)
            self.w(child + pidx, 2, idx)
            for slot, i in enumerate(rng):
                put(child, slot, i)
            self.w(child + length, 2, len(rng))
            self.w(root + leaf + 8 * idx, 8, child)
        return root, 1

    def oid_map(self, at, user, orders, layout):
        """The per-user oid map at V+0x20: sorted VecDeque<(u64, W)> or BTreeMap<u64, W>."""
        orders = sorted(orders, key=lambda o: o['oid'])
        if layout.startswith('deque@'):
            def put(slot, i):
                self.w(slot, 8, orders[i]['oid'])
                self.oid_value(slot + 8, orders[i], '%s:%d' % (user, orders[i]['oid']))
            vals = self.deque(orders, OID_ELEM, int(layout[6:]), put)
        else:
            def put(node, slot, i):
                self.w(node + 8 + 8 * slot, 8, orders[i]['oid'])
                self.oid_value(node + 0x60 + RECORD * slot, orders[i], '%s:%d' % (user, orders[i]['oid']))
            root, height = self.btree(len(orders), OID_NODE, layout == 'btree2', put)
            vals = (MIN, root, height, len(orders))
        for k, v in zip((0, 8, 0x10, 0x18), vals):
            self.w(at + k, 8, v)

    def user_value(self, at, user, orders, layout):
        self.oid_map(at + 0x20, user, orders, layout)

    def stale(self, at, oid):
        """Record bytes of a removed order: no parent, no children."""
        self.w(at, 4, 0)
        self.w(at + 0x10, 8, 0)
        for k, v in zip((0x30, 0x38, 0x40), self.vec([])):
            self.w(at + k, 8, v)
        self.stale_records.append(at)

    def book(self, st, stale_user, stale_oid):
        book = self.alloc(BOOK_SIZE, 0xa5)
        # oid index: IndexMap<u64, usize>, entries {hash, key, value}, hashbrown indices.
        entries = self.alloc(24 * max(1, len(st['index'])))
        for i, (oid, slot) in enumerate(st['index']):
            for k, v in ((0, fx(oid)), (8, oid), (0x10, slot)):
                self.w(entries + 24 * i + k, 8, v)
        buckets = 8
        data = self.alloc(8 * buckets + buckets + 16, 0xff)
        ctrl = data + 8 * buckets
        for i, (oid, _) in enumerate(st['index']):
            h = fx(oid)
            b = next(p % buckets for p in range(h & (buckets - 1), (h & (buckets - 1)) + buckets)
                     if self.m.memory.read(ctrl + p % buckets, 1) == 0xff)
            self.w(ctrl + b, 1, h >> 57)
            self.w(ctrl + buckets + b if buckets >= 16 else ctrl + 16 + b, 1, h >> 57)
            self.w(ctrl - 8 * (b + 1), 8, i)
        for k, v in ((0, max(1, len(st['index']))), (8, entries), (0x10, len(st['index'])), (0x18, ctrl),
                     (0x20, buckets - 1), (0x28, buckets - 1 - len(st['index'])), (0x30, len(st['index']))):
            self.w(book + k, 8, v)
        # slab of resting orders: entry tag dword +0 (2 vacant), record +0x20, user +0xf8.
        slots = 1 + max(st['slab'], default=-1)
        slab = self.alloc(SLAB_ENTRY * max(1, slots))
        for slot in range(slots):
            e = st['slab'].get(slot)
            at = slab + SLAB_ENTRY * slot
            if e is None:  # Vacant: tag 2; the bytes behind it stay as a removed order left them
                self.m.memory.put_bytes(at + 0xf8, USERS[stale_user])
                self.stale(at + 0x20, stale_oid)
                self.w(at, 4, 2)
                continue
            self.w(at, 4, 0)
            self.m.memory.put_bytes(at + 0xf8, USERS[e[0]])
            self.record(at + 0x20, e[1], 's%d:%d' % (slot, e[1]['oid']))
        for k, v in ((0x80, max(1, slots)), (0x88, slab), (0x90, slots)):
            self.w(book + k, 8, v)
        # per-user map of orders off the book, keyed by the 20-byte user.
        users = sorted(st['trig'], key=lambda t: USERS[t[0]])
        layout = st['users']
        if layout.startswith('deque@'):
            def put(slot, i):
                self.m.memory.put_bytes(slot, USERS[users[i][0]])
                self.user_value(slot + 0x18, users[i][0], users[i][1], st['oids'])
            vals = self.deque(users, USER_ELEM, int(layout[6:]), put)
        else:
            def put(node, slot, i):
                self.m.memory.put_bytes(node + 0x3d0 + 20 * slot, USERS[users[i][0]])
                self.user_value(node + 8 + USER_VALUE * slot, users[i][0], users[i][1], st['oids'])
            root, height = self.btree(len(users), USER_NODE, layout == 'btree2', put)
            vals = (MIN, root, height, len(users))
        for k, v in zip((0xe8, 0xf0, 0xf8, 0x100), vals):
            self.w(book + k, 8, v)
        return book

    def read_order(self, name):
        at, order = self.records[name]
        mem = self.m.memory
        tag, value = mem.read(at + 0x10, 8), mem.read(at + 0x18, 8)
        need(tag in (0, 1), '%s parent tag %d' % (name, tag))
        cap, ptr, n = (mem.read(at + k, 8) for k in (0x30, 0x38, 0x40))
        need(n <= cap < 64, '%s children %d of %d' % (name, n, cap))
        return dict(order, parent=value if tag else None, children=[mem.read(ptr + 8 * i, 8) for i in range(n)])


# --- emulation ---------------------------------------------------------------

def machine(img, patches=None):
    m = X.Machine(img, patches)
    m.memory.statics.update(img.relative())
    m.memory.statics[SLOT_MEMCMP] = MEMCMP_MARK
    m.real = frozenset(LOOKUPS)
    m.memory.reset()
    return m


def index_probe(img):
    """Construction check: the target's probe 0x26f5c10, given the hash the link
    function computes (oid * FX, rotated left by 20), finds every entry of a
    constructed index at its entry position and reports an absent oid."""
    m = machine(img)
    world = World(m)
    st = parse_state('index=555>1,777>0,999>2,4242>7,13>5 s0=A:777')
    book = world.book(st, 'A', 777)
    key = world.alloc(8)
    out = []
    for i, (oid, _) in enumerate(st['index'] + [(31337, None)]):
        world.w(key, 8, oid)
        found = m.run(0x26f5c10, {X.RDI: book, X.RSI: fx(oid), X.RDX: key}) & 1
        at = m.regs[X.RDX]
        need((found, at if found else None) == ((1, i) if i < len(st['index']) else (0, None)),
             'probe of %d: %d %#x' % (oid, found, at))
        out.append('%d->%s' % (oid, at if found else 'absent'))
    return ' '.join(out)


def run(img, kind, case, patches=None):
    name, state, user, parent, children, extra = case
    m = machine(img, patches)
    world = World(m)
    log = []

    def memcmp(mm):
        r = mm.regs
        a, b = mm.memory.bytes_at(r[X.RDI], r[X.RDX]), mm.memory.bytes_at(r[X.RSI], r[X.RDX])
        diff = next((x - y for x, y in zip(a, b) if x != y), 0)
        r[X.RAX] = diff & 0xFFFFFFFF

    def grow(mm):
        v = mm.regs[X.RDI]
        cap, ptr = mm.memory.read(v, 8), mm.memory.read(v + 8, 8)
        new = max(4, 2 * cap)
        at = world.alloc(8 * new)
        if cap:
            mm.memory.copy(at, ptr, 8 * cap)
        mm.memory.write(v, 8, new)
        mm.memory.write(v + 8, 8, at)
        log.append('grow')

    def free(mm):
        r = mm.regs
        log.append(('free', r[X.RDI], r[X.RSI], r[X.RDX]))
    m.slots[MEMCMP_MARK], m.slots[GROW_TARGET], m.slots[FREE_TARGET] = memcmp, grow, free
    st = parse_state(state)
    book = world.book(st, user, parent)
    who = world.alloc(0x20)
    m.memory.put_bytes(who, USERS[user])
    cap = len(children) + extra
    vcap, vptr, vlen = world.vec(children, cap)
    arg = world.alloc(0x18)
    for k, v in zip((0, 8, 0x10), (vcap, vptr, vlen)):
        world.w(arg + k, 8, v)
    reads = set()
    plain = m.memory.bytes_at

    def traced(addr, count):
        if book <= addr < book + BOOK_SIZE:
            reads.add((addr - book, count))
        return plain(addr, count)
    m.memory.bytes_at = traced
    before = bytes(m.memory.heap[:world.next - H])
    m.run(LINK[kind][0], {X.RDI: book, X.RSI: who, X.RDX: parent, X.RCX: arg})
    m.memory.bytes_at = plain
    after = bytes(m.memory.heap[:len(before)])
    # Attribute every changed byte of the constructed heap to a record field.
    fields = {}
    for rname, (at, _) in world.records.items():
        fields[(at + 0x10, at + 0x20)] = rname + '.parent'
        fields[(at + 0x30, at + 0x48)] = rname + '.children'
    changed = set()
    for off in (i for i in range(len(before)) if before[i] != after[i]):
        addr = H + off
        hit = [f for (lo, hi), f in fields.items() if lo <= addr < hi]
        hit += ['vacant-slot.%s' % ('parent' if a + 0x10 <= addr < a + 0x20 else 'children')
                for a in world.stale_records if a + 0x10 <= addr < a + 0x48]
        if not hit:  # a children buffer that existed before the run (spare capacity)
            hit = [rname + '.children' for rname, (at, _) in world.records.items()
                   if world.m.memory.read(at + 0x38, 8) <= addr < world.m.memory.read(at + 0x38, 8)
                   + 8 * world.m.memory.read(at + 0x30, 8)]
        need(hit, 'unattributed write at %#x' % addr)
        changed.update(hit)
    frees = [e for e in log if e != 'grow']
    if vcap:
        need(frees == [('free', vptr, 8 * vcap, 0)], 'argument vector free %s' % frees)
    else:
        need(not frees, 'free of an empty vector')
    out = {}
    for slot in sorted(st['slab']):
        e = st['slab'][slot]
        if e is not None:
            st['slab'][slot] = (e[0], world.read_order('s%d:%d' % (slot, e[1]['oid'])))
    st['trig'] = [(u, [world.read_order('%s:%d' % (u, o['oid'])) for o in orders]) for u, orders in st['trig']]
    out['after'] = render_state(st)
    out['writes'] = ' '.join(sorted(changed)) or '-'
    out['calls'] = ' '.join(['grow'] * log.count('grow') + ['free:%d' % (8 * vcap)] * bool(vcap)) or '-'
    return out, reads


P = 777
CASES = [  # (name, state, user, parent, children, spare capacity of the argument)
    ('resting parent, two children off the book', 'index=777>0 s0=A:777 A=101,102', 'A', P, [101, 102], 0),
    ('resting parent, index of three entries', 'index=555>1,777>0,999>2 s0=A:777 s1=A:555 s2=B:999 A=101,102',
     'A', P, [101, 102], 0),
    ('parent off the book', 'A=101,102,777', 'A', P, [101, 102], 0),
    ('parent off the book, tag-2 values', 'A=101*,102,777*', 'A', P, [101, 102], 0),
    ('resting parent of another user', 'index=777>0 s0=B:777 A=101,102,777', 'A', P, [101, 102], 0),
    ('indexed parent slot vacant', 'index=777>0 s0=vacant A=101,102,777', 'A', P, [101, 102], 0),
    ('indexed parent slot out of range', 'index=777>3 s0=A:555 A=101,102,777', 'A', P, [101, 102], 0),
    ('parent missing', 'A=101,102', 'A', P, [101, 102], 0),
    ('user missing', 'index=777>0 s0=A:777 B=101,102', 'A', P, [101, 102], 0),
    ('child already listed', 'index=777>0 s0=A:777[101] A=101,102', 'A', P, [101, 102], 0),
    ('duplicate child in the argument', 'index=777>0 s0=A:777 A=101', 'A', P, [101, 101], 0),
    ('one child missing', 'index=777>0 s0=A:777 A=102', 'A', P, [101, 102], 0),
    ('child resting in the book', 'index=777>0,101>1 s0=A:777 s1=A:101 A=102', 'A', P, [101, 102], 0),
    ('indexed child of another user', 'index=777>0,101>1 s0=A:777 s1=B:101 A=101,102', 'A', P, [101, 102], 0),
    ('child with an earlier parent', 'index=777>0 s0=A:777 A=101^555,102', 'A', P, [101, 102], 0),
    ('three children, parent holds five', 'index=777>0 s0=A:777[1;2;3;4;5] A=101,102,103', 'A', P,
     [101, 102, 103], 0),
    ('no children', 'index=777>0 s0=A:777 A=101,102', 'A', P, [], 0),
    ('no children, spare capacity', 'index=777>0 s0=A:777 A=101,102', 'A', P, [], 2),
    ('parent is its own child', 'index=777>0 s0=A:777 A=101', 'A', P, [777], 0),
    ('three users, B last', 'index=777>0 s0=B:777 C=101,102 A=101,103 B=101,102', 'B', P, [101, 102], 0),
    ('three users, A in the middle', 'index=777>0 s0=A:777 C=101,102 A=101,103 B=101,102', 'A', P, [101, 102], 0),
    ('user btree', 'users=btree index=777>0 s0=A:777 C=101 A=101,102 B=102', 'A', P, [101, 102], 0),
    ('user btree of two levels', 'users=btree2 C=101 A=101,102,777 B=102', 'B', P, [102], 1),
    ('oid btree of two levels', 'oids=btree2 A=5,101,102,200,777,900', 'A', P, [101, 102], 0),
    ('oid btree, tag-2 values', 'oids=btree A=101*,102,777*', 'A', P, [101, 102], 0),
    ('wrapped deques', 'users=deque@2 oids=deque@3 C=1 A=101,102,103,777 B=9', 'A', P, [101, 103], 0),
]


def derive(img):
    rows, reads = [], set()
    for kind in KINDS:
        for case in CASES:
            try:
                out, r = run(img, kind, case)
            except (Fail, X.Halt, X.EvidenceError, X.Panicked) as e:
                raise Fail('%s %s: %s' % (kind, case[0], e))
            reads |= r
            rows.append((kind, case[0], case[1], case[2], str(case[3]), ','.join(map(str, case[4])) or '-',
                         out['after'], out['writes'], out['calls']))
    return rows, reads


def table(rows):
    return ('kind\tcase\tstate\tuser\tparent\tchildren\tafter\twrites\tcalls\n'
            + ''.join('\t'.join(r) + '\n' for r in rows))


def checks(img, rows):
    expected = {(r[0], r[1]): r[6:] for r in rows}
    by_name = {c[0]: c for c in CASES}
    need(len(by_name) == len(CASES), 'case names must be unique')
    log, accepted = [], []
    for name, kind, patch, case in CONTROLS:
        try:
            out, _ = run(img, kind, by_name[case], patch)
            got = (out['after'], out['writes'], out['calls'])
            verdict = 'ACCEPTED' if got == expected[(kind, case)] else 'rejected: %s' % got[0]
        except (Fail, X.Halt, X.EvidenceError, X.Panicked) as e:
            verdict = 'rejected: stops (%s)' % str(e)[:60]
        if verdict == 'ACCEPTED':
            accepted.append(name)
        log.append('control %-58s %s' % (name, verdict[:120]))
    return log, accepted


CONTROLS = [  # (name, kind, patch, case)
    ('perp child parent tag 0 at 0x23e0106', 'perp', {0x23e010a: 0x00}, 'resting parent, two children off the book'),
    ('spot child parent tag 0 at 0x23df866', 'spot', {0x23df86a: 0x00}, 'parent off the book'),
    ('perp child parent read from [rsp+0x28] at 0x23e010e', 'perp', {0x23e0112: 0x28}, 'parent missing'),
    ('spot child parent read from [rsp+0x28] at 0x23df86e', 'spot', {0x23df872: 0x28}, 'child resting in the book'),
    ('perp duplicate test jne -> je at 0x23e01ed', 'perp', {0x23e01ed: 0x74}, 'child already listed'),
    ('spot duplicate test jne -> je at 0x23df94d', 'spot', {0x23df94d: 0x74}, 'duplicate child in the argument'),
    ('perp vacant tag cmp 3 at 0x23dfaf3', 'perp', {0x23dfaf6: 0x03}, 'indexed parent slot vacant'),
    ('perp vacant slot je 0x23dfb3c (off-book map) at 0x23dfaf7', 'perp', {0x23dfaf9: 0x3f, 0x23dfafa: 0x00},
     'indexed parent slot vacant'),
    ('spot user compare cmp eax, 0xfffe at 0x23df288', 'spot', {0x23df289: 0xfe},
     'resting parent, two children off the book'),
    ('perp parent value tag cmp 3 at 0x23e0159', 'perp', {0x23e015b: 0x03}, 'parent off the book, tag-2 values'),
    ('spot child value tag cmp 3 at 0x23df85c', 'spot', {0x23df85e: 0x03}, 'oid btree, tag-2 values'),
    ('spot child user-map variant jne -> je at 0x23df645', 'spot', {0x23df646: 0x84},
     'resting parent, two children off the book'),
    ('index probe compares the value (+0x10) at 0x26f5c8f', 'perp', {0x26f5c93: 0x10},
     'resting parent, index of three entries'),
    ('user search memcmp 16 bytes in 0x24c6ea0', 'spot',
     {0x24c6eda: 0x10, 0x24c6f74: 0x10, 0x24c6fa1: 0x10, 0x24c7004: 0x10, 0x24c702f: 0x10},
     'three users, A in the middle'),
    ('timed perp child parent tag 0 at 0x58ede7c', 'timed perp', {0x58ede80: 0x00}, 'parent missing'),
    ('timed spot child parent tag 0 at 0x58ee67c', 'timed spot', {0x58ee680: 0x00},
     'resting parent, two children off the book'),
    ('timed spot duplicate test jne -> je at 0x58eea4d', 'timed spot', {0x58eea4d: 0x74}, 'child already listed'),
    ('timed perp vacant tag cmp 3 at 0x58edbb2', 'timed perp', {0x58edbb5: 0x03}, 'indexed parent slot vacant'),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    img = X.Image(data)
    facts = static_facts(img)
    probe = index_probe(img)
    rows, reads = derive(img)
    path = HERE / 'vectors.tsv'
    if args.write:
        path.write_text(table(rows))
    need(path.read_text() == table(rows), 'vectors.tsv differs from the derived table')
    log = ['input %s %s' % (BINARY.relative_to(ROOT), PIN)]
    for key, value in sorted(facts.items()):
        log.append('%s:' % key)
        log += ['  %s: %s' % (k, v) for k, v in value.items()]
    log.append('index probe 0x26f5c10 on a constructed 5-entry index: %s' % probe)
    log.append('book fields read (offset:width): %s' % ' '.join('%#x:%d' % r for r in sorted(reads)))
    log.append('vectors: %d rows (%d cases x %s)' % (len(rows), len(CASES), ', '.join(KINDS)))
    same = all(len({r[6:] for r in rows if r[1] == c[0]}) == 1 for c in CASES)
    need(same, 'the four link functions disagree')
    log.append('the four link functions give the same after/writes/calls in every case')
    ctl, accepted = checks(img, rows)
    log += ctl
    log.append('controls %d rejected %d accepted' % (len(ctl) - len(accepted), len(accepted)))
    print('\n'.join(log))
    if accepted:
        raise SystemExit('corruption accepted: %s' % accepted)


if __name__ == '__main__':
    main()
