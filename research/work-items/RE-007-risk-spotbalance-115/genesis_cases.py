"""Interpret the #115 genesis guard with synthetic sorted rings and B-trees."""
# SPDX-License-Identifier: MIT
from collections import Counter
import itertools
import struct
import sys

sys.path.insert(0, "tools")
import x86_115 as x

START, SEARCH, CLONE, DROP = 0x3bfa400, 0x4555b00, 0x391c6a0, 0x39094e0
STATE, MAP, TREE, LEFT, RIGHT, USERS, BATCH, EXISTING, OUT, HEAP = (
    x.HEAP_BASE + i*0x1000 for i in range(10)
)
MSGS = {0x7bafff: ('limit', 38), 0x7bafa2: ('mixed', 93), 0x7bb025: ('member', 162)}
MASK = (1 << 64) - 1
TOKENS = (2, 10, 20)
PROBES = ((), (0,), (1,), (6,), (7,), (12,), (13,), (0, 2, 15), (13, 0, 12),
          (13, 1, 0), (14, 13, 0), (0, 13, 14, 15), (0, 15, 12, 13))


def need(test, why):
    if not test:
        raise ValueError(why)


def account(n):
    # Addresses 13 and 14 differ from listed addresses in exactly one byte.
    if n == 13:
        return bytes([1])*19 + b'\x02'
    if n == 14:
        return b'\x01' + bytes([6])*19
    return bytes([n])*20


class Guard(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset((SEARCH, CLONE, DROP))
        self.memory.statics.update({a: b for a, b in image.relative().items()
                                    if 0x64df000 <= a < 0x64f0000})
        self.memory.statics[0x64dfb50] = 0x64dfb50
        self.slots = {0x6355830: self.alloc, 0x635de30: self.release, 0x64dfb50: self.compare,
                      0x1680c10: self.unwrap, 0x141e251: self.oom}
        self.stats = Counter()

    def compare(self, m):
        a, b, n = (self.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        need(n == 20, "address width")
        left, right = self.memory.bytes_at(a, n), self.memory.bytes_at(b, n)
        self.regs[x.RAX] = ((left > right) - (left < right)) & MASK
        self.stats["memcmp"] += 1

    def alloc(self, m):
        n = self.regs[x.RDI]
        need(n in (232, 328), "B-tree node size")
        self.allocated.append(n)
        self.stats[n] += 1
        if self.fail == len(self.allocated):
            self.regs[x.RAX] = 0
            return
        ptr = HEAP + 0x200*len(self.allocated)
        self.live[ptr] = n
        self.regs[x.RAX] = ptr

    def release(self, m):
        a, n, flags = (self.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        need(a in self.live and self.live.pop(a) == n and not flags, "cloned node release")
        self.stats['releases'] += 1

    def unwrap(self, m):
        need(self.regs[x.RDI] == 0x646f278, "missing root Location")
        raise x.Panicked("root")

    def oom(self, m):
        need(self.regs[x.RDI] == 8 and self.regs[x.RSI] == self.allocated[-1], "allocation failure")
        raise x.Panicked("allocation")

    def write(self, a, fmt, *values):
        self.memory.put_bytes(a, struct.pack('<'+fmt, *values))

    def tree(self, root, ids, parent=0, index=0):
        self.write(root, 'Q', parent)
        self.write(root+0xe4, 'HH', index, len(ids))
        for j, n in enumerate(ids):
            self.memory.put_bytes(root+8+20*j, account(n))

    def scene(self, large, shape):
        if shape == 1:
            self.tree(TREE, [1, 6, 12])
        if shape == 2:
            self.tree(TREE, [6])
            self.tree(LEFT, range(1, 6), TREE, 0)
            self.tree(RIGHT, range(7, 13), TREE, 1)
            self.write(TREE+0xe8, 'QQ', LEFT, RIGHT)
        if large == 2:
            self.write(STATE+0x4f0, 'QQQQ', 1 << 63, MAP, 1, 13)
            self.write(MAP+0x430, 'QQ', MAP+0x500, MAP+0xa00)
            levels = [(MAP, (20,)), (MAP+0x500, (2, 4, 6, 8, 10, 12)),
                      (MAP+0xa00, (21, 22, 24, 26, 28, 30))]
        elif large:
            self.write(STATE+0x4f0, 'QQQQ', 1 << 63, MAP, 0, 3)
            levels = [(MAP, TOKENS)]
        else:
            self.write(STATE+0x4f0, 'QQQQ', 4, MAP, 3, 3)
            levels = [(MAP, TOKENS)]
        for j, (root, keys) in enumerate(levels):
            if large:
                self.write(root, 'Q', MAP if j else 0)
                self.write(root+0x428, 'HH', max(0, j-1), len(keys))
            for i, key in enumerate(keys):
                at = root+8+i*8 if large else root+96*((3+i) % 4)
                self.write(at, 'Q', key)
                value = root+96+88*i if large else at+8
                # Only token 10 has a non-empty blacklist.
                size = (0, 3, 12, 1)[shape] if key == 10 else 0
                self.write(value+64, 'QQQ', TREE if size and shape != 3 else 0,
                           int(size == 12), size)

    def case(self, large, shape, token, probe, other, update, fail=None):
        self.memory.reset(0xa000)
        self.allocated, self.live, self.fail = [], {}, fail
        self.scene(large, shape)
        for i, n in enumerate(probe):
            self.memory.put_bytes(USERS+48*i, account(n) + bytes([0x55+i])*28)
        self.write(EXISTING, 'QQ', 10, 9)
        if update is not None:
            # Length is all that the guard consumes. Payload is opaque here.
            self.write(BATCH, 'QQQ', update, BATCH+24, update)
        before = self.memory.bytes_at(STATE, OUT-STATE)
        try:
            out = self.run(START, {x.RDI: OUT, x.RSI: STATE, x.RDX: token, x.RCX: USERS,
                                   x.R8: len(probe), x.R9: EXISTING},
                           stack=(other, BATCH if update is not None else 0))
        except x.Panicked as err:
            return str(err)
        need(out == OUT and not self.live, "completed guard released all clones")
        need(before == self.memory.bytes_at(STATE, OUT-STATE), "input write")
        tag = self.memory.read(OUT, 2)
        if tag == 0x1a2:
            return "ok"
        ptr, length = struct.unpack('<QQ', self.memory.bytes_at(OUT+8, 16))
        need(tag == 0xee and ptr in MSGS and MSGS[ptr][1] == length, "message layout")
        return MSGS[ptr][0]


def check(image):
    m = Guard(image)
    output, stats = [], Counter()
    for large, shape, token, ids, other, update in itertools.product(
            range(3), range(3), (1, 2, 10, 20, 21), PROBES, (0, 1), (None, 0, 1, 1000, 1001)):
        status = m.case(large, shape, token, ids, other, update)
        stats[status] += 1
        expected_nodes = (0, 1, 3)[shape] if token == 10 and update is None else 0
        need(len(m.allocated) == expected_nodes, "clone path")
        words = ','.join(map(str, ids)) or '-'
        output.append(f"{large} {shape} {token} {words} {other} {update} {status}\n")
    for rep in range(3):
        need(m.case(rep, 3, 10, (), 0, None) == "root", "nonempty without root")
        for i in (1, 2, 3):
            need(m.case(rep, 2, 10, (12,), 0, None, i) == "allocation", "allocation failure")
    print('3 missing-root and 9 allocation-failure controls reached their expected boundaries')
    need(stats == {'ok': 1221, 'limit': 1170, 'mixed': 3375, 'member': 84},
         'changed outcome distribution')
    print('genesis target', len(output), 'cases', dict(stats), dict(m.stats))
    for va in (START, SEARCH, CLONE, DROP):
        _, end = image.exact_fde(va)
        used = sum(va <= pc < end for pc in m.seen)
        need(used > 0, "unused helper")
        print(hex(va), hex(end), used, 'interpreted PCs')
    decoded = x.decode_range(image, START, image.exact_fde(START)[1])
    need(len(decoded) == 225 and all(i.va in m.seen for i in decoded), "validator reachability")
    return ''.join(output).encode()


def controls(image):
    base = Guard(image)
    edits = (
        (0x3bfa42d, 0xe8, 0xe7, (0, 0, 10, (), 0, 1000), 'ok', 'limit'),
        (0x3bfa432, 0x86, 0x82, (2, 2, 10, (7,), 0, 1000), 'mixed', 'limit'),
        (0x3bfa685, 0x84, 0x85, (0, 1, 10, (1,), 0, None), 'member', 'ok'),
        (0x3bfa685, 0x84, 0x85, (2, 2, 10, (0,), 0, None), 'ok', 'member'),
    )
    for pc, before, after, args, want, changed in edits:
        need(image.blob[image.offset(pc)] == before and base.case(*args) == want, "control input")
        need(Guard(image, {pc: after}).case(*args) == changed, "control effect")
        print("rejected", hex(pc), hex(before), hex(after), want, changed)
