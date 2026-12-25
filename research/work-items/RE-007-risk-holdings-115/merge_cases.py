"""Read full result rows from the #115 two-pass merge on small wrapped deques."""
# SPDX-License-Identifier: MIT
from collections import Counter
import itertools
import struct

from debit_cases import x, need, ENTRY, SEARCH, INSERT, SHIFT, MIN, MAX, MASK

START, CLONE, REMOVE, MERGE, PUT = 0x4205f50, 0x45802d0, 0x3ce5cf0, 0x448b9d0, 0x3cd9410
REAL = (CLONE, REMOVE, SEARCH, SHIFT, MERGE, PUT, ENTRY, INSERT)
OUT, A, B, DEST, SRC, TEMP = (x.HEAP_BASE + 0x1000*j for j in range(6))
EDGES = (MIN, 0, -1, 1, MAX, -40, 0, 17)
VALUES = (MASK, 0, 1, MAX, 5, 201, MASK-1, 13)
CAP = 32


def pairs(n, off, right):
    # Independent encoding of the inputs used in merge_fixture.rs. The expected
    # result, including the unmodified bytes of the header and tail, comes from
    # interpreting the node's instructions.
    rows = {}
    for i in range(off, off+n):
        key = (MASK-i, i, (1 << 63)+i, i+10000)[i % 4]
        k = (i//8 if right else i) % 8
        seed = (i & 255) ^ (0x5a if right else 0xe9)
        words = bytes((seed+j) & 255 for j in range(12))
        tail = bytes((seed-j) & 255 for j in range(8))
        rows[key] = struct.pack('<QI12sqqqqQ8s', key, k % 2, words,
                                *(EDGES[(k+j) % 8] for j in range(4)), VALUES[k], tail)
    return dict(sorted(rows.items()))


class Combine(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(REAL)
        rel = image.relative()
        self.memory.statics.update({a: b for a, b in rel.items() if 0x64df000 <= a < 0x64f0000})
        self.slots = {0x6355830: self.alloc, 0x635de30: self.free, 0x4524e40: self.event}
        # Stand-in addresses for the two GLOB_DAT imports.
        for slot in (0x64df508, 0x64df568):
            self.memory.statics[slot] = slot
            self.slots[slot] = self.copy
        self.events = Counter()
        self.merges = 0

    def step(self, row):
        if row.va == MERGE:
            need((self.regs[x.RCX] & 255) == self.flag, "pair flag")
            self.keys.append(self.regs[x.RSI])
            self.merges += 1
        return super().step(row)

    def alloc(self, m):
        need(self.regs[x.RDI] == self.n*72 and self.n and TEMP not in self.owned, "clone layout")
        self.regs[x.RAX] = TEMP
        self.owned[TEMP] = self.n*72

    def free(self, m):
        address, n, flags = (self.regs[k] for k in (x.RDI, x.RSI, x.RDX))
        need(flags == 0 and address in self.owned and self.owned.pop(address) == n, "drop")

    def event(self, m):
        addr = self.regs[x.RSI]
        need(self.regs[x.RDI] == 0 and addr in (0x648ba68, 0x648bb70, 0x648b9d8, 0x648b9c0),
             "pair overflow")
        self.events[hex(addr)] += 1

    def copy(self, m):
        dest, src, n = (self.regs[k] for k in (x.RDI, x.RSI, x.RDX))
        need(n <= 72*CAP, "copy range")
        self.memory.copy(dest, src, n)
        self.regs[x.RAX] = dest

    def account(self, at, base, pairs, count):
        head = CAP - len(pairs)//2 if len(pairs) >= 2 else 0
        self.memory.put_bytes(at, struct.pack('<5Q', CAP, base, head, len(pairs), count))
        for j, row in enumerate(pairs.values()):
            self.memory.put_bytes(base + 72*((head+j) % CAP), row)

    def case(self, n, m, off, count, flag):
        self.memory.reset(0x6000)
        self.flag, self.n = flag, n
        self.keys, self.owned = [], {SRC: CAP*72}
        left, right = pairs(n, 0, False), pairs(m, off, True)
        self.account(A, DEST, left, count)
        self.account(B, SRC, right, MASK if flag else 0)
        self.run(START, {x.RDI: OUT, x.RSI: A, x.RDX: B, x.RCX: flag})
        need(not self.owned and self.keys == sorted(left.keys() & right.keys()), "overlap and drops")
        cap, addr, head, length, active = struct.unpack('<5Q', self.memory.bytes_at(OUT, 40))
        need(cap == CAP and addr == DEST and head < cap and length == len(left.keys() | right.keys()),
             "output dimensions")
        rows = [self.memory.bytes_at(DEST+72*((head+j) % cap), 72) for j in range(length)]
        need([int.from_bytes(r[:8], 'little') for r in rows] == sorted(left.keys() | right.keys()),
             "result keys")
        return active, b''.join(rows).hex()


def check(image):
    replay = Combine(image)
    output = []
    for n, m, off, count, flag in itertools.product((0, 1, 3, 8), (0, 1, 4, 8),
                                                     (0, 1, 3, 8), (0, 1, MASK), (0, 1)):
        active, raw = replay.case(n, m, off, count, flag)
        output.append(f"{n} {m} {off} {count} {flag} {active} {raw or '-'}\n")
    print("combine target", len(output), "cases", replay.merges, "pair calls", dict(replay.events))
    for va in (START, *REAL):
        _, end = image.exact_fde(va)
        print(hex(va), hex(end), sum(va <= pc < end for pc in replay.seen), "interpreted PCs")
    return "".join(output).encode()
