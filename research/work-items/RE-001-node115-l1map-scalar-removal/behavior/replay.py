"""Offline scalar L1Map differential replay. Read node #115 as data only."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools"))
import x86_115 as x

INSERT = 0x4dd5560
REMOVE = (0x4ddd300, 0x4ddda90)
RING_ROWS, TREE_ROWS = 0x5b7a1a0, 0x5ba66c0
FDE = {
    INSERT: 1085, REMOVE[0]: 613, REMOVE[1]: 613,
    0x57f47c0: 289, 0x580cf10: 627, 0x57ee100: 271, 0x51d6730: 308,
    0x51d6f00: 308, 0x4d35630: 593, 0x4d1a510: 1928, 0x51f31e0: 263,
    TREE_ROWS: 641, 0x5b86cf0: 641, 0x51db960: 938, 0x5158390: 397,
    0x4c39ea0: 2518, RING_ROWS: 406, 0x4cc8d10: 1632, 0x57fca80: 152,
    0x43bbbf0: 100, 0x43bd550: 233, 0x4f40c30: 276, 0x4f5ed00: 1697,
    0x4c92e20: 692, 0x4c9ee30: 981, 0x4c9b700: 779,
}
RELATIVE = {
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df588: 0x635a7a0,
    0x64e5c48: 0x57fca80, 0x64e66d8: 0x43bbbf0, 0x64e52f8: 0x4f40c30,
}
IMPORTS = {0x64df508: b"memcpy", 0x64df568: b"memmove"}
MAP = x.HEAP_BASE + 0x80
KEY, DEST, ITER = MAP + 0x20, MAP + 0x40, MAP + 0x70
RING, ROOT = MAP + 0x100, MAP + 0x1000
TREE = 1 << 63
MAX = (1 << 64) - 1


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def bindings(image):
    """Accept only exact FDEs and re-read every used relocation."""
    legal = set()
    for start, size in sorted(FDE.items()):
        _, end = image.exact_fde(start)
        require(end == start + size, hex(start))
        legal.update(i.va for i in x.decode_range(image, start, end))
    slots = {}
    for slot, kind, addend, symbol in image.relocations():
        if slot in RELATIVE:
            require((kind, addend, symbol) == (8, RELATIVE[slot], 0), hex(slot))
            slots[slot] = addend
        if slot in IMPORTS:
            pos = image.named[".dynsym"]["offset"] + symbol * 24
            offset, = struct.unpack_from("<I", image.blob, pos)
            name = image.named[".dynstr"]["offset"] + offset
            label = IMPORTS[slot]
            require((kind, addend) == (6, 0) and
                    image.blob[name:name+len(label)+1] == label + b"\0", hex(slot))
            slots[slot] = slot  # sentinel for a resolved external import
    require(slots.keys() == RELATIVE.keys() | IMPORTS.keys(), "missing slot")
    return legal, slots


@dataclass(frozen=True)
class Case:
    n: int
    cap: int
    head: int
    key: int
    high: bool = False

    def rows(self):
        keys = [2*i+1 for i in range(self.n)]
        if self.high:
            keys = sorted([0, TREE-1, TREE, MAX] + keys[4:])
        return [(k, k ^ MAX) for k in keys]

    def input(self, op):
        fields = [op, self.n, self.cap, self.head, self.key, self.key ^ TREE]
        return " ".join(map(str, fields + [v for row in self.rows() for v in row]))


def leaves(n):
    # Pair a minimally occupied leaf with a full-enough neighbor on each
    # side. Their combined length after removal determines steal vs merge.
    if n == 26:
        return [5, 8, 5, 5]
    if n == 30:
        return [8, 5, 7, 7]
    return [(n-3)//4 + int(i < (n-3)%4) for i in range(4)]


def cases():
    for n, cap, head in ((0, 8, 0), (1, 4, 3), (5, 8, 6), (7, 8, 1),
                         (8, 8, 2), (8, 8, 6), (31, 48, 17), (32, 48, 17), (33, 48, 17),
                         (63, 64, 31), (64, 64, 55),
                         (64, 80, 0)):
        for k in sorted({0, 1, 2, n, n+1, max(0, 2*n-1), 2*n, MAX}):
            yield Case(n, cap, head, k)
    for n in (0, 1, 7, 11, 23, 24, 26, 30, 31, 32, 33, 35, 47):
        # Hit all three separators on a two-level tree, as well as leaves.
        keys = {0, 1, 2, max(0, 2*n-1), 2*n, MAX}
        if n > 11:
            for j in (1, 2, 3):
                index = sum(leaves(n)[:j]) + j-1
                keys.update((2*index+1, 2*index+3))
        for k in sorted(keys):
            yield Case(n, 0, 0, k)
    for n, cap, head in ((8, 8, 5), (64, 64, 37), (31, 0, 0), (32, 0, 0), (33, 0, 0)):
        for k in (0, 1, TREE-2, TREE-1, TREE, TREE+1, MAX-1, MAX):
            yield Case(n, cap, head, k, True)


class Replay:
    def __init__(self, image, checked, patches=None):
        self.legal, slots = checked
        self.vm = x.Machine(image, patches)
        self.vm.real = frozenset(FDE)
        self.mem = self.vm.memory
        self.mem.statics.update(slots)
        self.vm.slots.update({0x6355830: self.alloc, 0x635de30: self.free,
                              0x635a7a0: self.grow, 0x64df508: self.memcpy,
                              0x64df568: self.move})
        self.events = Counter()

    def alloc(self, vm):
        size = vm.regs[x.RDI]
        self.cursor = (self.cursor + 15) & ~15
        require(0 < size and self.cursor + size < x.HEAP_BASE + 0x9000, size)
        vm.regs[x.RAX] = self.cursor
        self.live[self.cursor] = size
        self.cursor += size
        self.events["allocate"] += 1

    def free(self, vm):
        ptr, size, flags = (vm.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        require(self.live.pop(ptr) == size and flags == 0, (ptr, size, flags))
        vm.regs[x.RAX] = x.POISON
        self.events["release"] += 1

    def grow(self, vm):
        old, size = vm.regs[x.RDI], vm.regs[x.RSI]
        previous = self.live.pop(old)
        require(size > previous, (size, previous))
        vm.regs[x.RDI] = size
        self.alloc(vm)
        self.mem.copy(vm.regs[x.RAX], old, previous)
        self.events["grow"] += 1

    def memcpy(self, vm):
        dst, src, size = (vm.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        require(abs(dst-src) >= size, ("overlapping memcpy", dst, src, size))
        self.move(vm)

    def move(self, vm):
        dst, src, size = (vm.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        if size:
            self.mem.copy(dst, src, size)
        vm.regs[x.RAX] = dst
        self.events["copy"] += 1

    def words(self, addr, values):
        for i, value in enumerate(values):
            self.mem.write(addr + i*8, 8, value)

    def node(self, addr, rows, parent=0, edge=0):
        self.live[addr] = 192
        self.words(addr, [parent])
        self.mem.write(addr + 0xb8, 2, edge)
        self.mem.write(addr + 0xba, 2, len(rows))
        self.words(addr + 8, [k for k, v in rows])
        self.words(addr + 0x60, [v for k, v in rows])

    def setup(self, case):
        self.mem.reset(0x9000)
        self.cursor, self.live = MAP + 0x2000, {}
        rows = case.rows()
        n = case.n
        self.words(KEY, [case.key])
        if case.cap:
            self.live[RING] = case.cap * 16
            self.words(MAP, (case.cap, RING, case.head, n))
            for i, row in enumerate(rows):
                self.words(RING + 16*((case.head+i) % case.cap), row)
            return
        self.words(MAP, (TREE, ROOT if n else 0, int(n > 11), n))
        if n <= 11:
            if n:
                self.node(ROOT, rows)
            return
        sizes = leaves(n)
        require(5 <= min(sizes) and max(sizes) <= 11, sizes)
        at, separators = 0, []
        for i, size in enumerate(sizes):
            leaf = ROOT + 0x200*(i+1)
            self.words(ROOT + 0xc0 + 8*i, [leaf])
            self.node(leaf, rows[at:at+size], ROOT, i)
            at += size
            if i != 3:
                separators.append(rows[at])
                at += 1
        self.node(ROOT, separators)
        self.live[ROOT] = 288

    def run(self, entry, args):
        vm = self.vm
        vm.xmm[:] = [x.POISON | x.POISON << 64] * 16
        vm.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
        return vm.run(entry, args)

    def trial(self, addr, case):
        self.setup(case)
        key = case.key
        args = {x.RDI: MAP, x.RSI: key if addr == INSERT else KEY}
        if addr == INSERT:
            args[x.RDX] = key ^ TREE
        tag = self.run(addr, args)
        old = self.vm.regs[x.RDX] if tag & 1 else None
        cap, ptr, h, length = struct.unpack("<4Q", self.mem.bytes_at(MAP, 32))
        require(length <= 65, length)
        # Collect after recording the return registers. These are consuming
        # collectors. They may release the input nodes or ring as they go.
        if cap == TREE:
            kind = "L"
            self.words(ITER, [int(bool(ptr)), 0, ptr, h]*2 + [length])
            helper = 0x5b86cf0 if addr == REMOVE[0] else TREE_ROWS
            self.run(helper, {x.RDI: DEST, x.RSI: ITER})
        else:
            kind = "S"
            require(length <= cap and h < max(1, cap), (cap, h, length))
            self.run(RING_ROWS, {x.RDI: DEST, x.RSI: MAP})
        capacity, start, n = struct.unpack("<3Q", self.mem.bytes_at(DEST, 24))
        require(capacity == n == length, (capacity, n, length))
        require(self.live == ({start: n*16} if n else {}), self.live)
        rows = list(struct.iter_unpack("<QQ", self.mem.bytes_at(start, n*16))) if n else []
        return old, kind, rows


def line(result):
    old, kind, rows = result
    fields = ["-" if old is None else str(old), kind, str(len(rows))]
    return " ".join(fields + [str(v) for row in rows for v in row])


def controls(image, checked):
    # Move each cutoff one step either way. Hold point, operation and all
    # qwords fixed. Only the output representation should change.
    for addr, adjust, limit in [(INSERT, 0x34, 32), (INSERT, 0x198, 64),
                                *((entry, 0x42, 32) for entry in REMOVE)]:
        va = addr + adjust
        require(image.blob[image.offset(va)] == limit, hex(va))
        for delta in (-1, 1):
            n = limit + min(delta, 0)
            case = Case(n, 64 if limit == 64 else 0, 0, 0)
            normal = Replay(image, checked).trial(addr, case)
            mutant = Replay(image, checked, {va: limit+delta}).trial(addr, case)
            require(normal[1] != mutant[1] and normal[::2] == mutant[::2], (hex(va), delta))
            print("mutation", hex(va), limit, limit+delta, "n", n, normal[1], mutant[1], flush=True)


    # Redirect the value load to the key lane. Observe wrong data without
    # disturbing cardinality, order, representation or the original return.
    for addr, va in zip(REMOVE, (0x5b86e39, 0x5ba6809)):
        require(image.blob[image.offset(va)] == 0x60, hex(va))
        case = Case(33, 0, 0, 1)
        normal = Replay(image, checked).trial(addr, case)
        mutant = Replay(image, checked, {va: 8}).trial(addr, case)
        require(normal[:2] == mutant[:2] and normal[2] != mutant[2] and
                mutant[2] == [(k, k) for k, _ in normal[2]], hex(va))
        print("mutation", hex(va), "value to key", len(normal[2]), "wrong values", flush=True)


def replay(output):
    image = x.load_image()
    checked = bindings(image)
    runner = Replay(image, checked)
    print("node115", x.SHA256, flush=True)
    inputs, observed, count = [], [], Counter()
    for c in cases():
        for op, entries in [("I", (INSERT,)), ("R", REMOVE)]:
            results = [runner.trial(entry, c) for entry in entries]
            require(results[0] == results[-1], (c, op, "removal disagreement"))
            old, kind, rows = results[0]
            logical = dict(c.rows())
            require(old == logical.get(c.key), (c, op, "return"))
            if op == "I":
                logical[c.key] = c.key ^ TREE
            else:
                logical.pop(c.key, None)
            require(rows == sorted(logical.items()), (c, op, "order"))
            count[(op, "S" if c.cap else "L", kind, "hit" if old is not None else "miss")] += 1
            inputs.append(c.input(op))
            observed.append(line(results[0]))
    require(runner.vm.seen <= checked[0], "path outside checked FDEs")
    output.mkdir(parents=True, exist_ok=True)
    for name, lines in (("input", inputs), ("observed", observed)):
        raw = ("\n".join(lines) + "\n").encode()
        (output / name).write_bytes(raw)
        print(name, len(lines), "sha256", sha256(raw).hexdigest(), flush=True)
    for key, n in sorted(count.items()):
        print(*key, n, flush=True)
    print("steps", runner.vm.steps, "distinct PCs", len(runner.vm.seen), flush=True)
    print("events", *sorted(runner.events.items()), flush=True)
    for start, size in sorted(FDE.items()):
        seen = sorted(pc for pc in runner.vm.seen if start <= pc < start + size)
        require(seen and seen[0] == start, ("unvisited helper", hex(start)))
        print(hex(start), size, "visited instructions", len(seen), flush=True)
    controls(image, checked)


if __name__ == "__main__":
    replay(Path(sys.argv[1]))
