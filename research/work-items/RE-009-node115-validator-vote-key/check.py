"""RE-009. Read node #115 as data and interpret the slot 39 vote-key visitors."""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-009-node115-tracker-map-traversal")]
import x86_115 as X
import emulate as E
from elf_index import unwind_index

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HIGH = 1 << 63
SRC, OUT = E.MAP, X.HEAP_BASE + 0x800
SPARSE = {0x41AED60: 2, 0x41AF100: 3}
GROUP = {0x41AE280: 2, 0x41ADC70: 3, 0x41AD9A0: 4, 0x41AD070: 5}


def require(ok, what):
    if not ok:
        raise ValueError(str(what))


class Trace:
    """Intercept only the aggregation calls. Read their actual staging records."""

    def __init__(self, image):
        self.image = image
        self.rel = image.relative()
        self.cpu = X.Machine(image)
        for runner, n in {**SPARSE, **GROUP}.items():
            self.cpu.calls[runner] = lambda cpu, a=runner, n=n: self.stage(a, n)
        for slot in (E.ALLOC_SLOT, E.FREE_SLOT, E.GROW_SLOT, 0x64DF538):
            self.cpu.memory.statics[slot] = self.rel[slot]
        self.cpu.slots[self.rel[E.ALLOC_SLOT]] = self.alloc
        self.cpu.slots[self.rel[E.FREE_SLOT]] = lambda cpu: None
        self.cpu.slots[self.rel[0x64DF538]] = self.scalar
        self.methods = {}
        self.fdes = set()

    def alloc(self, cpu):
        require(cpu.regs[X.RDI] < 0x10000, "allocation")
        cpu.regs[X.RAX] = E.ARENA

    def read(self, ptr):
        return self.cpu.memory.read(ptr, 8)

    def scalar(self, cpu):
        require(cpu.regs[X.RSI] == OUT + 0x80, "wrong child")
        self.result = self.read(cpu.regs[X.RDI])
        cpu.regs[X.RAX] = E.RESULT

    def method(self, descriptor):
        slot = descriptor + 24
        size, align = self.read(descriptor + 8), self.read(descriptor + 16)
        target = self.rel[slot]
        self.fdes.add(target)
        self.methods[descriptor] = (size, align, target)
        return target

    def stage(self, runner, n):
        cpu = self.cpu
        require(cpu.regs[X.RDI] == OUT, "collector")
        args = cpu.regs[X.RSI]
        if runner in SPARSE:
            entries = [tuple(self.read(args + 24 * i + 8 * j) for j in range(3)) for i in range(n)]
            self.result = [(idx, p - SRC if i < n - 1 else self.read(p), self.method(d))
                           for i, (idx, p, d) in enumerate(entries)]
        else:
            self.result = []
            for i in range(n):
                ptr, count = self.read(args + i * 16), self.read(args + i * 16 + 8)
                require(count <= 128, "list bound")
                items = []
                for j in range(count):
                    p, d = self.read(ptr + 16 * j), self.read(ptr + 16 * j + 8)
                    items.append((p if p >= X.HEAP_BASE and p < X.HEAP_BASE + X.HEAP_SIZE else self.read(p),
                                  self.method(d)))
                self.result.append(items)
        cpu.regs[X.RAX] = E.RESULT

    def run(self, entry, words=(), fill=(), scalar=None):
        self.fdes.add(entry)
        self.result = None
        m = self.cpu.memory
        m.reset(0x1000)
        for i, w in enumerate(words):
            m.write(SRC + i * 8, 8, w)
        for at, b in fill:
            m.put_bytes(at, b)
        if scalar is not None:
            for i, v in enumerate([scalar + 1, OUT + 0x80 - 24 * scalar, scalar + 1]):
                m.write(OUT + i * 8, 8, v)
            m.write(OUT + 0x80, 8, HIGH)
        self.cpu.run(entry, {X.RDI: SRC, X.RSI: OUT})
        require(self.result is not None, ("no aggregation", hex(entry)))
        return self.result


U64, WORD, NAME, TEXT = 0x14199B0, 0x459C960, 0x459C980, 0x4507070
PAIR, ARRAY, MEMBER = 0x3657CE0, 0x46F4970, 0x4734C20
# Slot, byte offset within the 176-byte key, method at descriptor+24.
ARMS = [
    [(0, 8, 0x43DA210)],
    [(1, 8, 0x43DC320)],
    [(2, 8, 0x44FE750)],
    [(3, 8, 0x45005E0)],
    [(4, 32, WORD), (5, 8, TEXT)],
    [(6, 112, WORD), (7, 8, 0x43DA210)],
    [(8, 32, WORD), (9, 8, TEXT)],
    [(10, 8, 0x43CEE00)],
    [(11, 0, 0x43D5AC0)],
    [(12, 8, 0x43D8E10)],
    [(13, 8, 0x43D8E10), (14, 88, 0x4507970)],
    [(15, 64, WORD), (16, 8, 0x442E0B0)],
    [(17, 8, 0x4507A30)],
]
FIELDS = {
    0x43DA210: [(96, WORD), (0, PAIR), (48, ARRAY)],
    0x43DC320: [(120, WORD), (0, PAIR), (48, PAIR), (96, 0x45079A0)],
    0x44FE750: [(144, WORD), (0, NAME), (24, TEXT), (48, PAIR), (96, ARRAY)],
    0x45005E0: [(48, WORD), (56, 0x4507490), (0, PAIR)],
    0x43CEE00: [(0, NAME), (104, 0x43D29F0), (24, PAIR), (72, 0x43D41D0)],
    0x43D5AC0: [(0, 0x43CEE00), (152, 0x45079D0)],
    0x43D8E10: [(0, NAME), (48, 0x43D5B30), (24, NAME)],
    0x442E0B0: [(0, NAME), (24, 0x43D5B30)],
    MEMBER: [(1, 0x3BCCA10), (2, 0x41F8050), (0, 0x1419D40)],
    PAIR: [(0, TEXT), (24, TEXT)],
}


def dispatch(t):
    for tag, fields in enumerate(ARMS):
        for w in ([0, 19, HIGH - 1] if tag == 8 else [HIGH + tag]):
            require(t.run(0x459D000, [w]) == [(9, 0, 0x43D10F0), (15, 5, U64)], ("outer", w))
            require(t.run(0x43D10F0, [w]) == fields + [(18, tag, U64)], ("inner", tag))
    for entry, fields in FIELDS.items():
        require(t.run(entry) == [[(SRC + off, va)] for off, va in fields], hex(entry))
    require(t.run(ARRAY) == [[(SRC, TEXT), (SRC + 24, TEXT)], [(2, U64)]], "fixed array")
    for w in (0, 5, HIGH - 1):
        require(t.run(0x43D29F0, [w]) == [(0, 0, ARRAY), (2, 0, U64)], "two")
    require(t.run(0x43D29F0, [HIGH], scalar=2) == 1, "none")
    require(t.run(0x43D29F0, [HIGH + 1]) == [(1, 8, NAME), (2, 2, U64)], "one")
    for entry, limit in ((0x3BCCA10, 5), (0x45049C0, 7)):
        for tag in range(limit):
            require(t.run(entry, [tag], scalar=0) == tag, (hex(entry), tag))


SHAPES = (1, 11, [1, 1], [5, 7, 11], [[5, 6], [7, 8], [9, 10]])
LISTS = (
    (0x4507970, 0x3D69D80, 56, 0x442E0B0),
    (0x4507A30, 0x3D68EE0, 22, MEMBER),
    (0x45079A0, 0x3D693C0, 48, PAIR),
    (0x45079D0, 0x3D6A250, 152, 0x43CEE00),
)


def tail(t, source, dest):
    lo, hi = t.image.exact_fde(source)
    require(hi - lo == 5 and t.cpu.memory.bytes_at(lo, 5) == b"\xe9" + struct.pack("<i", dest - hi),
            (hex(source), hex(dest)))
    t.fdes.update([source, dest])


def lists(t):
    for stub, method, stride, child in LISTS:
        tail(t, stub, method)
        for n in (0, 1, 2, 7, 17):
            rows = t.run(method, [n + 2, E.BUFFER, n])
            require(rows == [[(E.BUFFER + i * stride, child) for i in range(n)], [(n, U64)]],
                    (hex(method), n, rows))
    layout = dict(parent=0, parent_idx=0x690, len=0x692, edges=0x698)
    require(t.run(0x4507490, [0, 0, 0]) == [[], [(0, U64)]], "empty set")
    for shape in SHAPES:
        tree = E.Tree(shape, layout)
        rows = t.run(0x4507490, [tree.root, tree.height, tree.size], tree.images())
        expect = [(node + 8 + 152 * i, 0x44FE750) for node, i in tree.order]
        require(rows == [expect, [(tree.size, U64)]], ("set", shape))


def maps(t):
    total = 0
    for stub, visitor, iterator, stride, value, width, writer in (
        (0x43D41D0, 0x3C5A430, 0x37C50E0, 32, 0x114, 1, 0x45049C0),
        (0x43D5B30, 0x3C5D4F0, 0x37C3FE0, 48, 0x110, 24, TEXT),
    ):
        tail(t, stub, visitor)
        t.fdes.add(iterator)
        emu = E.Emulator(t.image, visitor, 0x41ADC70, iterator, True)
        layout = E.iterator_layout(t.image, iterator)
        meta = tuple(layout[k] for k in ("parent", "parent_idx", "len", "edges"))
        expect = (0, 0x110, 0x112, 0x120) if width == 1 else (0, 0x218, 0x21A, 0x220)
        require(meta == expect, ("tree fields", meta))

        def check(cap, ptrs):
            keys = [(p, t.method(d)) for p, d in cap["keys"]]
            vals = [(p, t.method(d)) for p, d in cap["values"]]
            require(keys == [(p, 0x43CE3F0) for p, _ in ptrs], "map keys")
            require(vals == [(p, writer) for _, p in ptrs], "map values")
            require([(t.method(d), n) for _, d, n in cap["extra"]] == [(U64, len(ptrs))], "map count")

        for capacity in range(1, 10):
            for head in range(capacity):
                for count in range(capacity + 1):
                    ptrs = [E.BUFFER + stride * ((head + i) % capacity) for i in range(count)]
                    check(emu.run([capacity, E.BUFFER, head, count]), [(p, p + 24) for p in ptrs])
                    total += 1
        for shape in SHAPES:
            tree = E.Tree(shape, layout)
            cap = emu.run([HIGH, tree.root, tree.height, tree.size], tree.images())
            check(cap, [(node + 8 + i * 24, node + value + i * width) for node, i in tree.order])
    return total


def leaves(t):
    m = t.cpu.memory
    vec, buf, dest = OUT + 0x100, E.BUFFER, E.BUFFER + 0x100
    # Interpret the length and byte writes. The external copy is bounded
    # to this synthetic buffer and never resolves any host address.
    def copy(cpu):
        p, r, n = (cpu.regs[i] for i in [X.RDI, X.RSI, X.RDX])
        require(r == buf and p == dest + 9 and n <= 64, "copy arguments")
        m.copy(p, r, n)
        cpu.regs[X.RAX] = p

    matches = [(kind, addend, sym) for slot, kind, addend, sym in t.image.relocations()
               if slot == 0x64DF508]
    require(len(matches) == 1 and matches[0][:2] == (6, 0), "memcpy relocation")
    symbol = t.image.named[".dynsym"]["offset"] + 24 * matches[0][2]
    pos = t.image.named[".dynstr"]["offset"] + struct.unpack_from("<I", t.image.blob, symbol)[0]
    require(t.image.blob[pos:pos + 7] == b"memcpy\0", "copy symbol")
    m.statics[0x64DF508] = 0x64DF508
    t.cpu.slots[0x64DF508] = copy
    t.cpu.real = frozenset([0x141A8C0])
    t.fdes.add(0x141A8C0)

    def append(method, raw, expected):
        t.fdes.add(method)
        m.put_bytes(SRC, raw)
        m.put_bytes(OUT, struct.pack("<QQ", HIGH, vec))
        m.put_bytes(vec, struct.pack("<QQQ", 128, dest, 1))
        m.put_bytes(dest, b"\x17" + b"\xff" * 127)
        t.cpu.run(method, {X.RDI: SRC, X.RSI: OUT})
        require(t.read(vec + 16) == len(expected) + 1, "append length")
        require(m.bytes_at(dest, len(expected) + 2) == b"\x17" + expected + b"\xff", hex(method))

    for writer in (NAME, TEXT, 0x43CE3F0):
        for n in (0, 1, 2, 13, 64):
            data = bytes(range(n))
            m.put_bytes(buf, data)
            append(writer, struct.pack("<QQQ", 74, buf, n), struct.pack("<Q", n) + data)
    for stub, slot, target in [(WORD, 0x64DF538, U64), (0x41F8050, 0x64DF600, 0x141B9B0)]:
        a, b = t.image.exact_fde(stub)
        require(m.bytes_at(a, b - a) == b"\xff\x25" + struct.pack("<i", slot - b)
                and t.rel[slot] == target, hex(stub))
    for method, n in [(U64, 8), (0x1419D40, 1), (0x141B9B0, 20)]:
        raw = bytes(range(97, 129))
        append(method, raw, raw[:n])


def controls(t):
    # Alter isolated copies in the interpreter, never the imported artifact.
    cases = [
        (0x43D1138, 0, 1, 0x43D10F0, [HIGH]),          # first payload slot
        (0x43D1386, 18, 17, 0x43D10F0, [HIGH + 4]),   # final tag slot
        (0x43D13D7, 18, 17, 0x43D10F0, [3]),
        (0x43DA21A, 96, 88, 0x43DA210, []),           # record offset
        (0x46F497F, 24, 16, ARRAY, []),                # second element
        (0x4734C2A, 1, 0, MEMBER, []),                 # member tag
    ]
    for at, old, new, method, words in cases:
        require(t.cpu.memory.read(at, 1) == old, ("old byte", hex(at)))
        expected = t.run(method, words)
        other = Trace(t.image)
        other.cpu.patches[at] = new
        require(other.run(method, words) != expected, ("unchanged", hex(at)))
    return len(cases)


def records(t):
    from fde_extents import eh_frame_records
    sections, index = unwind_index(t.image.blob)
    indexed = {(row["start"], row["fde"]) for row in index}
    _, fdes = eh_frame_records(t.image.blob, sections)
    by_va = {}
    for row in fdes:
        a = row["start"]
        if a in t.fdes and (a, row["fde"]) in indexed:
            require(a not in by_va, ("duplicate FDE", hex(a)))
            by_va[a] = row
    result = ["# artifact " + SHA, "# visitor start, end, FDE, SHA-256"]
    for a in sorted(t.fdes):
        fde = by_va[a]
        lo, hi = t.image.exact_fde(a)
        require(lo == a and hi == fde["end"], hex(a))
        raw = t.cpu.memory.bytes_at(lo, hi - lo)
        result.append(f"body {a:#x} {hi:#x} {fde['fde']:#x} {hashlib.sha256(raw).hexdigest()}")
    result.append("# descriptor, size, alignment, relative target at +24")
    for k, (size, align, va) in sorted(t.methods.items()):
        result.append(f"data {k:#x} {size} {align} {va:#x}")
    return "\n".join(result) + "\n"


def main():
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    t = Trace(image)
    dispatch(t)
    lists(t)
    rings = maps(t)
    leaves(t)
    n = controls(t)
    evidence = records(t)
    require((HERE / "visitors.txt").read_text(encoding="utf-8") == evidence, "visitor inventory changed")
    print("SHA-256", SHA)
    print("13 nested arms, 3 choice tags, 5 member tags, 7 map tags, 10 record layouts, 1 fixed array")
    print("20 vector images,", rings, "ring images,", 3 * len(SHAPES), "nonempty trees, 18 leaf appends")
    print(len(t.fdes), "indexed FDEs,", len(t.methods), "descriptors,", n, "changed-instruction controls")


if __name__ == "__main__":
    main()
