#!/usr/bin/env python3
"""RE-009 #3910: run the three #115 rayon Vec collectors 0x231e880, 0x231ef30 and 0x231eb90 as target code.

Each function is `Vec<T>::from_par_iter` of rayon 1.10.0 (collect_extended with par_extend and
vec_append inlined) over an `IndexMap::par_iter().filter_map(F)`. The two 779-byte bodies collect
80-byte rows and are called by the special snapshot builders (0x273bbdd, 0x273bded); the 913-byte
body collects 48-byte rows. Offline interpretation with the shared tools/x86_115.py (unmodified);
the node is never executed and nothing touches a network.

Hooks replace only: the rayon bridge helper (it returns a prepared LinkedList<Vec<T>>, and its
arguments are checked), the WORKER_THREAD_STATE accessor 0x5bbd780 and global_registry (a fake
registry with a chosen thread count), the jemalloc entry points (a bump allocator that checks every
sized free), memcpy and the panic entries. RawVec reserve 0x231e050 with finish_grow 0x231dc90 and
the LinkedList drop 0x2e4bdc0 run as target code. Results are compared with a Python reference of
rayon's vec_append and LengthSplitter, and with rust.tsv, written by model.rs (the same vec_append
over std LinkedList, built with rustc 1.95.0, no dependencies).

    python3 -B research/work-items/RE-009-i3910-par-collect/verify.py [--write]
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
WORKER_STATE, NODE = 0x5BBD780, 0x28
# entry: (FDE end, row size, bridge helper, direct rel32 call targets in the body)
FUNCS = {
    0x231E880: (0x231EB8B, 0x50, 0x29FA060, [0x5BBD780, 0x29FA060, 0x231E050, 0x2E4BDC0, 0x231E050, 0x22FC5B0,
                                             0x2E4BDC0, 0x2E4BDC0, 0x22FC5B0, 0x63F0A50]),
    0x231EF30: (0x231F23B, 0x50, 0x29FB190, [0x5BBD780, 0x29FB190, 0x231E050, 0x2E4BDC0, 0x231E050, 0x22FC5B0,
                                             0x2E4BDC0, 0x2E4BDC0, 0x22FC5B0, 0x63F0A50]),
    0x231EB90: (0x231EF21, 0x30, 0x29FC240, [0x5BBD780, 0x29FC240, 0x231E050, 0x231E050, 0x2304910, 0x2E4BB60,
                                             0x2304910, 0x63F0A50, 0x2E4BB60, 0x2304910, 0x63F0A50]),
}
NATIVE = {  # run as target code: exact FDE extents
    "RawVec reserve (do_reserve_and_handle)": (0x231E050, 0x231E0DE),
    "finish_grow": (0x231DC90, None),
    "LinkedList<Vec<80-byte row>> drop": (0x2E4BDC0, 0x2E4BEA3),
}
CALLERS = {0x273BBDD: 0x231EF30, 0x273BDED: 0x231E880}  # special snapshot builders (RE-009 part-storage-01)
SLOTS = {  # .got RELATIVE slot -> (link-time target, role)
    0x64DF480: (0x6355830, "malloc"),
    0x64DF590: (0x63577F0, "mallocx"),
    0x64DF588: (0x635A7A0, "realloc"),
    0x64DF580: (0x635A790, "rallocx"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64E4E70: (0x5BBC210, "global_registry"),
}
PANIC_SLOTS = {0x64DF520: "add-overflow", 0x64DF498: "reserve-error", 0x64DF490: "capacity-overflow",
               0x64DF4C0: "panic-in-cleanup"}
IMPORTS = {0x64DF508: "memcpy"}
SUM_LOCATION = (0x642D728, ("library/core/src/iter/traits/accum.rs", 204, 1))
SPLIT_LOCATIONS = {  # helper: (Location slot, decoded) of the slice split_at panic in each bridge helper
    0x29FA060: 0x6453040, 0x29FB190: None, 0x29FC240: None,
}
# Static facts: (address, raw bytes, meaning); the 0x231ef30 twin differs from 0x231e880 only in rel32 fields.
FACTS = [
    (0x231E894, "48c744242800000000", "Vec::new(): cap 0"),
    (0x231E89D, "48c744243008000000", "Vec::new(): dangling pointer 8"),
    (0x231E8E2, "480510010000", "worker thread: registry at +0x110"),
    (0x231E8FD, "488b8808020000", "registry thread count at +0x208"),
    (0x231E906, "4983feff", "len == usize::MAX gives one minimum split"),
    (0x231E910, "480f47c8", "cmova: splits = max(threads, len / usize::MAX)"),
    (0x231E91D, "41b801000000", "LengthSplitter min 1"),
    (0x231E96E, "488d4e18", "list node next at +0x18"),
    (0x231E972, "48035610", "sum of chunk lengths (node Vec len at +0x10)"),
    (0x231E976, "73e8", "jae: no carry continues; carry panics (accum.rs:204:1)"),
    (0x231E9EC, "48c7432000000000", "pop_front: new head prev = None"),
    (0x231EA1A, "be28000000", "node freed with size 0x28"),
    (0x231EA32, "0f809a000000", "jo: popped cap == isize::MIN is None"),
    (0x231EAAF, "41b850000000", "reserve element size 0x50"),
    (0x231EB1F, "41b850000000", "reserve element size 0x50 (total)"),
    (0x231EDC0, "41b830000000", "0x231eb90: reserve element size 0x30"),
]
MUTANTS = {
    "sum overflow not checked (jae -> jmp)": {0x231E976: 0xEB},
    "splits = min (cmova -> cmovb)": {0x231E912: 0x42},
    "LengthSplitter min 2": {0x231E91F: 0x02},
    "node size 0x20 freed": {0x231EA1B: 0x20},
    "reserve elem size 0x48": {0x231EB21: 0x48},
    "registry count at +0x200": {0x231E900: 0x00},
}

H = x.HEAP_BASE
OUT, INPUT, CELL, WORKER, ARC, GLOBAL, SLICE = (H + 0x100, H + 0x140, H + 0x180, H + 0x200, H + 0x400,
                                                 H + 0x800, H + 0x900)
BUMP = H + 0x10000
ZST_REF = 0x0


def pattern(fn, chunk, index, size):
    seed = (fn ^ chunk * 0x9E3779B1 ^ index * 0x85EBCA77) & 0xFFFFFFFF
    return bytes((seed >> (8 * (i % 4)) ^ i * 31) & 0xFF for i in range(size))


def fnv(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & U64
    return h


# Scenarios: chunk list as (len, cap) pairs, registry thread count (worker present?), producer slice length.
CHUNKS = [
    (), ((0, 0),), ((1, 1),), ((3, 3),), ((4, 4),), ((5, 8),), ((0, 4), (2, 2)), ((2, 2), (0, 0), (3, 7)),
    ((1, 1), (1, 1), (1, 1), (1, 1), (1, 1)), ((7, 7), (9, 16), (0, 3), (4, 4)), ((0, 0), (0, 5), (0, 0)),
    ((12, 12), (1, 2), (20, 32), (3, 3), (0, 1), (6, 6)),
]
REGISTRY = ((True, 1), (True, 8), (False, 3), (False, 0), (True, 0))
LENGTHS = (0, 1, 7, 1000, U64)
OVERFLOW = [((1 << 63, 0), (1 << 63, 0)), ((U64, 0), (1, 0)), ((5, 0), (U64 - 4, 0), (0, 0))]


def scenarios():
    for i, chunks in enumerate(CHUNKS):
        worker, threads = REGISTRY[i % len(REGISTRY)]
        yield chunks, worker, threads, LENGTHS[i % len(LENGTHS)]
    for worker, threads in REGISTRY:
        for n in LENGTHS:
            yield ((2, 3), (1, 1)), worker, threads, n


def reference(fn, size, chunks):
    total = sum(n for n, _ in chunks)
    if total > U64:
        return "panic add-overflow"
    data = b"".join(pattern(fn, c, i, size) for c, (n, _) in enumerate(chunks) for i in range(n))
    cap = max(total, 4) if total else 0
    return "len=%d cap=%d fnv=%016x" % (total, cap, fnv(data))


class Run:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        relative = self.relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        roles = {"malloc": self.malloc, "mallocx": self.mallocx, "realloc": self.realloc, "rallocx": self.rallocx,
                 "sdallocx": self.sdallocx, "global_registry": self.global_registry}
        hooks = {}
        for slot, (target, role) in SLOTS.items():
            assert relative[slot] == target, hex(slot)
            hooks[target] = roles[role]
        for slot, label in PANIC_SLOTS.items():
            hooks[relative[slot]] = self.panic(label)
        for index, (slot, label) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * index
            m.memory.statics[slot] = mark
            hooks[mark] = self.memcpy
        calls = {WORKER_STATE: self.worker_state}
        for _, (_, _, helper, _) in FUNCS.items():
            calls[helper] = self.helper
        m.slots, m.calls = hooks, calls
        hooked = frozenset(hooks) | frozenset(calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    def alloc(self, size, align=16):
        at = (self.bump + align - 1) & ~(align - 1)
        self.bump = (at + max(size, 1) + 15) & ~15
        if self.bump > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("bump allocator exhausted")
        self.live[at] = size
        return at

    @staticmethod
    def panic(label):
        def hook(m):
            raise x.Halt("panic " + label)
        return hook

    def malloc(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def mallocx(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI], 1 << m.regs[x.RSI])

    def grow(self, m, align):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        if old not in self.live:
            raise x.Halt("realloc of an unknown block %#x" % old)
        new = self.alloc(size, align)
        m.memory.put_bytes(new, m.memory.bytes_at(old, min(size, self.live[old])))
        del self.live[old]
        m.regs[x.RAX] = new

    def realloc(self, m):
        self.grow(m, 16)

    def rallocx(self, m):
        self.grow(m, 1 << m.regs[x.RDX])

    def sdallocx(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        if self.live.get(at) != size:
            self.bad_frees.append((at, size, self.live.get(at)))
        self.live.pop(at, None)
        self.frees += 1

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def worker_state(self, m):
        assert m.regs[x.RDI] == 0, "LocalKey accessor called with an initial value"
        m.regs[x.RAX] = CELL

    def global_registry(self, m):
        self.global_calls += 1
        m.regs[x.RAX] = GLOBAL

    def helper(self, m):
        mem, sp = m.memory, m.regs[x.RSP]
        stack = [mem.read(sp + 8 * i, 8) for i in (1, 2, 3)]
        self.helper_args = (m.regs[x.RSI], m.regs[x.RDX] & 0xFF, m.regs[x.RCX], m.regs[x.R8], m.regs[x.R9], *stack)
        self.capture = mem.read(stack[1], 8)  # &F: the closure capture copied from input word 2
        out, prev, head = m.regs[x.RDI], 0, 0
        nodes = []
        for c, (n, cap) in enumerate(self.chunks):
            node = self.alloc(NODE, 8)
            if cap:
                buf = self.alloc(cap * self.size, 8)
                for i in range(n):
                    mem.put_bytes(buf + i * self.size, pattern(self.fn, c, i, self.size))
            else:
                buf = 8
            for k, v in enumerate((cap, buf, n, 0, prev)):
                mem.write(node + 8 * k, 8, v)
            if prev:
                mem.write(prev + 0x18, 8, node)
            head = head or node
            prev = node
            nodes.append(node)
        mem.write(out, 8, head)
        mem.write(out + 8, 8, prev)
        mem.write(out + 16, 8, len(self.chunks))

    def collect(self, fn, chunks, worker, threads, n):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        self.fn, self.size, self.chunks = fn, FUNCS[fn][1], chunks
        self.bump, self.live, self.bad_frees, self.frees, self.global_calls = BUMP, {}, [], 0, 0
        self.helper_args = None
        mem = m.memory
        mem.write(CELL, 8, WORKER if worker else 0)
        mem.write(WORKER + 0x110, 8, ARC)
        mem.write(GLOBAL, 8, ARC)
        mem.write(ARC + 0x208, 8, threads)
        mem.put_bytes(INPUT, struct.pack("<QQQ", SLICE, n, 0xC1C1C1C1C1C1C1C1))
        try:
            result = m.run(fn, {x.RDI: OUT, x.RSI: INPUT})
        except x.Halt as e:
            if str(e).startswith("panic "):
                return str(e), None
            raise
        assert result == OUT
        cap, ptr, length = (mem.read(OUT + 8 * i, 8) for i in range(3))
        data = mem.bytes_at(ptr, length * self.size) if length else b""
        # helper arguments: len, migrated, splits, min, producer slice, its len, &F (copied capture), &ZST
        got = self.helper_args
        splits = max(threads, 1 if n == U64 else 0)
        assert got[0] == n and got[1] == 0 and got[2] == splits and got[3] == 1, got
        assert got[4] == SLICE and got[5] == n, got
        assert self.capture == 0xC1C1C1C1C1C1C1C1, "F is not the copied capture word"
        assert self.global_calls == (0 if worker else 1)
        expect_live = {ptr: cap * self.size} if cap else {}
        if self.live != expect_live:
            raise x.Halt("allocations left: %r, expected %r" % (self.live, expect_live))
        if self.bad_frees:
            raise x.Halt("mismatched frees %r" % self.bad_frees)
        assert self.frees == len(chunks) + sum(1 for _, c in chunks if c), "frees %d" % self.frees
        if not cap:
            assert ptr == 8
        return "len=%d cap=%d fnv=%016x" % (length, cap, fnv(data)), got


def check_static(image):
    rel = image.relative()
    for va, raw, meaning in FACTS:
        off = image.offset(va)
        got = bytes(image.blob[off:off + len(raw) // 2]).hex()
        assert got == raw, "%#x %s: %s != %s" % (va, meaning, got, raw)
    for fn, (end, _, _, calls) in FUNCS.items():
        assert image.exact_fde(fn) == (fn, end), hex(fn)
        found = []
        for row in x.decode_range(image, fn, end):
            if row.op == "call" and getattr(row, "target", None) is not None:
                found.append(row.target)
        assert found == calls, (hex(fn), [hex(t) for t in found])
    a = bytes(image.blob[image.offset(0x231E880):image.offset(0x231E880) + 779])
    b = bytes(image.blob[image.offset(0x231EF30):image.offset(0x231EF30) + 779])
    differ = [i for i in range(779) if a[i] != b[i]]
    assert len(differ) == 36, len(differ)
    for name, (start, end) in NATIVE.items():
        fde = image.fde(start)
        assert fde[0] == start and (end is None or fde[1] == end), name
    for site, callee in CALLERS.items():
        off = image.offset(site)
        assert image.blob[off] == 0xE8
        assert (site + 5 + struct.unpack_from("<i", image.blob, off + 1)[0]) & U64 == callee
    assert image.location(SUM_LOCATION[0], rel) == SUM_LOCATION[1]
    split = image.location(SPLIT_LOCATIONS[0x29FA060], rel)
    assert split[0].endswith("rayon/src/slice/mod.rs") and split[1:] == (843, 40), split
    return len(differ), split


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA256
    image = x.load_image()
    differ, split = check_static(image)
    print(SHA256, "facts", len(FACTS), "functions", len(FUNCS), "twin rel32 bytes", differ,
          "helper split Location", "%s:%d:%d" % (split[0][split[0].index("rayon/"):], *split[1:]))
    run = Run(image)
    lines, scen = [], []
    for fn, (_, size, _, _) in FUNCS.items():
        for chunks, worker, threads, n in scenarios():
            got, _ = run.collect(fn, chunks, worker, threads, n)
            ref = reference(fn, size, chunks)
            if got != ref:
                raise SystemExit("%#x %r: target %s != reference %s" % (fn, chunks, got, ref))
            lines.append("%#x\t%d\t%s\t%d\t%d\t%s\t%s" % (fn, size, ";".join("%d/%d" % c for c in chunks) or "-",
                                                       worker, threads, n, got))
        for chunks in OVERFLOW:
            got, _ = run.collect(fn, chunks, True, 2, 4)
            assert got == "panic add-overflow", (hex(fn), chunks, got)
            lines.append("%#x\t%d\t%s\t1\t2\t4\t%s" % (fn, size, ";".join("%d/%d" % c for c in chunks), got))
    text = "# fn\trow\tchunks (len/cap)\tworker\tthreads\tslice len\tresult (target = reference)\n" + "\n".join(lines) + "\n"
    out = PACKET / "vectors.tsv"
    if args.write:
        out.write_text(text)
    assert out.read_text() == text, "vectors.tsv differs"
    print("vectors", len(lines), "target instructions covered", len(run.m.seen))
    layouts = sorted({(line.split("\t")[0], line.split("\t")[1], line.split("\t")[2]) for line in lines
                      if "panic" not in line})
    ltext = "".join("\t".join(k) + "\n" for k in layouts)
    if args.write:
        (PACKET / "layouts.tsv").write_text(ltext)
    assert (PACKET / "layouts.tsv").read_text() == ltext, "layouts.tsv differs"
    model = {}
    for line in (PACKET / "rust.tsv").read_text().splitlines():
        if not line.startswith("#"):
            fn, size, chunks, result = line.split("\t")
            model[(fn, size, chunks)] = result
    assert sorted(model) == layouts, "rust.tsv does not cover layouts.tsv"
    compared = 0
    for line in lines:
        f = line.split("\t")
        if "panic" not in line:
            assert model[(f[0], f[1], f[2])] == f[6], ("Rust model differs", f, model[(f[0], f[1], f[2])])
            compared += 1
    print("Rust vec_append model equals the target for", compared, "vectors over", len(model), "layouts")
    for name, patch in MUTANTS.items():
        mutant, diverged = Run(image, patch), 0
        for chunks, worker, threads, n in scenarios():
            try:
                got, _ = mutant.collect(0x231E880, chunks, worker, threads, n)
            except (x.Halt, AssertionError):
                got = None
            diverged += got != reference(0x231E880, 0x50, chunks)
        for chunks in OVERFLOW:
            try:
                got, _ = mutant.collect(0x231E880, chunks, True, 2, 4)
            except (x.Halt, AssertionError):
                got = None
            diverged += got != "panic add-overflow"
        assert diverged, name
        print("mutant rejected: %-40s %d vectors differ" % (name, diverged))


if __name__ == "__main__":
    main()
