#!/usr/bin/env python3
"""RE-009 #3910: run the #115 block range scan 0x2698000 over a fixed store and many queries.

Offline interpretation with the shared tools/x86_115.py (unmodified). The node is never executed
and nothing touches a network. Each query calls 0x2698000(out, &reader, &query) as target code
together with its key builders 0x26990d0 / 0x2697f20 / 0x231fef0, the pair-vector grow_one
0x5963570 with finish_grow 0x5963650, the row projection 0x231bc30 and the pair iterator drop
0x28262a0. Hooks replace only the jemalloc entry points (a bump allocator that checks every sized
free), the libc imports, the eleven RocksDB C entry points (a sorted in-memory key list), the
value decoder 0x26985d0 (it writes Ok rows or Err values with error tags 0..4) and the panic
entries. The projected rows are compared with a Python reference of the scan rule and with the
Rust model's output (rust-scan.tsv, written by probe.sh from src/node115-db/archive-block).

    python3 -B research/work-items/RE-009-i3910-archive-scan/verify.py [--write]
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
SCAN = 0x2698000
ROW, PAIR = 0x3E0, 0x3E8
U64 = (1 << 64) - 1
FDES = {  # functions that run as target code (exact FDE extents)
    "range scan": (0x2698000, 0x26985CC),
    "key builder": (0x26990D0, 0x26991C1),
    "key prefix": (0x2697F20, 0x2698000),
    "segment concat": (0x231FEF0, 0x2320078),
    "grow_one scan pairs": (0x5963570, 0x59635D4),
    "finish_grow": (0x5963650, 0x5963739),
    "row projection": (0x231BC30, 0x231BE32),
    "pair iterator drop": (0x28262A0, 0x2826362),
}
SLOTS = {  # .got RELATIVE slot -> (link-time target, role); targets as in RE-011 fee-history packets
    0x64DF480: (0x6355830, "malloc"),
    0x64DF590: (0x63577F0, "mallocx"),
    0x64DF588: (0x635A7A0, "realloc"),
    0x64DF580: (0x635A790, "rallocx"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64E61A0: (0x5D34C90, "read options create"),
    0x64E5BB8: (0x5D34520, "iterator create"),
    0x64E5BB0: (0x5D34840, "seek"),
    0x64E5BA8: (0x5D34890, "seek for prev"),
    0x64E20A8: (0x5D34810, "valid"),
    0x64E20B0: (0x5D34900, "key"),
    0x64E20B8: (0x5D34920, "value"),
    0x64E50E0: (0x5D348E0, "next"),
    0x64E50D0: (0x5D348F0, "prev"),
    0x64E50A8: (0x5D347E0, "iterator destroy"),
    0x64E5B88: (0x5D34D20, "read options destroy"),
}
NATIVE_SLOTS = {0x64E61A8: 0x5963570}  # grow_one for the (u64, row) pairs runs as target code
PANIC_SLOTS = {0x64DF498: "alloc-error", 0x64DF490: "capacity-overflow", 0x64DF4C0: "panic-in-cleanup",
               0x64DF830: "null-iterator"}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF9F8: "bcmp", 0x64DFB50: "memcmp"}
DECODER, ROW_DROP = 0x26985D0, 0x2781840

# Static facts the vectors exercise: (address, raw bytes, meaning).
FACTS = [
    (0x2698021, "4c39fa", "cmp rdx, r15: start against end"),
    (0x2698024, "771f", "ja: start > end gives the empty result"),
    (0x269802D, "0fb630", "movzx esi, byte [rax]: limit Option tag"),
    (0x2698040, "4084ce", "test sil, cl: Some(limit) with limit == 0 gives the empty result"),
    (0x2698055, "0fb64020", "movzx eax, byte [rax+0x20]: reverse flag"),
    (0x2698146, "c644240dff", "reverse: stop ordering Less (-1)"),
    (0x2698187, "c644240d01", "forward: stop ordering Greater (+1)"),
    (0x2698244, "4d29e5", "sub r13, r12: key length minus prefix length (jb: shorter key ends the scan)"),
    (0x26982AD, "3a4c240d", "cmp cl, [rsp+0xd]: key.cmp(far) against the stop ordering"),
    (0x26982B1, "0f8482010000", "je: equal ordering ends the scan"),
    (0x26982F7, "4983fd08", "cmp r13, 8: only an 8-byte suffix is decoded"),
    (0x2698305, "490fcf", "bswap r15: big-endian height"),
    (0x2698344, "4983fd02", "cmp r13, 2: decoder Err tag"),
    (0x26983D3, "4969ffe8030000", "imul rdi, r15, 0x3e8: pair stride"),
    (0x2698404, "4c3b7c2468", "cmp r15, [rsp+0x68]: pushed rows against the limit"),
    (0x2698409, "7215", "jb: continue while len < limit"),
    (0x26984C4, "e86737c8ff", "call 0x231bc30: project the pairs to rows"),
]
# Byte patches whose effect must show in the vectors (mutation controls).
MUTANTS = {
    "start == end empty (ja -> jae)": {0x2698024: 0x73},
    "reverse stop Greater": {0x269814A: 0x01},
    "stop on not-equal (je -> jne)": {0x26982B2: 0x85},
    "7-byte suffix decoded": {0x26982FA: 0x07},
    "limit off by one (jb -> jbe)": {0x2698409: 0x76},
    "decoder Err not skipped (jne -> jmp)": {0x2698348: 0xEB},
}

H = x.HEAP_BASE
OUT, READER, QUERY, PREFIX, ARC = H + 0x100, H + 0x140, H + 0x180, H + 0x200, H + 0x240
VTABLE, DBMEM, BUMP = H + 0x300, H + 0x1000, H + 0x10000
DBH, READOPTS, ITER, DROPMARK = 0xD8D8D8D8D8000000, 0xD8D8D8D8D8100000, 0xD8D8D8D8D8200000, 0xFEEF0000
FRAME, SENTINEL = x.STACK_TOP - 0x2000, 0xDEAD0000
P = b"Eb"  # DbKind::EvmBlocks prefix; the scan only copies and compares it


def be(h):
    return h.to_bytes(8, "big")


# The store: key -> ("ok", block number) or ("err", decoder error tag). The Rust probe writes the same
# keys with fixture archives (number n) or undecodable bytes; Err tags only exist in the emulation.
STORE = [
    (b"Ea" + be(5), ("ok", 90)),
    (P, ("ok", 91)),
    (P + be(0), ("ok", 10)),
    (P + be(1), ("err", 2)),
    (P + be(2), ("ok", 12)),
    (P + bytes(6) + b"\x03", ("ok", 13)),
    (P + be(3), ("ok", 23)),
    (P + be(4), ("ok", 14)),
    (P + be(4) + b"\x01", ("ok", 15)),
    (P + be(5), ("err", 4)),
    (P + be(6), ("ok", 16)),
    (P + be(7), ("err", 0)),
    (P + be(8), ("err", 3)),
    (P + be(9), ("err", 1)),
    (P + be(10), ("ok", 20)),
    (P + be(0x100), ("ok", 17)),
    (P + be(U64 - 1), ("ok", 18)),
    (P + be(U64), ("ok", 19)),
    (b"Ec" + be(0), ("ok", 92)),
]
BOUNDS = (0, 1, 3, 4, 5, 9, 10, 0xFF, 0x100, U64 - 1, U64)
LIMITS = (None, 0, 1, 2, 3, 5)


def queries():
    for start in BOUNDS:
        for end in BOUNDS:
            for reverse in (False, True):
                for limit in LIMITS:
                    yield start, end, reverse, limit


def reference(store, start, end, reverse, limit):
    """The scan rule: bounds, prefix, ordering stop, 8-byte suffix, decoder Ok, limit."""
    if start > end or limit == 0:
        return []
    low, high = P + be(start), P + be(end)
    store = sorted(store)
    keys = [k for k, _ in store]
    if reverse:
        pos, far, stop = max((i for i, k in enumerate(keys) if k <= high), default=-1), low, -1
    else:
        pos, far, stop = next((i for i, k in enumerate(keys) if k >= low), len(keys)), high, 1
    rows = []
    while 0 <= pos < len(store):
        k, (kind, value) = store[pos]
        if not k.startswith(P):
            break
        if (k > far) - (k < far) == stop:
            break
        if len(k) - len(P) == 8 and kind == "ok":
            rows.append(value)
            if limit is not None and len(rows) >= limit:
                break
        pos += -1 if reverse else 1
    return rows


class Run:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        roles = {
            "malloc": self.malloc, "mallocx": self.mallocx, "realloc": self.realloc,
            "rallocx": self.rallocx, "sdallocx": self.sdallocx,
            "read options create": self.ro_create, "iterator create": self.it_create,
            "seek": self.seek, "seek for prev": self.seek_prev, "valid": self.valid,
            "key": self.key, "value": self.value, "next": self.next, "prev": self.prev,
            "iterator destroy": self.it_destroy, "read options destroy": self.ro_destroy,
        }
        hooks = {}
        for slot, (target, role) in SLOTS.items():
            assert relative[slot] == target, hex(slot)
            hooks[target] = roles[role]
        for slot, target in NATIVE_SLOTS.items():
            assert relative[slot] == target, hex(slot)
        for slot, label in PANIC_SLOTS.items():
            hooks[relative[slot]] = self.panic(label)
        for index, (slot, label) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * index
            m.memory.statics[slot] = mark
            hooks[mark] = {"memcpy": self.memcpy, "memmove": self.memcpy, "bcmp": self.compare,
                           "memcmp": self.compare}[label]
        hooks[DROPMARK] = self.anyhow_drop
        calls = {DECODER: self.decode, ROW_DROP: self.halt("row drop")}
        m.slots, m.calls = hooks, calls
        hooked = frozenset(hooks) | frozenset(calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    # -- state ------------------------------------------------------------------------------
    def fresh(self, store):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        self.bump, self.live, self.frees, self.bad_frees = BUMP, {}, [], []
        self.events, self.errors, self.anyhow, self.pos = [], [], [], None
        memory = m.memory
        memory.put_bytes(PREFIX, P)
        for i, value in enumerate((len(P), PREFIX, len(P), ARC)):
            memory.write(READER + 8 * i, 8, value)
        memory.write(READER + 0x20, 8, 0)
        memory.put_bytes(ARC, bytes(0x48))
        memory.write(ARC, 8, 1)
        memory.write(ARC + 8, 8, 1)
        memory.write(ARC + 0x40, 8, DBH)
        memory.write(VTABLE, 8, DROPMARK)
        self.db, at = [], DBMEM
        for k, (kind, value) in sorted(store):
            v = (b"OK" if kind == "ok" else b"ER") + value.to_bytes(8, "big")
            memory.put_bytes(at, k)
            memory.put_bytes(at + len(k), v)
            self.db.append((k, v, at, at + len(k)))
            at = (at + len(k) + len(v) + 15) & ~15

    def alloc(self, size, align=16):
        at = (self.bump + align - 1) & ~(align - 1)
        self.bump = (at + max(size, 1) + 15) & ~15
        if self.bump > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("bump allocator exhausted")
        self.live[at] = size
        return at

    # -- runtime hooks ----------------------------------------------------------------------
    def panic(self, label):
        def hook(m):
            raise x.Halt("panic: " + label)
        return hook

    @staticmethod
    def halt(reason):
        def hook(m):
            raise x.Halt(reason)
        return hook

    def malloc(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def mallocx(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI], 1 << m.regs[x.RSI])

    def grow(self, m, align):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        if old not in self.live:
            raise x.Halt("realloc of an unknown block %#x" % old)
        previous = self.live[old]
        self.events.append("realloc %#x->%#x" % (previous, size))
        if size <= previous:
            self.live[old] = size
            m.regs[x.RAX] = old
            return
        new = self.alloc(size, align)
        if previous:
            m.memory.put_bytes(new, m.memory.bytes_at(old, previous))
        del self.live[old]
        m.regs[x.RAX] = new

    def realloc(self, m):
        self.grow(m, 16)

    def rallocx(self, m):
        self.grow(m, 1 << m.regs[x.RDX])

    def sdallocx(self, m):
        at, size = m.regs[x.RDI], m.regs[x.RSI]
        self.frees.append((at, size))
        if self.live.get(at) != size:
            self.bad_frees.append((at, size, self.live.get(at)))
        self.live.pop(at, None)

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def compare(self, m):
        count = m.regs[x.RDX]
        left = m.memory.bytes_at(m.regs[x.RDI], count) if count else b""
        right = m.memory.bytes_at(m.regs[x.RSI], count) if count else b""
        m.regs[x.RAX] = (left > right) - (left < right) & 0xFFFFFFFF

    def anyhow_drop(self, m):
        obj = m.regs[x.RDI]
        self.anyhow.append(obj)
        if self.live.pop(obj, None) is None:
            raise x.Halt("anyhow drop of an unknown object %#x" % obj)

    def decode(self, m):
        out = m.regs[x.RDI]
        raw = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        value = int.from_bytes(raw[2:10], "big")
        memory = m.memory
        if raw[:2] == b"OK":
            row = bytearray(b"\x5a") * ROW
            struct.pack_into("<QQ", row, 0, value & 1, value)   # row word 0 is 0 or 1 (Err is 2)
            memory.put_bytes(out, bytes(row))
            return
        self.errors.append(value)
        memory.put_bytes(out, bytes(b"\xc3") * 0x28)
        memory.write(out, 8, 2)
        memory.write(out + 8, 8, value)
        if value == 2:
            obj = self.alloc(0x18)
            memory.write(obj, 8, VTABLE)
            memory.write(out + 0x10, 8, obj)
        elif value >= 3:
            text = self.alloc(5)
            memory.put_bytes(text, b"error")
            for i, word in enumerate((5, text, 5)):
                memory.write(out + 0x10 + 8 * i, 8, word)

    # -- RocksDB raw iterator over self.db ---------------------------------------------------
    def ro_create(self, m):
        m.regs[x.RAX] = READOPTS

    def it_create(self, m):
        assert (m.regs[x.RDI], m.regs[x.RSI]) == (DBH, READOPTS)
        self.pos = None
        m.regs[x.RAX] = ITER

    def seek(self, m):
        assert m.regs[x.RDI] == ITER
        target = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        self.events.append("seek " + target.hex())
        self.pos = next((i for i, row in enumerate(self.db) if row[0] >= target), len(self.db))

    def seek_prev(self, m):
        assert m.regs[x.RDI] == ITER
        target = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        self.events.append("seek_for_prev " + target.hex())
        self.pos = max((i for i, row in enumerate(self.db) if row[0] <= target), default=-1)

    def valid(self, m):
        assert m.regs[x.RDI] == ITER
        m.regs[x.RAX] = int(0 <= self.pos < len(self.db))

    def key(self, m):
        assert m.regs[x.RDI] == ITER and 0 <= self.pos < len(self.db)
        k, _, at, _ = self.db[self.pos]
        m.memory.write(m.regs[x.RSI], 8, len(k))
        m.regs[x.RAX] = at

    def value(self, m):
        assert m.regs[x.RDI] == ITER and 0 <= self.pos < len(self.db)
        _, v, _, at = self.db[self.pos]
        m.memory.write(m.regs[x.RSI], 8, len(v))
        m.regs[x.RAX] = at

    def next(self, m):
        assert m.regs[x.RDI] == ITER
        self.pos += 1

    def prev(self, m):
        assert m.regs[x.RDI] == ITER
        self.pos -= 1

    def it_destroy(self, m):
        assert m.regs[x.RDI] == ITER
        self.events.append("iterator destroy")

    def ro_destroy(self, m):
        assert m.regs[x.RDI] == READOPTS
        self.events.append("read options destroy")

    # -- one query ----------------------------------------------------------------------------
    def scan(self, store, start, end, reverse, limit):
        self.fresh(store)
        m = self.m
        m.memory.put_bytes(QUERY, struct.pack("<QQQQQ", limit is not None, 0x5A5A if limit is None else limit, start, end,
                                              int(reverse)))
        result = m.run(SCAN, {x.RDI: OUT, x.RSI: READER, x.RDX: QUERY})
        assert result == OUT
        cap, ptr, length = (m.memory.read(OUT + 8 * i, 8) for i in range(3))
        rows = []
        for i in range(length):
            tag, number = struct.unpack_from("<QQ", m.memory.bytes_at(ptr + i * ROW, 16))
            assert tag == number & 1, "row word 0"
            rows.append(number)
        expect_live = {ptr: cap * ROW} if cap else {}
        if self.live != expect_live:
            raise x.Halt("allocations left: %r, expected %r" % (self.live, expect_live))
        if self.bad_frees:
            raise x.Halt("mismatched frees %r" % self.bad_frees)
        if len(self.anyhow) != self.errors.count(2):
            raise x.Halt("anyhow drops %r for errors %r" % (self.anyhow, self.errors))
        seeks = [e for e in self.events if e.startswith("seek")]
        if start <= end and limit != 0:
            target = ("seek_for_prev " + (P + be(end)).hex()) if reverse else ("seek " + (P + be(start)).hex())
            assert seeks == [target], seeks
            ffi = [e for e in self.events if not e.startswith("realloc")]
            assert ffi[-2:] == ["iterator destroy", "read options destroy"], self.events
            # 0x231bc30 shrinks the reused pair buffer to whole rows: cap * 0x3e8 -> (cap * 0x3e8 / 0x3e0) * 0x3e0
            shrinks = [e for e in self.events if e.startswith("realloc")]
            if cap:
                old, new = (int(v, 16) for v in shrinks[-1].split()[1].split("->"))
                assert old % PAIR == 0 and old // ROW == cap and new == cap * ROW, shrinks
        else:
            assert not self.events, self.events
        return rows, len(self.errors)


def fmt(rows):
    return ",".join(str(r) for r in rows) or "-"


def query_text(start, end, reverse, limit):
    return "%x\t%x\t%d\t%s" % (start, end, int(reverse), "-" if limit is None else limit)


def check_facts(image):
    for va, raw, meaning in FACTS:
        off = image.offset(va)
        got = bytes(image.blob[off:off + len(raw) // 2]).hex()
        assert got == raw, "%#x %s: %s != %s" % (va, meaning, got, raw)
    for name, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA256
    image = x.load_image()
    check_facts(image)
    print(SHA256, "facts", len(FACTS), "FDEs", len(FDES))
    run = Run(image)
    lines, errors_seen, nonempty = [], 0, 0
    for q in queries():
        rows, errors = run.scan(STORE, *q)
        ref = reference(STORE, *q)
        if rows != ref:
            raise SystemExit("target %r != reference %r for %r" % (rows, ref, q))
        errors_seen += errors
        nonempty += bool(rows)
        lines.append(query_text(*q) + "\t" + fmt(rows))
    text = "# start\tend\treverse\tlimit\trows (block numbers; target 0x2698000 = reference)\n" + "\n".join(lines) + "\n"
    out = PACKET / "vectors.tsv"
    if args.write:
        out.write_text(text, encoding="utf-8")
    assert out.read_text(encoding="utf-8") == text, "vectors.tsv differs"
    print("queries", len(lines), "non-empty", nonempty, "decoder errors dropped", errors_seen,
          "target instructions covered", len(run.m.seen))
    rust = PACKET / "rust-scan.tsv"
    model = [line for line in rust.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    stored = [line.split()[2:] for line in rust.read_text(encoding="utf-8").splitlines() if line.startswith("# store ")]
    assert stored == [[k.hex(), kind] + ([str(v)] if kind == "ok" else []) for k, (kind, v) in STORE], \
        "probe store differs from STORE"
    assert model == lines, "Rust model output differs from the target vectors"
    print("Rust model BlockReader::scan rows equal the target rows for all", len(model), "queries")
    for name, patch in MUTANTS.items():
        mutant, diverged = Run(image, patch), 0
        for q in queries():
            try:
                rows, _ = mutant.scan(STORE, *q)
            except (x.Halt, AssertionError):
                rows = None
            diverged += rows != reference(STORE, *q)
        assert diverged, name
        print("mutant rejected: %-40s %d queries differ" % (name, diverged))


if __name__ == "__main__":
    main()
