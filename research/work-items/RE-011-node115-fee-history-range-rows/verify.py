#!/usr/bin/env python3
"""RE-011 #3922: bind the #115 fee-history rows to the archive range scan; settle missing blocks.

Offline interpretation with the shared tools/x86_115.py (unmodified). The node is never executed
and nothing touches a network.

* scan    0x2698000..0x26985cc, the blocking range body, runs as target code together with its
          key builders 0x26990d0, 0x2697f20, 0x231fef0, the row projection 0x231bc30 and the pair
          iterator drop 0x28262a0. A Python iterator serves the eleven statically linked RocksDB
          entry points the scan calls through .got (roles inferred from the call sites). The value
          decoder 0x26985d0 (mapped by RE-009) is hooked and returns a synthetic 0x3e0-byte row or
          its failure tag 2.
* reader  0x2a0acc0..0x2a0b327 (Location evm_rpc/src/evm_store.rs:465:39) runs as target code.
          spawn_blocking 0x2b3daa0 and JoinHandle::poll 0x2e4a980 are hooked: the poll runs the
          scan on the reader and bounds captured in the spawned closure, with the query that the
          task runner 0x2b230d0 builds (0x2b232fd and 0x2b23309 clear limit and reverse), and
          returns Ready(Ok(rows)) in the layout the runner stores (word 0 = 0 at 0x2b2357c).
* future  0x2a1fd20..0x2a21c6d (eth_feeHistory) runs from its unresumed state with an explicit
          newest height (selector 5). The typed lookup 0x2a06530, the handle drop 0x29e4c10, the
          captured-input drop 0x29eaf30 and the EthApiError conversion 0x1705060 (slot 0x64e2230)
          are hooked; RE-011-node115-fee-history-request-admission maps tag 9 through 0x1705060 to
          code -32602 and the message `invalid block range`.

    python3 -B research/work-items/RE-011-node115-fee-history-range-rows/verify.py [--write]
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
FUTURE, READER, SCAN = 0x2A1FD20, 0x2A0ACC0, 0x2698000
BODY = 0x2A20B22  # first per-block body instruction, `cmpb $0x0,(%r15)`
ROW, PAIR = 0x3E0, 0x3E8
U64 = (1 << 64) - 1
ERR_WORD, PENDING_WORD = 1 << 63, (1 << 63) + 1
FDES = {
    "fee-history future": (0x2A1FD20, 0x2A21C6D),
    "range reader": (0x2A0ACC0, 0x2A0B327),
    "range scan": (0x2698000, 0x26985CC),
    "value decoder": (0x26985D0, 0x269875E),
    "row projection": (0x231BC30, 0x231BE32),
    "key builder": (0x26990D0, 0x26991C1),
    "key prefix": (0x2697F20, 0x2698000),
    "segment concat": (0x231FEF0, 0x2320078),
    "pair iterator drop": (0x28262A0, 0x2826362),
    "range future drop": (0x29E7380, 0x29E746B),
    "api error drop": (0x29EF330, 0x29EF4B4),
    "range task runner": (0x2B230D0, 0x2B23796),
    "typed lookup": (0x2A06530, 0x2A06707),
    "join poll": (0x2E4A980, 0x2E4AAD5),
    "spawn_blocking": (0x2B3DAA0, 0x2B3DDA3),
    "api error conversion": (0x1705060, 0x170517C),
}
SLOTS = {  # .got RELATIVE slot -> (link-time target, role)
    0x64DF480: (0x6355830, "malloc"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF588: (0x635A7A0, "realloc"),
    0x64DF6E8: (0x141E3A0, "format_inner"),
    0x64E20F0: (0x1697B60, "Arc::drop_slow"),
    0x64E2230: (0x1705060, "EthApiError conversion"),
    0x64E61A8: (0x5963570, "pair vector grow_one"),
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
PANIC_SLOTS = {0x64DF498: "alloc-error", 0x64DF490: "alloc-error", 0x64E1360: "resumed-after-panic",
               0x64E1368: "resumed-after-completion", 0x64DF4C0: "panic-in-cleanup",
               0x64DF830: "null-iterator", 0x64DF770: "message"}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF9F8: "bcmp", 0x64DFB50: "memcmp"}
DIRECT = {  # direct call target -> hooked role
    0x26985D0: "value decoder", 0x2B3DAA0: "spawn_blocking", 0x2E4A980: "JoinHandle::poll",
    0x29B0880: "join_error", 0x230E6E0: "row drop", 0x2A06530: "typed lookup",
    0x29E4C10: "handle drop", 0x29EAF30: "captured input drop",
}
LOCATIONS = {
    0x6444F08: ("evm_rpc/src/evm_store.rs", 465, 39),
    0x6445168: ("db/src/block_reader.rs", 45, 114),
    0x64301C0: ("z_vendor/rocksdb/src/db_iterator.rs", 109, 51),
    0x6444EA8: ("evm_rpc/src/reth_rpc_helpers_copied.rs", 145, 54),
}
LITERALS = {0x6023C9: b"is present"}  # message of the zero-row panic at 0x2a21841
# (address, op, a, b, condition, target): fields the decoder must report.
INSNS = [
    (0x2A200CD, "mov", ("m", x.R13, None, 1, 0x90, False), ("r", x.R12), None, None),  # n
    (0x2A20368, "lea", ("r", x.R8), ("m", x.R13, None, 1, 0x160, False), None, None),
    (0x2A20404, "mov", ("m", x.R13, None, 1, 0x2A8, False), ("r", x.R12), None, None),  # start
    (0x2A2040B, "mov", ("m", x.R13, None, 1, 0x2B0, False), ("r", x.RBP), None, None),  # end
    (0x2A20412, "mov", ("m", x.R13, None, 1, 0x2C0, False), ("r", x.R8), None, None),
    (0x2A20419, "mov", ("m", x.R13, None, 1, 0x2C8, False), ("i", 0), None, None),  # unresumed
    (0x2A20457, "call", None, None, None, READER),             # future polls the range reader
    (0x2A205D0, "cmp", ("r", x.R12), ("m", x.R13, None, 1, 0x90, False), None, None),
    (0x2A205DF, "jcc", None, None, 5, 0x2A20694),              # len != n: drop rows, tag 9
    (0x2A205F6, "imul3", ("r", x.R12), ("r", x.R12), None, ROW),
    (0x2A206BA, "mov", ("r", x.RBP), ("i", 9), None, None),
    (0x2A208AB, "mov", ("m", x.RSP, None, 1, 0xB0, False), ("r", x.RBP), None, None),
    (0x2A20B12, "add", ("r", x.R15), ("i", ROW), None, None),
    (0x2A205E8, "jcc", None, None, 4, 0x2A2182E),              # zero rows: the panic below
    (0x2A2183C, "mov", ("r", x.RSI), ("i", 10), None, None),
    (0x2A0AD1F, "sub", ("r", x.RAX), ("r", x.R14), None, None),  # end - start
    (0x2A0AD42, "mov", ("m", x.RBX, None, 1, 0xE0, False), ("r", x.RAX), None, None),
    (0x2A0ADC4, "mov", ("r", x.R15), ("i", 9), None, None),
    (0x2A0AFD5, "call", None, None, None, 0x2B3DAA0),
    (0x2A0AFFA, "call", None, None, None, 0x2E4A980),
    (0x2A0B01B, "mov", ("m", x.RAX, None, 1, 0, False), ("i", 0x29), None, None),
    (0x2A0B0EC, "cmp", ("r", x.R14), ("m", x.RBX, None, 1, 0xE0, False), None, None),
    (0x2A0B0F3, "jcc", None, None, 5, 0x2A0B10B),
    (0x2A0B0F5, "mov", ("r", x.R15), ("i", 0x28), None, None),
    (0x2A0B103, "mov", ("r", x.R15), ("i", 0x27), None, None),
    (0x2A0B12A, "mov", ("r", x.R15), ("i", 9), None, None),
    (0x2A0B132, "imul3", ("r", x.RSI), ("r", x.R12), None, ROW),
    (0x2B232FD, "mov", ("m", x.RSP, None, 1, 0x100, False), ("i", 0), None, None),
    (0x2B23309, "mov", ("m", x.RSP, None, 1, 0x120, False), ("i", 0), None, None),
    (0x2B23327, "call", None, None, None, SCAN),
    (0x2B2357A, "xor", ("r", x.RAX), ("r", x.RAX), None, None),
    (0x2B2357C, "mov", ("m", x.RSP, None, 1, 0x58, False), ("r", x.RAX), None, None),
    (0x26981C7, "jcc", None, None, 4, 0x2698439),              # invalid after the seek: stop
    (0x2698233, "jcc", None, None, 4, 0x2698439),              # null key pointer: stop
    (0x2698247, "jcc", None, None, 2, 0x2698439),              # key shorter than the prefix: stop
    (0x2698263, "jcc", None, None, 5, 0x2698439),              # prefix differs: stop
    (0x26982B1, "jcc", None, None, 4, 0x2698439),              # key beyond the end bound: stop
    (0x26982E4, "jcc", None, None, 4, 0x2698439),              # null value pointer: stop
    (0x26982F5, "jcc", None, None, 4, 0x2698320),              # empty suffix: skip
    (0x26982FB, "jcc", None, None, 5, 0x2698420),              # suffix length != 8: skip
    (0x2698337, "call", None, None, None, 0x26985D0),
    (0x2698348, "jcc", None, None, 5, 0x269838C),              # decoder tag != 2: keep
    (0x26983D3, "imul3", ("r", x.RDI), ("r", x.R15), None, PAIR),
    (0x26984C4, "call", None, None, None, 0x231BC30),
    (0x231BC93, "lea", ("r", x.R13), ("m", x.RDI, None, 1, PAIR, False), None, None),
    (0x231BC9E, "mov", ("r", x.RDX), ("i", ROW), None, None),
]

FRAME = x.STACK_TOP - 0x2000
SENTINEL, NESTED = 0xDEAD0000, 0xDEAD1000
H = x.HEAP_BASE
OUT, CX, ST, RST = H + 0x0800, H + 0x0900, H + 0x1000, H + 0x1400
HANDLE, ARC, PREFIX, TASK = H + 0x1800, H + 0x2000, H + 0x2100, H + 0x2200
SCANOUT, SREADER, QUERY, STORE, DUMMY = H + 0x2300, H + 0x2340, H + 0x2380, H + 0x2400, H + 0x2480
ERRPTR, DBMEM, BUMP = H + 0x2500, H + 0x40000, H + 0x100000
DBH, READOPTS, ITER = 0xD8D8D8D8D8000000, 0xD8D8D8D8D8100000, 0xD8D8D8D8D8200000
PREFIX_BYTES = b"\x07evm-blocks/"  # synthetic: the scan only compares and copies it
KIND = 0x07
FILL = 0x5A


def synthetic_row(height):
    row = bytearray((height * 31 + i) & 0xFF for i in range(ROW))
    struct.pack_into("<QQQQQQ", row, 0x00, 1, 0x1000 + height, 0, 0, 0, 0)
    struct.pack_into("<QQQQ", row, 0x220, height, 30_000_000, 1000 * height, 1_700_000_000 + height)
    return bytes(row)


def key(height, extra=b"", prefix=PREFIX_BYTES):
    return prefix + height.to_bytes(8, "big") + extra


class Run:
    """One interpreter configuration (optional code patches) and its hook state."""

    def __init__(self, image, patches=None, crafted_reader=False):
        self.image = image
        self.crafted = None
        m = self.m = x.Machine(image, patches or {})
        relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        hooks = {}
        roles = {
            "malloc": self.malloc, "sdallocx": self.sdallocx, "realloc": self.realloc,
            "format_inner": self.format_inner, "Arc::drop_slow": self.drop_slow,
            "EthApiError conversion": self.convert, "pair vector grow_one": self.grow_pairs,
            "read options create": self.ro_create, "iterator create": self.it_create,
            "seek": self.seek, "seek for prev": self.seek_prev, "valid": self.valid,
            "key": self.key, "value": self.value, "next": self.next, "prev": self.prev,
            "iterator destroy": self.it_destroy, "read options destroy": self.ro_destroy,
        }
        for slot, (target, role) in SLOTS.items():
            assert relative[slot] == target, hex(slot)
            hooks[target] = roles[role]
        for slot, label in PANIC_SLOTS.items():
            hooks[relative[slot]] = self.panic(label)
        for index, (slot, label) in enumerate(IMPORTS.items()):
            mark = 0xFEED0000 + 0x100 * index
            m.memory.statics[slot] = mark
            hooks[mark] = {"memcpy": self.memcpy, "memmove": self.memcpy,
                           "bcmp": self.compare, "memcmp": self.compare}[label]
        calls = {0x26985D0: self.decode, 0x2B3DAA0: self.spawn, 0x2E4A980: self.poll,
                 0x29B0880: self.join_error, 0x230E6E0: self.row_drop, 0x2A06530: self.lookup,
                 0x29E4C10: self.handle_drop, 0x29EAF30: self.input_drop}
        assert set(calls) == set(DIRECT)
        if crafted_reader:  # the future's own checks, with the reader's result supplied directly
            calls[READER] = self.crafted_reader
        m.slots, m.calls = hooks, calls
        hooked = frozenset(hooks) | frozenset(calls)

        class Native:
            """Every target runs as target code unless it is hooked."""

            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    # -- case state ---------------------------------------------------------------------------
    def fresh(self, store, polls=("scan",), reader_out=None):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        m.regs = [x.POISON] * 16
        m.xmm = [x.POISON | x.POISON << 64] * 16
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump, self.frees, self.reallocs, self.events = BUMP, [], [], []
        self.drops, self.decoded, self.closures, self.converted = [], [], [], []
        self.polls, self.reader_out, self.pos = list(polls), reader_out, None
        self.scan_rows = None
        memory = m.memory
        memory.put_bytes(PREFIX, PREFIX_BYTES)
        memory.put_bytes(ARC, bytes(0x48))
        memory.write(ARC, 8, 1)
        memory.write(ARC + 8, 8, 1)
        memory.write(ARC + 0x40, 8, DBH)
        memory.write(TASK, 8, 0xCC)
        memory.write(CX, 8, 0)
        self.db, at = [], DBMEM
        for k, v in sorted(store):
            memory.put_bytes(at, k)
            memory.put_bytes(at + len(k), v)
            self.db.append((k, v, at, at + len(k)))
            at = (at + len(k) + len(v) + 15) & ~15

    def alloc(self, size):
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        if self.bump > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("bump allocator exhausted")
        return at

    # -- runtime hooks ------------------------------------------------------------------------
    def panic(self, label):
        def hook(m):
            # The entry behind 0x64df770 takes (message, length, Location) in RDI, RSI, RDX.
            raise x.Panicked((label, m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]))
        return hook

    def malloc(self, m):
        m.regs[x.RAX] = self.alloc(m.regs[x.RDI])

    def sdallocx(self, m):
        self.frees.append((m.regs[x.RDI], m.regs[x.RSI]))

    def realloc(self, m):
        self.reallocs.append((m.regs[x.RDI], m.regs[x.RSI]))
        m.regs[x.RAX] = m.regs[x.RDI]  # an in-place shrink

    def format_inner(self, m):
        text = b"label"
        at = self.alloc(len(text))
        m.memory.put_bytes(at, text)
        for i, value in enumerate((len(text), at, len(text))):
            m.memory.write(m.regs[x.RDI] + 8 * i, 8, value)

    def drop_slow(self, m):
        self.events.append("Arc::drop_slow")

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

    def grow_pairs(self, m):
        vec = m.regs[x.RDI]
        cap, ptr, length = (m.memory.read(vec + 8 * i, 8) for i in range(3))
        new_cap = max(4, 2 * cap)  # std amortized growth, minimum 4 for 1000-byte elements
        new = self.alloc(new_cap * PAIR)
        if length:
            m.memory.put_bytes(new, m.memory.bytes_at(ptr, length * PAIR))
        if cap:
            self.frees.append((ptr, cap * PAIR))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new)

    # -- RocksDB iterator over self.db (sorted (key, value, key_at, value_at)) ----------------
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

    # -- direct-call hooks --------------------------------------------------------------------
    def decode(self, m):
        out = m.regs[x.RDI]
        raw = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        self.decoded.append(raw)
        if raw.startswith(b"OK"):
            m.memory.put_bytes(out, synthetic_row(int.from_bytes(raw[2:10], "big")))
        else:  # failure tag 2, message variant 4 with an empty String
            for i, value in enumerate((2, 4, 0, 1, 0)):
                m.memory.write(out + 8 * i, 8, value)

    def spawn(self, m):
        closure = m.memory.bytes_at(m.regs[x.RDI], 0x38)
        self.closures.append((closure, m.regs[x.RSI]))
        m.regs[x.RAX] = TASK

    def poll(self, m):
        out, handle = m.regs[x.RDI], m.regs[x.RSI]
        assert m.memory.read(handle, 8) == TASK
        kind = self.polls.pop(0)
        if kind == "pending":
            m.memory.write(out, 8, 2)
        elif kind == "join-error":
            m.memory.write(out, 8, 1)
            m.memory.write(out + 8, 8, 0x1234)
            m.memory.write(out + 0x10, 8, 0x5678)
        elif kind == "scan":
            closure, _ = self.closures[-1]
            cap, ptr, length = self.run_scan(closure)
            for i, value in enumerate((0, cap, ptr, length)):
                m.memory.write(out + 8 * i, 8, value)
        else:  # crafted Ready(Ok(word, ptr, len))
            word, count = kind
            ptr = self.alloc(max(count, 1) * ROW)
            for i in range(count):
                m.memory.put_bytes(ptr + i * ROW, synthetic_row(100 + i))
            self.scan_rows = [m.memory.bytes_at(ptr + i * ROW, ROW) for i in range(count)]
            self.scan_vec = (word, ptr, count)
            for i, value in enumerate((0, word, ptr, count)):
                m.memory.write(out + 8 * i, 8, value)

    def run_scan(self, closure):
        """Run 0x2698000 with the closure's reader and bounds, as the task runner calls it."""
        m = self.m
        saved = (list(m.regs), list(m.xmm), (m.cf, m.zf, m.sf, m.of, m.pf), set(m.unsupported_flags))
        m.memory.put_bytes(SREADER, closure[:0x28])
        start, end = struct.unpack_from("<QQ", closure, 0x28)
        query = struct.pack("<QQQQQ", 0, 0x5A5A5A5A5A5A5A5A, start, end, 0)
        m.memory.put_bytes(QUERY, query)
        m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX] = SCANOUT, SREADER, QUERY
        m.regs[x.RSP] = ((m.regs[x.RSP] - 0x400) & ~0xF)
        m.push(NESTED)
        result = execute(m, SCAN, {NESTED})
        if result["outcome"] != "ok":
            raise x.Halt("scan did not return: %r" % (result,))
        assert m.regs[x.RAX] == SCANOUT
        cap, ptr, length = (m.memory.read(SCANOUT + 8 * i, 8) for i in range(3))
        self.scan_rows = [m.memory.bytes_at(ptr + i * ROW, ROW) for i in range(length)]
        self.scan_vec = (cap, ptr, length)
        regs, xmm, flags, unsupported = saved
        m.regs, m.xmm = regs, xmm
        m.cf, m.zf, m.sf, m.of, m.pf = flags
        m.unsupported_flags = unsupported
        return cap, ptr, length

    def join_error(self, m):
        self.events.append("join_error")
        m.regs[x.RAX] = ERRPTR

    def row_drop(self, m):
        self.drops.append(m.regs[x.RDI])

    def lookup(self, m):
        out = m.regs[x.RDI]
        self.events.append("lookup %#x %#x" % (m.regs[x.RSI], m.regs[x.RDX]))
        m.memory.put_bytes(out, bytes(0x89))
        reader = (len(PREFIX_BYTES), PREFIX, len(PREFIX_BYTES), ARC)
        for i, value in enumerate(reader):
            m.memory.write(out + 0x50 + 8 * i, 8, value)
        m.memory.write(out + 0x70, 1, KIND)
        m.memory.put_bytes(out + 0x78, bytes(range(0xC0, 0xD1)))  # the 17 unread bytes

    def handle_drop(self, m):
        self.events.append("handle drop %#x" % m.regs[x.RDI])

    def input_drop(self, m):
        self.events.append("input drop %#x" % m.regs[x.RDI])

    def crafted_reader(self, m):
        tag, count = self.crafted
        out = m.regs[x.RDI]
        ptr = self.alloc(max(count, 1) * ROW)
        for i in range(count):
            m.memory.put_bytes(ptr + i * ROW, synthetic_row(20 + i))
        self.scan_rows = [m.memory.bytes_at(ptr + i * ROW, ROW) for i in range(count)]
        self.scan_vec = (count, ptr, count)
        m.memory.write(out, 1, tag)
        for i, value in enumerate((count, ptr, count, count)):
            m.memory.write(out + 8 + 8 * i, 8, value)

    def convert(self, m):
        self.converted.append(m.memory.bytes_at(m.regs[x.RSI], 0x60))
        m.memory.put_bytes(m.regs[x.RDI], bytes(range(0x80, 0xF8)))


def execute(m, start, stops, limit=2_000_000):
    pc, steps = start, 0
    while pc not in stops:
        steps += 1
        if steps > limit:
            raise x.Halt("step limit")
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        try:
            pc = m.step(row)
        except x.Panicked as stop:
            label, rdi, rsi, rdx = stop.args[0]
            return {"outcome": "panic", "label": label, "site": row.va, "args": (rdi, rsi, rdx)}
    return {"outcome": "ok", "pc": pc, "steps": steps}


SAVED = {reg: 0x1111111111111100 + reg for reg in x.CALLEE_SAVED if reg != x.RSP}


def call(run, entry, args, stops=()):
    m = run.m
    for reg, value in SAVED.items():
        m.regs[reg] = value
    for reg, value in args.items():
        m.regs[reg] = value
    m.regs[x.RSP] = FRAME
    m.push(SENTINEL)
    result = execute(m, entry, {SENTINEL, *stops})
    if result["outcome"] == "ok" and result["pc"] == SENTINEL:
        assert m.regs[x.RSP] == FRAME, "unbalanced stack"
        assert all(m.regs[reg] == value for reg, value in SAVED.items()), "callee-saved register changed"
    return result


def put_future(run, count, newest):
    memory = run.m.memory
    memory.put_bytes(ST, bytes([FILL]) * 0x300)
    memory.write(ST + 0x00, 8, 5)            # selector: explicit block number
    memory.write(ST + 0x08, 8, newest)
    memory.write(ST + 0x10, 8, ERR_WORD)     # reward percentiles: None
    memory.write(ST + 0x28, 8, STORE)
    memory.write(ST + 0x30, 8, DUMMY)
    memory.write(DUMMY, 8, 0xD0D0)
    memory.write(ST + 0x38, 8, count)
    memory.write(ST + 0x2F0, 1, 0)           # unresumed


def panic_text(run, result):
    if result["label"] != "message":
        return "panic %s at %#x" % (result["label"], result["site"])
    text, length, location = result["args"]
    message = bytes(run.m.memory.read(text + i, 1) for i in range(length)).decode()
    path, line, column = run.image.location(location, run.image.relative())
    return "panic %r at %#x %s:%d:%d" % (message, result["site"], path, line, column)


def poll_future(run):
    """One poll of the future; returns a description of its outcome."""
    m = run.m
    m.memory.put_bytes(OUT, bytes([FILL]) * 0x80)
    result = call(run, FUTURE, {x.RDI: OUT, x.RSI: ST, x.RDX: CX}, stops={BODY})
    if result["outcome"] != "ok":
        return panic_text(run, result)
    if result["pc"] == BODY:
        r15, r12 = m.regs[x.R15], m.regs[x.R12]
        count = (r12 - r15) // ROW
        rows = [m.memory.bytes_at(r15 + i * ROW, ROW) for i in range(count)]
        heights = ",".join(str(struct.unpack_from("<Q", row, 0x220)[0]) for row in rows)
        same = run.scan_rows is not None and rows == run.scan_rows and r15 == run.scan_vec[1]
        assert (r12 - r15) % ROW == 0
        return "body rows=%d heights=%s scan-buffer=%s n=%d" % (
            count, heights, "yes" if same else "no", m.memory.read(ST + 0x90, 8))
    word = m.memory.read(OUT, 8)
    state = m.memory.read(ST + 0x2F0, 1)
    if word == PENDING_WORD:
        return "pending state=%d" % state
    assert word == ERR_WORD and state == 1, (hex(word), state)
    assert m.memory.bytes_at(OUT + 8, 0x78) == bytes(range(0x80, 0xF8))
    tag = run.converted[-1][0] if run.converted else None
    return "error tag=%s" % (hex(tag) if tag is not None else "none")


def effects(run):
    """Row drops and frees attributable to the returned rows."""
    if run.scan_rows is None:
        return "rows=none"
    cap, ptr, length = run.scan_vec
    drops = [d for d in run.drops if ptr <= d < ptr + max(cap, 1) * ROW]
    freed = [size for at, size in run.frees if at == ptr]
    return "rows=%d cap=%#x drops=%d freed=%s" % (length, cap, len(drops), ",".join(map(str, freed)) or "-")


def store_of(spec):
    """spec: list of (height, kind) with kind ok | bad | long | other-prefix."""
    rows = []
    for height, kind in spec:
        if kind == "ok":
            rows.append((key(height), b"OK" + height.to_bytes(8, "big")))
        elif kind == "bad":
            rows.append((key(height), b"BAD"))
        elif kind == "long":
            rows.append((key(height, b"\x00"), b"OK" + height.to_bytes(8, "big")))
        elif kind == "other-prefix":
            rows.append((key(height, prefix=b"\x08evm-blocks/"), b"OK" + height.to_bytes(8, "big")))
    return rows


def ok(*heights):
    return [(h, "ok") for h in heights]


FUTURE_CASES = [  # name, count, newest, store
    ("complete-3", 3, 10, ok(8, 9, 10)),
    ("gap-middle", 3, 10, ok(8, 10)),
    ("gap-newest", 3, 10, ok(8, 9)),
    ("gap-oldest", 3, 10, ok(9, 10)),
    ("all-missing", 3, 10, ok(1, 2, 3)),
    ("empty-store", 1, 0, []),
    ("undecodable-middle", 3, 10, ok(8) + [(9, "bad")] + ok(10)),
    ("long-suffix-middle", 3, 10, ok(8) + [(9, "long")] + ok(10)),
    ("neighbours-outside", 3, 10, ok(6, 7, 8, 9, 10, 11, 12)),
    ("other-prefix-after", 3, 10, ok(8, 9, 10) + [(9, "other-prefix")]),
    ("capped-complete", 9, 6, ok(1, 2, 3, 4, 5, 6)),
    ("capped-gap", 9, 6, ok(2, 3, 5, 6)),
    ("near-genesis", 5, 1, ok(0, 1)),
    ("near-genesis-gap", 5, 1, ok(1)),
    ("single", 1, 10, ok(10)),
    ("single-missing", 1, 10, ok(9, 11)),
]


def future_case(run, count, newest, spec, polls=("scan",)):
    run.fresh(store_of(spec), polls=polls)
    put_future(run, count, newest)
    outcomes = []
    while True:
        outcome = poll_future(run)
        outcomes.append(outcome)
        if not outcome.startswith("pending"):
            break
    return " | ".join(outcomes) + " ; " + effects(run)


# Reader 0x2a0acc0 polled directly: state at RST, handle at HANDLE.
READER_CASES = [  # name, start, end, polls, store
    ("complete", 8, 10, ("scan",), ok(8, 9, 10)),
    ("gap", 8, 10, ("scan",), ok(8, 10)),
    ("pending-then-gap", 8, 10, ("pending", "scan"), ok(8, 10)),
    ("join-error", 8, 10, ("join-error",), ok(8, 9, 10)),
    ("ok-word-err-niche", 8, 10, ((ERR_WORD, 0),), []),
    ("ok-word-pending-niche", 8, 10, ((PENDING_WORD, 0),), []),
    ("more-rows-than-range", 8, 10, ((4, 4),), []),
    ("reversed", 10, 8, (), []),
    ("full-width", 0, U64, (), []),
    ("single", 7, 7, ("scan",), ok(7)),
]


def put_reader(run, start, end):
    memory = run.m.memory
    memory.put_bytes(RST, bytes([FILL]) * 0x108)
    memory.put_bytes(HANDLE, bytes(0x78))
    for i, value in enumerate((len(PREFIX_BYTES), PREFIX, len(PREFIX_BYTES), ARC)):
        memory.write(HANDLE + 0x50 + 8 * i, 8, value)
    memory.write(HANDLE + 0x70, 1, KIND)
    memory.write(RST + 0xD0, 8, start)
    memory.write(RST + 0xD8, 8, end)
    memory.write(RST + 0xE8, 8, HANDLE)
    memory.write(RST + 0xF0, 1, 0)


def reader_case(run, start, end, polls, spec):
    run.fresh(store_of(spec), polls=polls)
    put_reader(run, start, end)
    m, outcomes = run.m, []
    while True:
        m.memory.put_bytes(OUT, bytes([FILL]) * 0x28)
        result = call(run, READER, {x.RDI: OUT, x.RSI: RST, x.RDX: CX})
        if result["outcome"] != "ok":
            outcomes.append(panic_text(run, result))
            break
        tag = m.memory.read(OUT, 1)
        state = m.memory.read(RST + 0xF0, 1)
        if tag == 0x29:
            outcomes.append("tag=0x29 state=%d" % state)
            if run.polls:
                continue
            break
        words = [m.memory.read(OUT + 8 * i, 8) for i in range(1, 4)]
        text = "tag=%#x state=%d" % (tag, state)
        if tag == 0x28:
            text += " cap=%d len=%d" % (words[0], words[2])
        elif tag == 0x27:
            text += " word=%d payload=%#x" % (words[0], words[1])
        outcomes.append(text)
        break
    spawned = len(run.closures)
    bounds = ""
    if spawned:
        start_c, end_c = struct.unpack_from("<QQ", run.closures[0][0], 0x28)
        bounds = " closure=%d..%d" % (start_c, end_c)
    extra = " join_error" if "join_error" in run.events else ""
    return " | ".join(outcomes) + " ; spawned=%d%s%s ; %s" % (spawned, bounds, extra, effects(run))


# Code mutations: (name, patches, case) -- each must change the named case, except the two
# single-check removals, which show that either completeness check alone yields tag 9.
READER_JNE = {0x2A0B0F3: 0x90, 0x2A0B0F4: 0x90}
FUTURE_JNE = {0x2A205DF + i: 0x90 for i in range(6)}
SUFFIX_JNE = {0x26982FB + i: 0x90 for i in range(6)}
CONTROLS = [
    ("reader-check-removed", READER_JNE, "gap-middle", False),
    ("future-check-removed", FUTURE_JNE, "gap-middle", False),
    ("both-checks-removed", {**READER_JNE, **FUTURE_JNE}, "gap-middle", True),
    ("both-checks-removed", {**READER_JNE, **FUTURE_JNE}, "all-missing", True),
    ("suffix-check-removed", SUFFIX_JNE, "long-suffix-middle", True),
    ("decode-failure-kept", {0x2698348: 0xEB}, "undecodable-middle", True),
]


def static_facts(image):
    facts = []
    read = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]  # noqa: E731
    for label, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), (label, hex(start))
        facts.append("fde %s %#x..%#x" % (label, start, end))
    relative = image.relative()
    for slot, (target, role) in SLOTS.items():
        assert relative[slot] == target, hex(slot)
        facts.append("slot %#x -> %#x (%s)" % (slot, target, role))
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    imports = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot in IMPORTS}
    for slot, label in IMPORTS.items():
        kind, symbol = imports[slot]
        name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * symbol)[0]
        name = image.blob[dynstr["offset"] + name_at:].split(b"\0", 1)[0].decode()
        assert kind == 6 and name == label and slot not in relative, (hex(slot), kind, name)
        facts.append("import %#x GLOB_DAT %s" % (slot, name))
    for slot, expected in LOCATIONS.items():
        path, line, column = image.location(slot, relative)
        path = path[path.index("z_vendor/"):] if "z_vendor/" in path else path
        assert (path, line, column) == expected, (hex(slot), path, line, column)
        facts.append("location %#x %s:%d:%d" % (slot, *expected))
    for va, raw in LITERALS.items():
        assert bytes(read(va, len(raw))) == raw, hex(va)
        facts.append("literal %#x %r" % (va, raw.decode()))
    for va, op, a, b, cc, target in INSNS:
        row = x.decode(read, va)
        got = (row.op, row.a if a is not None else None, row.b if b is not None else None,
               row.cc if cc is not None else None)
        assert got == (op, a, b, cc), (hex(va), got)
        if target is not None:
            assert row.target == target, (hex(va), row.target)
        facts.append("insn %#x %s" % (va, read(va, row.size).hex()))
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == SHA256, digest
    image = x.Image(blob)
    shared = hashlib.sha256((ROOT / "tools/x86_115.py").read_bytes()).hexdigest()
    print("input %s (%d bytes); tools/x86_115.py %s" % (digest, len(blob), shared))
    facts = static_facts(image)
    print("static facts: %d" % len(facts))
    for fact in facts:
        print("  " + fact)

    lines, seen = [], set()
    run = Run(image)
    for name, count, newest, spec in FUTURE_CASES:
        outcome = future_case(run, count, newest, spec)
        lines.append("future\t%s\tcount=%d newest=%d store=%s\t%s" % (
            name, count, newest, ",".join("%d%s" % (h, "" if k == "ok" else ":" + k) for h, k in spec) or "-",
            outcome))
    outcome = future_case(run, 3, 10, ok(8, 10), polls=("pending", "scan"))
    lines.append("future\tpending-then-gap\tcount=3 newest=10 store=8,10\t%s" % outcome)
    for name, start, end, polls, spec in READER_CASES:
        outcome = reader_case(run, start, end, polls, spec)
        lines.append("reader\t%s\tstart=%d end=%d polls=%s\t%s" % (
            name, start, end, "+".join(p if isinstance(p, str) else "ok(%#x,%d)" % p for p in polls) or "-",
            outcome))
    seen |= run.m.seen

    # The future with the reader's result supplied directly: its own completeness check and tags.
    hooked = Run(image, crafted_reader=True)
    for name, tag, count in (("reader-0x28-short", 0x28, 2), ("reader-0x28-long", 0x28, 4),
                             ("reader-0x28-exact", 0x28, 3), ("reader-0x27", 0x27, 0),
                             ("reader-0x29", 0x29, 0)):
        hooked.fresh([])
        hooked.crafted = (tag, count)
        put_future(hooked, 3, 10)
        outcome = poll_future(hooked)
        lines.append("future-hooked-reader\t%s\tcount=3 newest=10 reader=(%#x,%d)\t%s ; %s" % (
            name, tag, count, outcome, effects(hooked)))
    seen |= hooked.m.seen

    text = "\n".join(lines) + "\n"
    vectors = PACKET / "vectors.tsv"
    if args.write:
        vectors.write_text(text)
    assert vectors.read_text() == text, "vectors.tsv differs from the interpreted outcomes"
    for line in lines:
        print(line)

    # Code controls.
    baseline = {line.split("\t")[1]: line.split("\t")[3] for line in lines if line.startswith("future\t")}
    cases = {name: (count, newest, spec) for name, count, newest, spec in FUTURE_CASES}
    detected = 0
    for name, patches, case, must_change in CONTROLS:
        mutant = Run(image, patches)
        outcome = future_case(mutant, *cases[case])
        changed = outcome != baseline[case]
        status = "changed" if changed else "unchanged"
        print("control %s on %s: %s -> %s" % (name, case, status, outcome))
        assert changed == must_change, (name, case, outcome)
        detected += changed
    print("controls: %d/%d expected changes, %d single-check removals keep tag 9" % (
        detected, sum(c[3] for c in CONTROLS), sum(not c[3] for c in CONTROLS)))
    print("distinct target instructions reached: %d" % len(seen))
    for name, (low, high) in FDES.items():
        inside = sum(low <= va < high for va in seen)
        print("  %s %#x..%#x: %d" % (name, low, high, inside))
    other = sorted(va for va in seen if not any(low <= va < high for low, high in FDES.values()))
    print("  outside the listed extents: %d" % len(other))


if __name__ == "__main__":
    main()
