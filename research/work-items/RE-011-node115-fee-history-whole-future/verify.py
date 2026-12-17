#!/usr/bin/env python3
"""RE-011 #3922: drive the #115 eth_feeHistory future from its unresumed state to its FeeHistory value.

Offline interpretation with the shared tools/x86_115.py (unmodified). The node is never executed and
nothing touches a network.

Each case polls the fee-history future 0x2a1fd20 (selector 5, an explicit newest height) from its
unresumed state until it returns. Target code runs for the future, the range reader 0x2a0acc0, the
blocking scan 0x2698000 with its key builders and row projection 0x231bc30, the per-block body
0x2a20b22..0x2a20d0f, the receipt copy 0x234ae90 (log clone 0x23217f0, receipt drop 0x2310540), the
reward window 0x2a20d80..0x2a210d0 with the row constructor 0x2355610 and both sorts, the chain-spec
lookup 0x2a212d6..0x2a21414 (accessor 0x46f3eb0), the tail 0x2a21414..0x2a21574 with 0x143e6d0,
0x1426c40, 0x14258d0 and the wide division 0x1437400, and every vector growth: grow_one 0x5963490
(u128), 0x43bbcd0 (f64), 0x59621c0 (reward rows), 0x5963570 (scan pairs) and the reserve 0x231e050,
with their finish_grow functions.

Hooks replace only: the jemalloc entry points (a bump allocator that records sizes, grows by moving
and requires every sized free to match), the libc imports, the eleven RocksDB entry points (a
sorted key list), the value decoder 0x26985d0 (it writes the stored block's decoded row and
allocates its transaction and receipt arrays), spawn_blocking / JoinHandle::poll / join_error (the
poll runs the scan as target code), the typed lookup 0x2a06530, the drops 0x29e4c10, 0x29eaf30 and
0x230e6e0, the EthApiError conversion 0x1705060, the Once slow path and the panic entries. The
shared decoder lacks `shld r/m64, r64, cl` (REX.W 0f a5); only that form is decoded here, as in
RE-011-node115-fee-history-block-entries.

    python3 -B research/work-items/RE-011-node115-fee-history-whole-future/verify.py [--write]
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
ROW, PAIR, TX, RECEIPT = 0x3E0, 0x3E8, 0x150, 0x28
U64, U128 = (1 << 64) - 1, (1 << 128) - 1
ERR_WORD, PENDING_WORD = 1 << 63, (1 << 63) + 1
FDES = {  # every function that runs as target code in this claim (exact FDE extents)
    "fee-history future": (0x2A1FD20, 0x2A21C6D),
    "range reader": (0x2A0ACC0, 0x2A0B327),
    "range scan": (0x2698000, 0x26985CC),
    "row projection": (0x231BC30, 0x231BE32),
    "key builder": (0x26990D0, 0x26991C1),
    "key prefix": (0x2697F20, 0x2698000),
    "segment concat": (0x231FEF0, 0x2320078),
    "pair iterator drop": (0x28262A0, 0x2826362),
    "range future drop": (0x29E7380, 0x29E746B),
    "api error drop": (0x29EF330, 0x29EF4B4),
    "receipt copy": (0x234AE90, 0x234AFF2),
    "log vector clone": (0x23217F0, 0x2321A27),
    "receipt drop": (0x2310540, 0x231062F),
    "reward-row constructor": (0x2355610, 0x23558F1),
    "reserve (reward rows)": (0x231E050, 0x231E0DE),
    "finish_grow (reward rows)": (0x231DC90, 0x231DD79),
    "insertion sort": (0x26CE540, 0x26CE5EC),
    "large-slice sort entry": (0x57E6000, 0x57E619B),
    "slice sort body": (0x57E62D0, 0x57E6749),
    "small-slice sort": (0x53E4790, 0x53E4D16),
    "grow_one u128": (0x5963490, 0x59634F4),
    "grow_one f64": (0x43BBCD0, 0x43BBD34),
    "grow_one reward rows": (0x59621C0, 0x5962224),
    "grow_one scan pairs": (0x5963570, 0x59635D4),
    "finish_grow (u128, rows, pairs)": (0x5963650, 0x5963739),
    "finish_grow (f64)": (0x43BD550, 0x43BD639),
    "chain-spec accessor": (0x46F3EB0, 0x46F3FBE),
    "next base fee": (0x143E6D0, 0x143E8FE),
    "next excess blob gas": (0x1426C40, 0x1426DBA),
    "blob fee helper": (0x14258D0, 0x14268DC),
    "wide division": (0x1437400, 0x143986F),
    "u128 division": (0x63EFEC0, 0x63EFF7E),
}
SLOTS = {  # .got RELATIVE slot -> (link-time target, role)
    0x64DF480: (0x6355830, "malloc"),
    0x64DF590: (0x63577F0, "mallocx"),
    0x64DF588: (0x635A7A0, "realloc"),
    0x64DF580: (0x635A790, "rallocx"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF6E8: (0x141E3A0, "format_inner"),
    0x64E20F0: (0x1697B60, "Arc::drop_slow"),
    0x64E2230: (0x1705060, "EthApiError conversion"),
    0x64DF9F0: (0x5C87D50, "Once slow path"),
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
NATIVE_SLOTS = {  # slots whose targets run as target code here
    0x64E7008: 0x5963490, 0x64E6148: 0x43BBCD0, 0x64E7010: 0x59621C0, 0x64E61A8: 0x5963570,
    0x64E7018: 0x57E6000, 0x64E2200: 0x46F3EB0, 0x64DF858: 0x1437400, 0x64DF860: 0x143E6D0,
    0x64DF868: 0x1426C40,
}
PANIC_SLOTS = {0x64DF498: "alloc-error", 0x64DF490: "capacity-overflow", 0x64E1360: "resumed-after-panic",
               0x64E1368: "resumed-after-completion", 0x64DF4C0: "panic-in-cleanup",
               0x64DF830: "null-iterator", 0x64DF770: "message", 0x64DF6B8: "panic",
               0x64DF520: "add-overflow", 0x64DF848: "sub-overflow", 0x64DF870: "mul-overflow",
               0x64DF878: "div-zero", 0x64DF620: "bounds"}
LOCATION_ARG = {"panic": x.RDX, "message": x.RDX, "bounds": x.RDX}  # others pass the Location in RDI
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF9F8: "bcmp", 0x64DFB50: "memcmp",
           0x64DF750: "memset"}
DIRECT = {  # direct call target -> hooked role
    0x26985D0: "value decoder", 0x2B3DAA0: "spawn_blocking", 0x2E4A980: "JoinHandle::poll",
    0x29B0880: "join_error", 0x230E6E0: "row drop", 0x2A06530: "typed lookup",
    0x29E4C10: "handle drop", 0x29EAF30: "captured input drop",
}
CELLS = (0x64FDA40, 0x64FDA50, 0x64FDA60, 0x64FDA70)   # lazy chain-spec cells, selector 0..3
SENTINEL_PARAMS = [(0xD0D00000 + k, 0xE0E00000 + k) for k in range(4)]

# (address, op, a, b, condition, target): decoded fields the claim depends on.
# Percentile admission 0x2a20053..0x2a200b4 (raw bytes): only the left member of each pair is bounded.
HUNDRED = 0x459498
PERCENTILE_CHECK = [
    (0x2A20053, "4883fa64", "cmp rdx, 0x64: at most 100 percentiles"),
    (0x2A20066, "40b517", "mov bpl, 0x17: tag 23, invalid reward percentiles"),
    (0x2A20083, "f20f10050d94a3fd", "movsd xmm0, [0x459498]"),
    (0x2A20090, "4883fa02", "cmp rdx, 2: fewer than two elements left end the loop"),
    (0x2A20094, "0f82f1fdffff", "jb 0x2a1fe8b"),
    (0x2A2009A, "f20f104ff8", "movsd xmm1, [rdi-8]: the left member"),
    (0x2A2009F, "660f2ec8", "ucomisd xmm1, xmm0"),
    (0x2A200A3, "77b4", "ja 0x2a20059: left member above 100.0"),
    (0x2A200A8, "660f2e0f", "ucomisd xmm1, [rdi]: left against right"),
    (0x2A200B0, "76de", "jbe 0x2a20090: ordered pair, next"),
]

INSNS = [
    # count cap and the explicit-number selector
    (0x2A1FE8B, "cmp", ("r", x.RAX), ("i", 5), None, None),
    (0x2A1FE91, "mov", ("m", x.R13, None, 1, 0x90, False), ("i", 5), None, None),
    (0x2A1FEA1, "cmp", ("r", x.RCX), ("i", 5), None, None),
    # oldest block and the six result vectors start empty (cap 0, dangling pointer, len 0)
    (0x2A200DA, "mov", ("m", x.R13, None, 1, 0xC0, False), ("r", x.R12), None, None),
    (0x2A200E1, "mov", ("m", x.R13, None, 1, 0xC8, False), ("i", 0), None, None),
    (0x2A200EC, "mov", ("m", x.R13, None, 1, 0xD0, False), ("i", 0x10), None, None),
    (0x2A2010C, "mov", ("m", x.R13, None, 1, 0xE8, False), ("i", 8), None, None),
    (0x2A20120, "mov", ("m", x.R13, None, 1, 0x100, False), ("i", 0x10), None, None),
    (0x2A20134, "mov", ("m", x.R13, None, 1, 0x118, False), ("i", 8), None, None),
    (0x2A20148, "mov", ("m", x.R13, None, 1, 0x130, False), ("i", 8), None, None),
    (0x2A20153, "mov", ("m", x.R13, None, 1, 0x138, False), ("i", 0), None, None),
    # growth calls of the body, the tail and the reward push
    (0x2A20B55, "calli", ("m", None, None, 1, 0x64E7008, False), None, None, None),
    (0x2A20BB4, "calli", ("m", None, None, 1, 0x64E6148, False), None, None, None),
    (0x2A20C69, "calli", ("m", None, None, 1, 0x64E7008, False), None, None, None),
    (0x2A20CED, "calli", ("m", None, None, 1, 0x64E6148, False), None, None, None),
    (0x2A2117E, "calli", ("m", None, None, 1, 0x64E7010, False), None, None, None),
    (0x2A21462, "calli", ("m", None, None, 1, 0x64E7008, False), None, None, None),
    (0x2A21542, "calli", ("m", None, None, 1, 0x64E7008, False), None, None, None),
    # grow_one: minimum capacity 4, (align, element size) = (16, 16), (8, 8), (8, 0x18), (8, 0x3e8)
    (0x59634A5, "mov", ("r", x.R14), ("i", 4), None, None),
    (0x59634B6, "mov", ("r", x.R8), ("i", 0x10), None, None),
    (0x59634BC, "mov", ("r", x.R9), ("i", 0x10), None, None),
    (0x43BBCF6, "mov", ("r", x.R8), ("i", 8), None, None),
    (0x43BBCFC, "mov", ("r", x.R9), ("i", 8), None, None),
    (0x59621E6, "mov", ("r", x.R8), ("i", 8), None, None),
    (0x59621EC, "mov", ("r", x.R9), ("i", 0x18), None, None),
    # reward prelude: percentiles None skips it; receipts +0x380/+0x388, transactions +0x338/+0x340
    (0x2A20D19, "cmp", ("m", x.R13, None, 1, 0xA8, False), ("r", x.RAX), None, None),
    (0x2A20D20, "jcc", None, None, 4, 0x2A20B12),
    (0x2A20D26, "mov", ("r", x.RSI), ("m", x.R15, None, 1, 0x380, False), None, None),
    (0x2A20D2D, "mov", ("r", x.RAX), ("m", x.R15, None, 1, 0x388, False), None, None),
    (0x2A20D44, "call", None, None, None, 0x234AE90),
    (0x2A20D6A, "mov", ("r", x.RCX), ("m", x.R15, None, 1, 0x338, False), None, None),
    (0x2A20D71, "mov", ("r", x.RDX), ("m", x.R15, None, 1, 0x340, False), None, None),
    (0x2A20D90, "imul3", ("r", x.RAX), ("r", x.RDX), None, TX),
    (0x2A20E11, "call", None, None, None, 0x2355610),
    # reward row pushed into the future's Vec<Vec<u128>> at +0x128
    (0x2A2118F, "mov", ("m", x.RAX, x.RCX, 8, 0, False), ("r", x.R14), None, None),
    (0x2A211A0, "mov", ("m", x.R13, None, 1, 0x138, False), ("r", x.R12), None, None),
    # chain-spec selector and kind
    (0x2A212DD, "mov", ("r", x.RDI), ("m", x.RAX, None, 1, 0x3E8, False), None, None),
    (0x2A212E3, "calli", ("m", None, None, 1, 0x64E2200, False), None, None, None),
    # result assembly: None reward when the percentiles are None, then the 0x80-byte FeeHistory
    (0x2A21654, "jcc", None, None, 0, 0x2A2167E),
    (0x2A216E0, "mov", ("m", x.RSP, None, 1, 0x18, False), ("r", x.RAX), None, None),
    (0x2A215F8, "mov", ("r", x.R12), ("m", x.RCX, None, 1, 0xC0, False), None, None),
    (0x2A20A4C, "mov", ("m", x.RSP, None, 1, 0x278, False), ("r", x.R12), None, None),
    (0x2A20A7C, "mov", ("m", x.RAX, None, 1, 0x78, False), ("r", x.RCX), None, None),
    (0x2A20A70, "mov", ("m", x.RAX, None, 1, 0x70, False), ("r", x.RCX), None, None),
    (0x2A20AF5, "mov", ("m", x.RBX, None, 1, 0x2F0, False), ("r", x.RCX), None, None),
]

FRAME = x.STACK_TOP - 0x2000
SENTINEL, NESTED = 0xDEAD0000, 0xDEAD1000
H = x.HEAP_BASE
OUT, CX, ST = H + 0x0800, H + 0x0900, H + 0x1000
HANDLE, ARC, PREFIX, TASK = H + 0x1800, H + 0x2000, H + 0x2100, H + 0x2200
SCANOUT, SREADER, QUERY, DUMMY, ERRPTR = H + 0x2300, H + 0x2340, H + 0x2380, H + 0x2480, H + 0x2500
STORE = H + 0x3000                     # future +0x28: the context whose dword +0x3e8 picks the chain
SPECS = tuple(H + 0x4000 + 0x1000 * k for k in range(4))   # chain-spec Arc allocations
DBMEM, BUMP = H + 0x40000, H + 0x100000
DBH, READOPTS, ITER = 0xD8D8D8D8D8000000, 0xD8D8D8D8D8100000, 0xD8D8D8D8D8200000
PREFIX_BYTES = b"\x07evm-blocks/"  # synthetic: the scan only compares and copies it
KIND = 0x07
FILLS = (0x5A, 0xC3)
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local(read, va):
    """Shared decoder, plus `shld r/m64, r64, cl` (REX.W 0f a5) decoded locally."""
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    rex = raw[0] if 0x40 <= raw[0] <= 0x4F else 0
    p = 1 if rex else 0
    if not (rex & 8 and raw[p] == 0x0F and raw[p + 1] == 0xA5):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    assert row.op == "shrd" and row.target is None and row.width == 8, hex(va)
    row.op = "shld"
    LOCAL_SITES[va] = raw[:row.size].hex()
    return row


def key(height, prefix=PREFIX_BYTES):
    return prefix + height.to_bytes(8, "big")


class Run:
    """One interpreter configuration (optional code patches) and its hook state."""

    def __init__(self, image, patches=None):
        self.image = image
        m = self.m = x.Machine(image, patches or {})
        relative = self.relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        hooks = {}
        roles = {
            "malloc": self.malloc, "mallocx": self.mallocx, "realloc": self.realloc,
            "rallocx": self.rallocx, "sdallocx": self.sdallocx, "format_inner": self.format_inner,
            "Arc::drop_slow": self.drop_slow, "EthApiError conversion": self.convert,
            "Once slow path": self.halt("lazy chain-spec initializer"),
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
            hooks[mark] = {"memcpy": self.memcpy, "memmove": self.memcpy, "bcmp": self.compare,
                           "memcmp": self.compare, "memset": self.memset}[label]
        calls = {0x26985D0: self.decode, 0x2B3DAA0: self.spawn, 0x2E4A980: self.poll,
                 0x29B0880: self.join_error, 0x230E6E0: self.row_drop, 0x2A06530: self.lookup,
                 0x29E4C10: self.handle_drop, 0x29EAF30: self.input_drop}
        assert set(calls) == set(DIRECT)
        m.slots, m.calls = hooks, calls
        hooked = frozenset(hooks) | frozenset(calls)

        class Native:
            """Every target runs as target code unless it is hooked."""

            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    # -- case state ---------------------------------------------------------------------------
    def fresh(self, case, fill, polls=("scan",)):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        m.regs = [x.POISON] * 16
        m.xmm = [x.POISON | x.POISON << 64] * 16
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.fill, self.blocks = fill, {block["height"]: block for block in case["blocks"]}
        self.bump, self.sizes, self.live, self.frees, self.bad_frees = BUMP, {}, {}, [], []
        self.grown, self.events, self.drops, self.closures, self.converted = [], [], [], [], []
        self.polls, self.pos, self.scan_rows, self.decoded = list(polls), None, None, []
        memory = m.memory
        memory.put_bytes(PREFIX, PREFIX_BYTES)
        memory.put_bytes(ARC, bytes(0x48))
        memory.write(ARC, 8, 1)
        memory.write(ARC + 8, 8, 1)
        memory.write(ARC + 0x40, 8, DBH)
        memory.write(TASK, 8, 0xCC)
        memory.write(CX, 8, 0)
        self.db, at = [], DBMEM
        store = [(key(h), b"OK" + h.to_bytes(8, "big")) for h in sorted(self.blocks)]
        store += [(key(h, b"\x08evm-blocks/"), b"OK" + h.to_bytes(8, "big")) for h in case.get("foreign", ())]
        for k, v in sorted(store):
            memory.put_bytes(at, k)
            memory.put_bytes(at + len(k), v)
            self.db.append((k, v, at, at + len(k)))
            at = (at + len(k) + len(v) + 15) & ~15
        # chain specs: the selected cell holds the case's constant parameters, the others sentinels
        selector, den, ela = case["chain"]
        memory.put_bytes(STORE, bytes([fill]) * 0x400)
        memory.write(STORE + 0x3E8, 4, selector)
        for k, cell in enumerate(CELLS):
            params = (den, ela) if k == selector else SENTINEL_PARAMS[k]
            memory.put_bytes(SPECS[k], bytes([fill]) * 0x880)
            memory.write(SPECS[k], 8, 1)
            memory.write(SPECS[k] + 8, 8, 1)
            memory.write(SPECS[k] + 0x6F0, 4, 0)            # constant kind
            memory.write(SPECS[k] + 0x700, 16, params[0])
            memory.write(SPECS[k] + 0x710, 16, params[1])
            memory.statics[cell] = SPECS[k]
            memory.statics[cell + 8] = 0                     # Once complete

    def alloc(self, size, align=16):
        at = (self.bump + align - 1) & ~(align - 1)
        self.bump = (at + max(size, 1) + 15) & ~15
        if self.bump > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("bump allocator exhausted")
        self.sizes[at] = self.live[at] = size
        return at

    # -- runtime hooks ------------------------------------------------------------------------
    def panic(self, label):
        def hook(m):
            raise x.Panicked((label, m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]))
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
        self.grown.append((previous, size))
        if size <= previous:  # in place
            self.sizes[old] = self.live[old] = size
            m.regs[x.RAX] = old
            return
        new = self.alloc(size, align)
        m.memory.put_bytes(new, m.memory.bytes_at(old, previous)) if previous else None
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

    def memset(self, m):
        dst, value, count = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, bytes([value]) * count)
        m.regs[x.RAX] = dst

    def compare(self, m):
        count = m.regs[x.RDX]
        left = m.memory.bytes_at(m.regs[x.RDI], count) if count else b""
        right = m.memory.bytes_at(m.regs[x.RSI], count) if count else b""
        m.regs[x.RAX] = (left > right) - (left < right) & 0xFFFFFFFF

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
    def decoded_row(self, block):
        """The decoded archive row of one stored block (layout: RE-009 admission/header layout)."""
        fill, memory = self.fill, self.m.memory
        row = bytearray([fill]) * ROW
        struct.pack_into("<QQ", row, 0x00, 1, block["base"])           # base fee Some
        for offset, value in ((0x10, block["blob_used"]), (0x20, block["excess"])):
            struct.pack_into("<Q", row, offset, 0 if value is None else 1)
            if value is not None:
                struct.pack_into("<Q", row, offset + 8, value)
        struct.pack_into("<QQQQ", row, 0x220, block["height"], block["limit"], block["used"], block["timestamp"])
        txs = block["txs"]
        tx_ptr, receipt_ptr = 0x10, 0x8
        if txs:
            tx_ptr = self.alloc(TX * len(txs))
            receipt_ptr = self.alloc(RECEIPT * len(txs), 8)
            for index, (price, cumulative) in enumerate(txs):
                envelope = bytearray([fill]) * TX
                envelope[0x00:0x10] = bytes(16)                         # prefix 0
                envelope[0x40:0x50] = price.to_bytes(16, "little")      # the prefix-0 cap
                memory.put_bytes(tx_ptr + TX * index, bytes(envelope))
                receipt = bytearray([fill]) * RECEIPT
                struct.pack_into("<QQQQ", receipt, 0, 0, 8, 0, cumulative)  # no logs, cumulative gas
                memory.put_bytes(receipt_ptr + RECEIPT * index, bytes(receipt))
        struct.pack_into("<QQQ", row, 0x330, len(txs), tx_ptr, len(txs))
        struct.pack_into("<QQQ", row, 0x378, len(txs), receipt_ptr, len(txs))
        return bytes(row)

    def decode(self, m):
        out = m.regs[x.RDI]
        raw = m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX])
        height = int.from_bytes(raw[2:10], "big")
        self.decoded.append(height)
        m.memory.put_bytes(out, self.decoded_row(self.blocks[height]))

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
            return
        assert kind == "scan"
        closure, _ = self.closures[-1]
        cap, ptr, length = self.run_scan(closure)
        for i, value in enumerate((0, cap, ptr, length)):
            m.memory.write(out + 8 * i, 8, value)

    def run_scan(self, closure):
        """Run 0x2698000 with the closure's reader and bounds, as the task runner calls it."""
        m = self.m
        saved = (list(m.regs), list(m.xmm), (m.cf, m.zf, m.sf, m.of, m.pf), set(m.unsupported_flags))
        m.memory.put_bytes(SREADER, closure[:0x28])
        start, end = struct.unpack_from("<QQ", closure, 0x28)
        m.memory.put_bytes(QUERY, struct.pack("<QQQQQ", 0, 0x5A5A5A5A5A5A5A5A, start, end, 0))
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
        m.memory.put_bytes(out, bytes(0x89))
        for i, value in enumerate((len(PREFIX_BYTES), PREFIX, len(PREFIX_BYTES), ARC)):
            m.memory.write(out + 0x50 + 8 * i, 8, value)
        m.memory.write(out + 0x70, 1, KIND)
        m.memory.put_bytes(out + 0x78, bytes(range(0xC0, 0xD1)))

    def handle_drop(self, m):
        self.events.append("handle drop")

    def input_drop(self, m):
        self.events.append("input drop")

    def convert(self, m):
        self.converted.append(m.memory.bytes_at(m.regs[x.RSI], 0x60))
        m.memory.put_bytes(m.regs[x.RDI], bytes(range(0x80, 0xF8)))


def execute(m, start, stops, limit=3_000_000):
    pc, steps = start, 0
    while pc not in stops:
        steps += 1
        if steps > limit:
            raise x.Halt("step limit")
        row = m.cache.get(pc)
        if row is None:
            row = decode_local(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        try:
            pc = m.step(row)
        except x.Panicked as stop:
            label, rdi, rsi, rdx = stop.args[0]
            location = rdx if label in LOCATION_ARG else rdi
            return {"outcome": "panic", "label": label, "site": row.va, "location": location, "steps": steps}
    return {"outcome": "ok", "pc": pc, "steps": steps}


SAVED = {reg: 0x1111111111111100 + reg for reg in x.CALLEE_SAVED if reg != x.RSP}


def call(run, entry, args):
    m = run.m
    for reg, value in SAVED.items():
        m.regs[reg] = value
    for reg, value in args.items():
        m.regs[reg] = value
    m.regs[x.RSP] = FRAME
    m.push(SENTINEL)
    result = execute(m, entry, {SENTINEL})
    if result["outcome"] == "ok":
        assert m.regs[x.RSP] == FRAME, "unbalanced stack"
        assert all(m.regs[reg] == value for reg, value in SAVED.items()), "callee-saved register changed"
    return result


def put_future(run, case):
    memory, fill = run.m.memory, run.fill
    memory.put_bytes(ST, bytes([fill]) * 0x300)
    memory.write(ST + 0x00, 8, 5)            # selector: explicit block number
    memory.write(ST + 0x08, 8, case["newest"])
    percentiles = case["percentiles"]
    if percentiles is None:
        memory.write(ST + 0x10, 8, ERR_WORD)  # Option<Vec<f64>>: None
    else:
        ptr = run.alloc(8 * len(percentiles), 8) if percentiles else 8
        for i, value in enumerate(percentiles):
            memory.write(ptr + 8 * i, 8, struct.unpack("<Q", struct.pack("<d", value))[0])
        for i, value in enumerate((len(percentiles), ptr, len(percentiles))):
            memory.write(ST + 0x10 + 8 * i, 8, value)
    memory.write(ST + 0x28, 8, STORE)
    memory.write(ST + 0x30, 8, DUMMY)
    memory.write(DUMMY, 8, 0xD0D0)
    memory.write(ST + 0x38, 8, case["count"])
    memory.write(ST + 0x2F0, 1, 0)           # unresumed


def location_text(run, location):
    try:
        path, line, column = run.image.location(location, run.relative)
    except Exception:  # noqa: BLE001 - an unresolvable Location is reported as such
        return "?"
    for marker in ("z_vendor/", "z_forks/"):
        if marker in path:
            path = path[path.index(marker):]
    return "%s:%d:%d" % (path, line, column)


def read_vec(memory, at):
    return tuple(memory.read(at + 8 * i, 8) for i in range(3))


def fee_history(run):
    """The FeeHistory written at OUT: its six fields and every vector capacity."""
    memory = run.m.memory
    vectors = {}
    for name, offset, size in (("base", 0x00, 16), ("ratio", 0x18, 8), ("blob", 0x30, 16), ("blobratio", 0x48, 8)):
        cap, ptr, length = read_vec(memory, OUT + offset)
        vectors[name] = ([memory.read(ptr + size * i, size) for i in range(length)], cap, ptr, size)
    cap, ptr, length = read_vec(memory, OUT + 0x60)
    reward, reward_caps = None, None
    if cap != ERR_WORD:
        reward, reward_caps = [], [cap]
        for i in range(length):
            inner_cap, inner_ptr, inner_len = read_vec(memory, ptr + 0x18 * i)
            reward.append([memory.read(inner_ptr + 16 * j, 16) for j in range(inner_len)])
            reward_caps.append(inner_cap)
            if inner_cap:
                assert run.live.get(inner_ptr) == 16 * inner_cap, ("reward row allocation", i)
        if cap:
            assert run.live.get(ptr) == 0x18 * cap, "reward allocation"
    for name, (values, cap, ptr, size) in vectors.items():
        assert cap >= len(values), name
        if cap:
            assert run.live.get(ptr) == size * cap, ("vector allocation", name, cap)
    return {"base": vectors["base"][0], "ratio": vectors["ratio"][0], "blob": vectors["blob"][0],
            "blobratio": vectors["blobratio"][0], "reward": reward, "oldest": memory.read(OUT + 0x78, 8),
            "caps": [vectors[n][1] for n in ("base", "ratio", "blob", "blobratio")], "reward_caps": reward_caps}


STAGES = {0x2A0ACC0: "range read", 0x2A20B22: "body", 0x2A20E11: "reward rows", 0x23558A4: "underflow panic", 0x2A21414: "tail"}


def drive(run, case, fill, polls=("scan",)):
    """drive_once with the stages (first instructions) this drive reached."""
    everything, run.m.seen = run.m.seen, set()
    try:
        result = drive_once(run, case, fill, polls)
    finally:
        reached, run.m.seen = run.m.seen, everything | run.m.seen
    result["stages"] = ",".join(name for va, name in STAGES.items() if va in reached) or "none"
    return result


def drive_once(run, case, fill, polls=("scan",)):
    """Poll the future from its unresumed state until it returns; describe the outcome."""
    run.fresh(case, fill, polls)
    put_future(run, case)
    m, pending = run.m, 0
    while True:
        m.memory.put_bytes(OUT, bytes([fill]) * 0x80)
        result = call(run, FUTURE, {x.RDI: OUT, x.RSI: ST, x.RDX: CX})
        if result["outcome"] == "panic":
            return {"outcome": "panic:%s:%x:%s" % (result["label"], result["site"],
                                                   location_text(run, result["location"]))}
        word = m.memory.read(OUT, 8)
        if word == PENDING_WORD:
            pending += 1
            assert m.memory.read(ST + 0x2F0, 1) == 3
            continue
        break
    assert m.memory.read(ST + 0x2F0, 1) == 1, "future not marked returned"
    if word == ERR_WORD:
        assert m.memory.bytes_at(OUT + 8, 0x78) == bytes(range(0x80, 0xF8))
        return {"outcome": "error:%#x" % run.converted[-1][0], "pending": pending}
    history = fee_history(run)
    assert not run.bad_frees, ("sized frees that do not match an allocation", run.bad_frees)
    rows = run.scan_vec
    history["outcome"] = "ok"
    history["pending"] = pending
    history["rows"] = "%d rows from the scan buffer %s; %d row drops" % (
        rows[2], "freed" if any(at == rows[1] for at, _ in run.frees) else "kept", len(run.drops))
    return history


# -- cases -----------------------------------------------------------------------------------
T0 = 1_700_000_000
FRACTION = 3_338_477
SATURATION_EXCESS = 296_100_000  # about 88.7 * 3338477, where e^x crosses 2^128
GWEI = 10 ** 9


def block(height, base, used, limit, txs=(), blob_used=None, excess=None):
    return dict(height=height, base=base, used=used, limit=limit, txs=list(txs), blob_used=blob_used,
                excess=excess, timestamp=T0 + height)


def txs(*pairs):
    return list(pairs)


def cumulative(prices, gas):
    """(price, cumulative gas) rows from per-transaction gas."""
    out, total = [], 0
    for price, used in zip(prices, gas):
        total += used
        out.append((price, total))
    return out


def case(name, count, newest, blocks, percentiles=None, chain=(3, 8, 2), **extra):
    return dict(name=name, count=count, newest=newest, blocks=blocks, percentiles=percentiles,
                chain=chain, **extra)


def cases():
    out = [
        case("one-block", 1, 10, [block(10, GWEI, 15_000_000, 30_000_000)]),
        case("three-blocks-rewards", 3, 12, [
            block(10, 100, 63_000, 2_000_000, cumulative((150, 300, 120), (21_000,) * 3)),
            block(11, 95, 1_500_000, 2_000_000, txs((200, 1_000_000), (95, 1_500_000))),
            block(12, 101, 0, 2_000_000)], [10.0, 50.0, 90.0], chain=(0, 8, 2)),
        case("five-blocks-growth", 5, 104, [
            block(100 + i, 7 * GWEI + i, (i + 1) * 3_000_000, 30_000_000,
                  cumulative([7 * GWEI + i + 10 ** 8 * (j + 1) for j in range(i + 1)], [21_000 * (j + 2) for j in range(i + 1)]))
            for i in range(5)], [0.0, 25.0, 50.0, 75.0, 100.0], chain=(1, 8, 2)),
        case("four-blocks-tail-growth", 4, 203, [
            block(200 + i, 1_000 + i, 2_000 * i, 10_000, txs((1_100 + 50 * i, 21_000)), blob_used=131_072 * i,
                  excess=FRACTION * i) for i in range(4)], [25.0, 75.0], chain=(2, 8, 2)),
        case("capped-seven", 7, 20, [block(h, 50 + h, h * 1000, 40_000) for h in range(14, 21)], chain=(2, 8, 2)),
        case("near-genesis", 5, 2, [block(h, 1_000 - h, 10_000 * h, 30_000) for h in range(0, 3)]),
        case("blob-fields", 2, 31, [
            block(30, 9, 1, 2, blob_used=3 * 131_072, excess=10 * FRACTION),
            block(31, 9, 1, 2, blob_used=6 * 131_072, excess=0)]),
        case("blob-saturation", 2, 36, [
            block(35, 9, 1, 2, excess=U64 - 10),
            block(36, 9, 1, 2, blob_used=131_072, excess=SATURATION_EXCESS - 400_000)]),
        case("blob-over-target-tail", 1, 40, [block(40, 0x64, 0xF, 0x1E, blob_used=786_432, excess=10 * FRACTION)]),
        case("zero-limit", 2, 51, [block(50, 5, 0, 0), block(51, 5, 7, 0)]),
        case("empty-percentiles", 2, 61, [block(60, 10, 5, 10, txs((20, 5))), block(61, 10, 5, 10)], []),
        case("no-tx-rewards", 2, 71, [block(70, 10, 5, 10), block(71, 11, 6, 10)], [50.0]),
        case("sorted-24-and-21", 2, 81, [
            block(80, 0, 2_400, 3_000, cumulative(list(range(100, 124)), [100] * 24)),
            block(81, 7, 21, 42, [(0x14, i + 1) for i in range(21)])], [10.0, 33.0, 50.0, 66.0, 90.0]),
        case("descending-ties", 1, 90, [
            block(90, 3, 2_400, 3_000, cumulative([50 - i // 2 for i in range(24)], [100] * 24))], [1.0, 50.0, 99.0]),
        case("tail-increase", 2, 111, [block(110, GWEI, 10, 30_000_000), block(111, GWEI, 30_000_000, 30_000_000)]),
        case("tail-decrease", 1, 120, [block(120, 300_000_000, 0, 30_000_000)]),
        case("params-50-6", 1, 130, [block(130, 300_000_000, 30_000_000, 30_000_000)], chain=(3, 50, 6)),
        case("params-250-2-selector-1", 2, 141, [block(140, 1_000, 5, 10), block(141, 1_000, 10, 10)],
             chain=(1, 250, 2)),
        case("wide-values", 2, 151, [
            block(150, (1 << 63) + 5, U64, U64, txs((U64, U64 - 7), (U64 - 2, U64))),
            block(151, U64 - 1, 0, U64, txs(((1 << 63) + 5, 1)))], [0.0, 99.9, 100.0]),
        case("neighbours-and-foreign", 3, 162, [block(h, 20 + h, h, 400) for h in range(158, 166)], [50.0],
             foreign=(161, 163)),
        case("tail-add-overflow", 1, 170, [block(170, U64, U64, U64 // 2 * 2)]),
        case("reward-underflow", 2, 181, [block(180, 1, 10, 100, txs((5, 10))),
                                          block(181, 1, 10, 100, txs((5, 5_000), (6, 3_000)))], [50.0]),
        case("gap", 3, 192, [block(190, 1, 1, 2), block(192, 1, 1, 2)], [50.0]),
        # RE-011-node115-fee-history-range-rows/reward-order-3922: gap-newest with the cumulative gas
        # of underflow-1 in block 8, then the same store with height 10 restored.
        case("reward-order-gap", 3, 10, [block(8, 5, 9, 18, txs((6, 4), (6, 3), (6, 9))), block(9, 7, 1, 2)],
             [50.0]),
        case("reward-order-restored", 3, 10, [block(8, 5, 9, 18, txs((6, 4), (6, 3), (6, 9))), block(9, 7, 1, 2),
                                              block(10, 7, 1, 2)], [50.0]),
        # RE-011-node115-fee-history-request-admission/percentile-pair-exits: the pair loop leaves the last
        # percentile unbounded (the store of fee_history_handler.rs percentile_pairs_gate_weighted_rewards).
        case("percentile-101", 1, 1, [block(1, 0, 100, 200, txs((1, 50), (2, 100)))], [101.0]),
        case("percentile-50-101", 1, 1, [block(1, 0, 100, 200, txs((1, 50), (2, 100)))], [50.0, 101.0]),
        case("percentile-pair-above-100", 1, 1, [block(1, 0, 100, 200, txs((1, 50), (2, 100)))],
             [50.0, 101.0, 102.0]),
        case("percentile-descending", 1, 1, [block(1, 0, 100, 200, txs((1, 50), (2, 100)))], [50.0, 100.0, 99.0]),
    ]
    return out


# -- serialisation ---------------------------------------------------------------------------
HEADER = (
    "# RE-011 node #115 eth_feeHistory future 0x2a1fd20 driven from its unresumed state to its FeeHistory\n"
    "# value with tools/x86_115.py (rows from the interpreted scan 0x2698000; growth served by target code).\n"
    "# Values are hex. f64 values are their bit patterns. '-' is None.\n"
    "# case\tname\tcount\tnewest\tpercentiles (f64 bits)\tpercentiles (JSON)\tchain selector:den:ela\tblocks\toutcome"
    "\tbaseFeePerGas\tgasUsedRatio\tbaseFeePerBlobGas\tblobGasUsedRatio\treward\toldestBlock\tcapacities\n"
    "# blocks: ';'-separated height,base_fee,gas_used,gas_limit,blob_gas_used,excess_blob_gas,timestamp,txs\n"
    "#   with txs '|'-separated price@cumulative_gas (prefix-0 cap and receipt cumulative gas, one receipt each).\n"
    "# reward: '-' for None, else one [..] per block. capacities: base,ratio,blob,blobratio/reward outer,inner...\n"
)


def opt(value):
    return "-" if value is None else "%x" % value


def hexes(values):
    return ",".join("%x" % v for v in values)


def blocks_text(case):
    return ";".join(",".join([
        "%x" % b["height"], "%x" % b["base"], "%x" % b["used"], "%x" % b["limit"], opt(b["blob_used"]),
        opt(b["excess"]), "%x" % b["timestamp"], "|".join("%x@%x" % pair for pair in b["txs"])]) for b in case["blocks"])


def percentiles_text(case):
    values = case["percentiles"]
    if values is None:
        return "-", "-"
    bits = ",".join("%x" % struct.unpack("<Q", struct.pack("<d", v))[0] for v in values)
    return bits, "[" + ",".join(repr(v) for v in values) + "]"


def line(case, result):
    bits, text = percentiles_text(case)
    head = ["case", case["name"], "%x" % case["count"], "%x" % case["newest"], bits, text,
            "%d:%x:%x" % case["chain"], blocks_text(case), result["outcome"]]
    if result["outcome"] != "ok":
        return "\t".join(head + ["-"] * 7)
    reward = "-" if result["reward"] is None else "".join("[" + hexes(row) + "]" for row in result["reward"])
    caps = ",".join("%x" % c for c in result["caps"])
    caps += "/" + ("-" if result["reward_caps"] is None else ",".join("%x" % c for c in result["reward_caps"]))
    return "\t".join(head + [hexes(result["base"]), hexes(result["ratio"]), hexes(result["blob"]),
                             hexes(result["blobratio"]), reward, "%x" % result["oldest"], caps])


def comparable(result):
    return {k: v for k, v in result.items() if k not in ("rows", "pending", "stages")}


# -- static facts ----------------------------------------------------------------------------
def static_facts(image):
    facts = []
    read = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]  # noqa: E731
    for label, (start, end) in FDES.items():
        assert image.exact_fde(start) == (start, end), (label, hex(start))
        facts.append("fde %s %#x..%#x" % (label, start, end))
    relative = image.relative()
    for slot, (target, role) in SLOTS.items():
        assert relative[slot] == target, hex(slot)
        facts.append("slot %#x -> %#x (%s, hooked)" % (slot, target, role))
    for slot, target in NATIVE_SLOTS.items():
        assert relative[slot] == target, hex(slot)
        facts.append("slot %#x -> %#x (target code)" % (slot, target))
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    imports = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot in IMPORTS}
    for slot, label in IMPORTS.items():
        kind, symbol = imports[slot]
        name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * symbol)[0]
        name = image.blob[dynstr["offset"] + name_at:].split(b"\0", 1)[0].decode()
        assert kind == 6 and name == label and slot not in relative, (hex(slot), kind, name)
        facts.append("import %#x GLOB_DAT %s" % (slot, name))
    for cell in CELLS:
        assert read(cell + 8, 8) == (3).to_bytes(8, "little"), hex(cell)
    facts.append("cells %s start with Once state 3 in the file; served as complete (0) here" %
                 ",".join("%#x" % c for c in CELLS))
    for va, encoding, meaning in PERCENTILE_CHECK:
        assert read(va, len(encoding) // 2).hex() == encoding, hex(va)
        facts.append("bytes %#x %s (%s)" % (va, encoding, meaning))
    hundred = struct.unpack("<d", read(HUNDRED, 8))[0]
    assert hundred == 100.0 and 0x2A2008B + struct.unpack("<i", read(0x2A20087, 4))[0] == HUNDRED
    facts.append("data %#x f64 %r (the bound loaded at 0x2a20083)" % (HUNDRED, hundred))
    for va, op, a, b, cc, target in INSNS:
        row = x.decode(read, va)
        got = (row.op, row.a if a is not None else None, row.b if b is not None else None,
               row.cc if cc is not None else None)
        assert got == (op, a, b, cc), (hex(va), got)
        if target is not None:
            assert row.target == target, (hex(va), row.target)
        facts.append("insn %#x %s" % (va, read(va, row.size).hex()))
    return facts


# -- negative controls -----------------------------------------------------------------------
CONTROLS = [
    ("pair-loop-bounds-last", "the pair loop at 0x2a20090 also runs with one element left (cmp rdx, 1)",
     {0x2A20093: 0x01}, "percentile-101"),
    ("count-cap-6", "the block count is capped at 6 instead of 5",
     {0x2A1FE8E: 0x06, 0x2A1FE98: 0x06, 0x2A1FE9D: 0x06}, "capped-seven"),
    ("cumulative-from-log-count", "the receipt copy reads the cumulative gas at +0x10 (the log count)",
     {0x234AF4D: 0x10}, "three-blocks-rewards"),
    ("selector-zero", "the chain selector is 0 instead of the dword at +0x3e8",
     {0x2A212DD: 0x31, 0x2A212DE: 0xFF, 0x2A212DF: 0x90, 0x2A212E0: 0x90, 0x2A212E1: 0x90, 0x2A212E2: 0x90},
     "params-50-6"),
    ("grow-min-cap-8", "grow_one (u128) starts at capacity 8", {0x59634A7: 0x08}, "one-block"),
    ("reward-always-dropped", "the reward vector is dropped (None) even with percentiles", {0x2A21654: 0xEB},
     "three-blocks-rewards"),
    ("oldest-from-count", "oldestBlock is read from +0x90 (the count)", {0x2A215FB: 0x90}, "three-blocks-rewards"),
]


def brief(value):
    if isinstance(value, list):
        return "[" + ",".join(brief(v) for v in value) + "]"
    return "%x" % value if isinstance(value, int) else repr(value)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert digest == SHA256, digest
    image = x.Image(blob)
    print("input %s (%d bytes); python %s" % (digest, len(blob), sys.version.split()[0]))
    for tool in ("x86_115.py", "elf_index.py", "fde_extents.py"):
        print("tool %s %s" % (tool, hashlib.sha256((ROOT / "tools" / tool).read_bytes()).hexdigest()))
    facts = static_facts(image)
    print("static facts: %d" % len(facts))
    for fact in facts:
        print("  " + fact)

    run = Run(image)
    lines, reference, stages = [], {}, {}
    for item in cases():
        result = drive(run, item, FILLS[0])
        other = drive(run, item, FILLS[1])
        assert comparable(other) == comparable(result), ("fill dependence", item["name"])
        reference[item["name"]] = comparable(result)
        lines.append(line(item, result))
        extra = (" ; " + result["rows"]) if result["outcome"] == "ok" else ""
        print("%s: %s%s ; stages %s" % (item["name"], result["outcome"], extra, result["stages"]))
        stages[item["name"]] = (result["outcome"], result["stages"])
    # A missing height fails the request before any per-block work; restoring it reaches the
    # reward underflow of block 8 (the first row) before block 9's body.
    for name in ("gap", "reward-order-gap"):
        assert stages[name] == ("error:0x9", "range read"), (name, stages[name])
    assert stages["reward-order-restored"] == (
        "panic:sub-overflow:23558a4:z_forks/reth-rpc-eth-types/src/fee_history.rs:34:28",
        "range read,body,reward rows,underflow panic"), stages["reward-order-restored"]
    print("reward order: the gap stores fail with tag 9 after the range read 0x2a0acc0 and before the body"
          " 0x2a20b22; with height 10 restored the first row's reward window panics at 0x23558a4 and the tail"
          " 0x2a21414 is not reached")
    # Percentile pairs: an unordered pair or a left member above 100.0 fails before the range read; a last
    # (or lone) member above 100.0 is accepted and selects the last transaction's reward.
    for name in ("percentile-pair-above-100", "percentile-descending"):
        assert stages[name] == ("error:0x17", "none"), (name, stages[name])
    for name in ("percentile-101", "percentile-50-101"):
        assert stages[name] == ("ok", "range read,body,reward rows,tail"), (name, stages[name])
    assert reference["percentile-101"]["reward"] == [[2]], reference["percentile-101"]["reward"]
    assert reference["percentile-50-101"]["reward"] == [[1, 2]], reference["percentile-50-101"]["reward"]
    print("percentile pairs: [101] -> reward [[2]] and [50,101] -> [[1,2]] through the body, reward rows and tail;"
          " [50,101,102] and [50,100,99] -> tag 0x17 before the range read")
    # One case resumed after a pending join: the same value as the single poll.
    resumed = drive(run, cases()[2], FILLS[0], polls=("pending", "scan"))
    assert resumed["pending"] == 1 and comparable(resumed) == reference["five-blocks-growth"]
    print("five-blocks-growth after one pending poll: equal value (state 3, then resumed at the join)")
    text = HEADER + "".join(entry + "\n" for entry in lines)
    vectors = PACKET / "vectors.tsv"
    if args.write:
        vectors.write_text(text)
    assert vectors.read_text() == text, "vectors.tsv differs from the interpreted outcomes"
    print("vectors.tsv %s (%s)" % (hashlib.sha256(text.encode()).hexdigest(), "written" if args.write else "matches"))
    print("local decode %s" % " ".join("%#x:%s" % item for item in sorted(LOCAL_SITES.items())))

    seen = run.m.seen
    print("distinct target instructions reached: %d" % len(seen))
    for name, (low, high) in FDES.items():
        inside = sum(low <= va < high for va in seen)
        assert inside, name
        print("  %s %#x..%#x: %d" % (name, low, high, inside))
    other = sorted(va for va in seen if not any(low <= va < high for low, high in FDES.values()))
    print("  outside the listed extents: %d" % len(other))
    assert not other, [hex(va) for va in other[:10]]
    for va in (0x2A20B55, 0x2A20BB4, 0x2A20C69, 0x2A20CED, 0x2A2117E, 0x2A21462, 0x2A21542, 0x59636CB, 0x43BD5CB,
               0x2A213B5, 0x2A21242, 0x2A2121D, 0x234AF56, 0x2A20C49, 0x2A2151F):
        assert va in seen, hex(va)
    print("reached: every growth call site, the realloc path of both finish_grow functions, the constant-kind"
          " exit 0x2a213b5, both sorts, the receipt copy and both blob fee calls")

    cases_by_name = {item["name"]: item for item in cases()}
    for name, meaning, patches, target in CONTROLS:
        mutant = Run(image, patches)
        try:
            outcome = comparable(drive(mutant, cases_by_name[target], FILLS[0]))
        except (x.Halt, AssertionError) as stop:
            outcome = {"stopped": str(stop)[:80]}
        assert outcome != reference[target], name
        expected = reference[target]
        if "stopped" in outcome:
            change = outcome["stopped"]
        elif outcome["outcome"] != expected["outcome"]:
            change = "%s instead of %s" % (outcome["outcome"], expected["outcome"])
        else:
            change = "; ".join("%s %s instead of %s" % (field, brief(outcome[field]), brief(expected[field]))
                               for field in sorted(expected) if outcome[field] != expected[field])
        print("control %s (%s) on %s: %s" % (name, meaning, target, change))
    print("controls: %d/%d change their case" % (len(CONTROLS), len(CONTROLS)))


if __name__ == "__main__":
    main()
