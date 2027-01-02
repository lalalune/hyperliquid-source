#!/usr/bin/env python3
"""RE-004 #3913: which daily volume lane the node #115 fill path credits to each fill side.

Reads the pinned ELF only; the binary is never executed. Three entry points are interpreted with
the shared offline interpreter tools/x86_115.py, each on every side (0, 1) and fill marker
(byte +0x274 for perps, +0x284 for spot: 0, 1 and 255):

* the perp volume writer 0x44896f0 from its entry to its return, on the fee-record kind 2 path
  (no settlement) of a non-HIP-3 and of a HIP-3 non-growth DEX. The per-DEX user map is served
  by hooks that check their arguments (0x4717440 hash, 0x3ee6740 find, 0x4717ed0 entry
  insertion); the window code 0x3cd6230, 0x4551c20, 0x3f18230, 0x3cd2dd0 and 0x3f163b0 runs
  as target code on wrapped deque windows that hold the fill date. The 14-day readers 0x3674670
  (user window) and 0x5b015a0 (DEX aggregate, with 0x57f8750) then run on the windows written,
  with the day slot 0x64e0aa0 hooked as integer day subtraction;
* the perp fee pass 0x44859a0 from its entry to the quote call at 0x4485d69, whose 0x40-byte
  input is captured there. Side 1 is reached by letting the special-user slot 0x64e5ae8 claim
  the side 0 user, which sends side 0 through the position update 0x4472010 (hooked, status
  0x1a2) and back to the loop head;
* the spot fee pass 0x3c0e500 from its entry to its first spot quote call (0x3c0e5e4 for a
  nonzero side, 0x3c0e721 for side 0), whose input is captured there.

Byte facts pin the instructions that carry the result to the quotes, the spot writer 0x3c10000 and
the exchange readers; a decode of all of 0x44896f0 shows that only three stores reach its side and
marker slots; GOT slots tie the functions to their callers. One-byte code mutations must each
change an interpreted observation.

    python3 research/work-items/RE-004-node115-volume-maker-lane-115/verify.py [--write]

--write regenerates cases.tsv; without it the file must equal the regenerated text.
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITER, FEE_PASS, SPOT_FEE = 0x44896F0, 0x44859A0, 0x3C0E500
QUOTE, SPOT_QUOTE, POSITION = 0x3C15BA0, 0x3C11DE0, 0x4472010
HASH, FIND, INSERT = 0x4717440, 0x3EE6740, 0x4717ED0
WINDOW_CODE = (0x3CD6230, 0x4551C20, 0x3F18230, 0x3CD2DD0, 0x3F163B0)
SPECIAL_SLOT = 0x64E5AE8
MARK_SPECIAL = x.MARK_BASE + 0x300
USER_READER, DEX_READER, DEX_SEARCH = 0x3674670, 0x5B015A0, 0x57F8750
DATE_SLOT, DATE_FN = 0x64E0AA0, 0x16290D0
MARK_DATE = x.MARK_BASE + 0x400

FDES = {
    0x44896F0: 0x448A362, 0x44859A0: 0x448678D, 0x3C0E500: 0x3C0F56D, 0x3C10000: 0x3C1128E,
    0x3C11DE0: 0x3C12005, 0x3C16680: 0x3C17390, 0x3C15BA0: 0x3C16675, 0x3CD6230: 0x3CD65F2,
    0x3CD2DD0: 0x3CD3192, 0x3F18230: 0x3F18316, 0x3F163B0: 0x3F16496, 0x4551C20: 0x4551D60,
    0x3674670: 0x3674A39, 0x5B015A0: 0x5B01891, 0x5B012A0: 0x5B01591, 0x57F8750: 0x57F8890,
}

# (VA, bytes, what the instruction does for the claim)
FACTS = [
    # perp fee pass 0x44859a0: the quote's cross flag
    (0x44859E9, "0fb68274020000", "movzbl 0x274(%rdx),%eax: fill marker"),
    (0x44859F0, "88442416", "movb %al,0x16(%rsp)"),
    (0x4485B68, "488b442450", "movq 0x50(%rsp),%rax: side index"),
    (0x4485B6D, "3a442416", "cmpb 0x16(%rsp),%al"),
    (0x4485B71, "0f94c3", "sete %bl: cross = (side == marker)"),
    (0x4485D1F, "889c24bc000000", "movb %bl,0xbc(%rsp): quote input +0x3c"),
    (0x4485D61, "488d942480000000", "leaq 0x80(%rsp),%rdx: quote input"),
    (0x4485D69, "e832fe78ff", "callq 0x3c15ba0"),
    # perp quote 0x3c15ba0: the flag selects the rate lane
    (0x3C15BB1, "4989d7", "movq %rdx,%r15: input"),
    (0x3C15C77, "660f105808", "movupd 0x8(%rax),%xmm3: active record cross, add"),
    (0x3C15CDD, "66410f105d68", "movupd 0x68(%r13),%xmm3: tracker base cross, add"),
    (0x3C15CE9, "41807f3c00", "cmpb $0x0,0x3c(%r15)"),
    (0x3C15CEE, "7504", "jne: cross keeps lane 0"),
    (0x3C15CF0, "660f15db", "unpckhpd %xmm3,%xmm3: otherwise lane 1 (add)"),
    # perp volume writer 0x44896f0
    (0x448972C, "4c8dbe20010000", "leaq 0x120(%rsi),%r15"),
    (0x4489733, "448944242c", "movl %r8d,0x2c(%rsp): side"),
    (0x4489738, "4585c0", "testl %r8d,%r8d"),
    (0x448973B, "4c0f44fe", "cmoveq %rsi,%r15: side struct"),
    (0x4489B10, "4d8db7f8000000", "leaq 0xf8(%r15),%r14: side user"),
    (0x4489B25, "0fb68574020000", "movzbl 0x274(%rbp),%eax: fill marker"),
    (0x4489B2C, "88442458", "movb %al,0x58(%rsp)"),
    (0x4489B30, "498b5f30", "movq 0x30(%r15),%rbx: fee record kind"),
    (0x4489B34, "4883fb02", "cmpq $0x2,%rbx"),
    (0x4489B38, "0f847f020000", "je 0x4489dbd: kind 2 skips settlement"),
    (0x4489EC3, "0fb64c2458", "movzbl 0x58(%rsp),%ecx"),
    (0x4489EC8, "3a4c242c", "cmpb 0x2c(%rsp),%cl"),
    (0x4489ECC, "0f94c3", "sete %bl: lane = (marker == side)"),
    (0x4489ED3, "4c89f6", "movq %r14,%rsi: user map value"),
    (0x4489ED6, "4883c628", "addq $0x28,%rsi: its daily window"),
    (0x4489EE9, "e842c384ff", "callq 0x3cd6230"),
    (0x4489EF1, "e83ae3a8ff", "callq 0x3f18230: pointer to the row's lane pair"),
    (0x4489EF6, "c1e303", "shll $0x3,%ebx"),
    (0x4489EF9, "4c8b3c18", "movq (%rax,%rbx),%r15"),
    (0x4489F09, "48890c18", "movq %rcx,(%rax,%rbx)"),
    (0x448A148, "807c242c00", "cmpb $0x0,0x2c(%rsp)"),
    (0x448A14D, "744c", "je: side 0 skips the aggregate"),
    (0x448A14F, "4981c5f8020000", "addq $0x2f8,%r13: DEX aggregate window"),
    (0x448A168, "e8638c84ff", "callq 0x3cd2dd0"),
    (0x448A170, "e83bc2a8ff", "callq 0x3f163b0"),
    (0x448A184, "488908", "movq %rcx,(%rax): aggregate lane 0"),
    (0x448A197, "48894808", "movq %rcx,0x8(%rax): aggregate lane 1"),
    # row accessors: the pair is row +0x08 (lane 0) and +0x10 (lane 1) of a 24-byte row
    (0x3F182DE, "488d0c5b", "leaq (%rbx,%rbx,2),%rcx"),
    (0x3F182E2, "488d04c8", "leaq (%rax,%rcx,8),%rax"),
    (0x3F182E6, "4883c008", "addq $0x8,%rax"),
    (0x3F1645E, "488d0c5b", "leaq (%rbx,%rbx,2),%rcx"),
    (0x3F16462, "488d04c8", "leaq (%rax,%rcx,8),%rax"),
    (0x3F16466, "4883c008", "addq $0x8,%rax"),
    # window reader 0x3674670: lane 0 then lane 1
    (0x3674984, "4c8d2452", "leaq (%rdx,%rdx,2),%r12"),
    (0x3674988, "4e8b74e308", "movq 0x8(%rbx,%r12,8),%r14: lane 0"),
    (0x3674999, "488b5810", "movq 0x10(%rax),%rbx: lane 1"),
    # exchange-wide readers: DEX aggregate (0x5b015a0) and spot aggregate (0x5b012a0), lane 0 only
    (0x5B015BD, "488b87f8020000", "movq 0x2f8(%rdi),%rax: DEX aggregate window"),
    (0x5B01746, "4981c6f8020000", "addq $0x2f8,%r14"),
    (0x5B017C9, "488d0452", "leaq (%rdx,%rdx,2),%rax"),
    (0x5B017CD, "4c8b74c108", "movq 0x8(%rcx,%rax,8),%r14: lane 0 only"),
    (0x5B016C0, "4a8b6c01f0", "movq -0x10(%rcx,%r8),%rbp: B-tree value word 0"),
    (0x5B012BD, "488b87d0040000", "movq 0x4d0(%rdi),%rax: spot aggregate window"),
    (0x5B014CD, "4c8b74c108", "movq 0x8(%rcx,%rax,8),%r14: lane 0 only"),
    (0x5B013C0, "4a8b6c01f0", "movq -0x10(%rcx,%r8),%rbp: B-tree value word 0"),
    # spot fee pass 0x3c0e500: the spot quote's cross flag
    (0x3C0E511, "4989ce", "movq %rcx,%r14: fill"),
    (0x3C0E517, "85d2", "testl %edx,%edx: side"),
    (0x3C0E51E, "0f844a010000", "je 0x3c0e66e: side 0"),
    (0x3C0E53B, "410fb68684020000", "movzbl 0x284(%r14),%eax: fill marker"),
    (0x3C0E558, "410f108628020000", "movups 0x228(%r14),%xmm0: side 1 user"),
    (0x3C0E59A, "888424ed000000", "movb %al,0xed(%rsp): input +0x35 = marker"),
    (0x3C0E5E4, "e8f7370000", "callq 0x3c11de0"),
    (0x3C0E67C, "410fb68e84020000", "movzbl 0x284(%r14),%ecx"),
    (0x3C0E692, "410f108600010000", "movups 0x100(%r14),%xmm0: side 0 user"),
    (0x3C0E6D4, "80f101", "xorb $0x1,%cl"),
    (0x3C0E6D7, "888c241d020000", "movb %cl,0x21d(%rsp): input +0x35 = marker ^ 1"),
    (0x3C0E721, "e8ba360000", "callq 0x3c11de0"),
    (0x3C11DF9, "0fb64235", "movzbl 0x35(%rdx),%eax"),
    (0x3C11DFD, "8844240f", "movb %al,0xf(%rsp)"),
    (0x3C11F86, "0fb64c240f", "movzbl 0xf(%rsp),%ecx"),
    (0x3C11F8B, "884c2474", "movb %cl,0x74(%rsp): input +0x44 of 0x3c16680"),
    (0x3C11FBC, "488d542430", "leaq 0x30(%rsp),%rdx"),
    (0x3C11FCB, "e8b0460000", "callq 0x3c16680"),
    (0x3C16691, "4989d7", "movq %rdx,%r15"),
    (0x3C167B2, "498b4e78", "movq 0x78(%r14),%rcx: tracker spot cross"),
    (0x3C167B6, "498b8680000000", "movq 0x80(%r14),%rax: tracker spot add"),
    (0x3C167D6, "450fb67744", "movzbl 0x44(%r15),%r14d"),
    (0x3C167DE, "4584f6", "testb %r14b,%r14b"),
    (0x3C167E1, "480f45c1", "cmovneq %rcx,%rax: flag set takes spot cross"),
    # spot volume writer 0x3c10000
    (0x3C105FF, "498d8e28010000", "leaq 0x128(%r14),%rcx: side 1 struct"),
    (0x3C1060E, "48894c2458", "movq %rcx,0x58(%rsp)"),
    (0x3C10BF6, "410fb68e84020000", "movzbl 0x284(%r14),%ecx: fill marker"),
    (0x3C10C14, "8b442408", "movl 0x8(%rsp),%eax: selector"),
    (0x3C10C18, "84c0", "testb %al,%al"),
    (0x3C10C1A, "488b542458", "movq 0x58(%rsp),%rdx"),
    (0x3C10C1F, "490f44d6", "cmoveq %r14,%rdx: selected side struct"),
    (0x3C10C23, "38c1", "cmpb %al,%cl"),
    (0x3C10C32, "660f108200010000", "movupd 0x100(%rdx),%xmm0: selected user"),
    (0x3C10C43, "0f94842494000000", "sete 0x94(%rsp): lane = (marker == selector)"),
    (0x3C10E04, "498d8600010000", "leaq 0x100(%r14),%rax"),
    (0x3C10E0B, "498d9628020000", "leaq 0x228(%r14),%rdx"),
    (0x3C10E12, "8b742408", "movl 0x8(%rsp),%esi"),
    (0x3C10E16, "4084f6", "testb %sil,%sil"),
    (0x3C10E1E, "490f45fe", "cmovneq %r14,%rdi: peer struct"),
    (0x3C10E22, "480f45c2", "cmovneq %rdx,%rax: selected user"),
    (0x3C10E26, "4038f1", "cmpb %sil,%cl"),
    (0x3C10E5C, "0f94842494000000", "sete 0x94(%rsp): selected user lane"),
    (0x3C10E64, "0f958424a9000000", "setne 0xa9(%rsp): peer lane"),
    (0x3C10E90, "410fb65e14", "movzbl 0x14(%r14),%ebx: entry lane"),
    (0x3C10F78, "4983c720", "addq $0x20,%r15: spot row window"),
    (0x3C10F86, "e8a5520c00", "callq 0x3cd6230"),
    (0x3C10F8E, "e89d723000", "callq 0x3f18230"),
    (0x3C10F93, "4c8b3cd8", "movq (%rax,%rbx,8),%r15"),
    (0x3C10F9A, "48034c2410", "addq 0x10(%rsp),%rcx: the scaled amount"),
    (0x3C10FA5, "48890cd8", "movq %rcx,(%rax,%rbx,8)"),
    (0x3C110AE, "4881c5d0040000", "addq $0x4d0,%rbp: spot aggregate window"),
    (0x3C110C7, "e8041d0c00", "callq 0x3cd2dd0"),
    (0x3C110CF, "e8dc523000", "callq 0x3f163b0"),
    (0x3C110DA, "4c8b642410", "movq 0x10(%rsp),%r12: scaled"),
    (0x3C110E8, "488908", "movq %rcx,(%rax): aggregate lane 0 = scaled"),
    (0x3C110FB, "48894808", "movq %rcx,0x8(%rax): aggregate lane 1 = raw"),
]

# GOT slots (R_X86_64_RELATIVE) and their indirect call sites.
SLOTS = {
    0x64E5B40: (0x44896F0, (0x2419EE5, 0x593AE60, 0x593B9B0)),
    0x64E5AB0: (0x44859A0, (0x23ED1BB, 0x447BFDE, 0x5903192, 0x590AEF2)),
    0x64E5B58: (0x3C0E500, (0x241A9C0, 0x593C428, 0x593D0B8)),
    0x64E5B60: (0x3C10000, (0x241ABCA, 0x593C633, 0x593D2C3)),
}

H = x.HEAP_BASE
DEX, FILL, ENTRY, ROWS, AGG_ROWS, TRACKER, STATE = (H + 0x1000, H + 0x2000, H + 0x3000, H + 0x3400,
                                                    H + 0x3800, H + 0x4000, H + 0x4800)
USED = 0x6000
I64_MIN = 1 << 63
USERS = (bytes(range(0x40, 0x54)), bytes(range(0xC0, 0xD4)))
DATE = 20_000
NOTIONAL, ASSET, PRICE, SIZE = 123_456_789_000, 7, 4_321, 28_571_428
RATE = 0.75
HASHVAL, BUCKET = 0x5A5A0001, H + 0x5000
COUNTERS = (1_000, 2_000, 3_000)
# Deque windows: (cap, head, dates in logical order); a row holds (date, lane 0, lane 1).
USER_WINDOW = (8, 6, (DATE - 2, DATE - 1, DATE))
AGG_WINDOW = (4, 3, (DATE - 1, DATE))
MARKERS = (0, 1, 255)
DECOY = 0xEE


class Captured(Exception):
    pass


def require(condition, label):
    if not condition:
        raise ValueError(label)


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lanes_of(window, base):
    """Distinct starting lane words for every row of a window."""
    _, _, dates = window
    return [(DATE * 7 + 11 * i + 1_000 * base, DATE * 3 + 13 * i + 1_000 * base) for i in range(len(dates))]


def put_window(mem, at, rows_at, window, base):
    cap, head, dates = window
    mem.put_bytes(rows_at, bytes(24 * cap))
    for i, (date, pair) in enumerate(zip(dates, lanes_of(window, base))):
        phys = (head + i) % cap
        mem.put_bytes(rows_at + 24 * phys, struct.pack("<iIQQ", date, 0, *pair))
    mem.put_bytes(at, struct.pack("<4Q", cap, rows_at, head, len(dates)))


def read_window(mem, at):
    cap, ptr, head, length = struct.unpack("<4Q", mem.bytes_at(at, 32))
    rows = []
    for i in range(length):
        date, _, lane0, lane1 = struct.unpack("<iIQQ", mem.bytes_at(ptr + 24 * ((head + i) % cap), 24))
        rows.append((date, lane0, lane1))
    return (cap, head, tuple(rows))


def amounts(image, hip3):
    """The three amounts of 0x4489762..0x4489b20 for in-range positive inputs: A uses scale 1.0
    (0x4592b0), or 0.1 (0x4593e0) on the HIP-3 non-growth path; B multiplies the notional by the
    DEX +0x4e0 factor directly; C uses 0 on the plain path, else min(5.0 (0x4593d0), 1.0) * 0.1.
    Each product is truncated and divided by 10,000 (0x346dc5d63886594b, shift 11)."""
    one, five, tenth = (struct.unpack("<d", raw(image, va, 8))[0] for va in (0x4592B0, 0x4593D0, 0x4593E0))
    require((one, five, tenth) == (1.0, 5.0, 0.1), "HIP-3 scale constants")
    scale_a, scale_c = (tenth, min(five, one) * tenth) if hip3 else (one, 0.0)
    a = int(int(NOTIONAL * scale_a) * RATE) // 10_000
    b = int(NOTIONAL * RATE) // 10_000
    c = int(int(NOTIONAL * scale_c) * RATE) // 10_000
    return a, b, c


def raw(image, va, count):
    require(count >= 0, "raw count must be non-negative")
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


class Writer:
    """0x44896f0(rdi = DEX, rsi = fill, edx = side, rcx = unused on the kind 2 path)."""

    def __init__(self, image, hip3, side, marker, patches=None):
        self.case = ("writer", "hip3" if hip3 else "plain", side, marker)
        self.side, self.marker = side, marker
        self.calls = []
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        mem.put_bytes(DEX, bytes(0x600))
        w = mem.write
        w(DEX + 0x378, 8, 0 if hip3 else I64_MIN)
        w(DEX + 0x4E0, 8, f64(RATE))
        w(DEX + 0x98, 8, 0x1111)
        w(DEX + 0xA0, 8, 0x2222)
        mem.put_bytes(FILL, bytes(0x280))
        w(FILL + 0x240, 8, PRICE)
        w(FILL + 0x248, 8, ASSET)
        w(FILL + 0x250, 8, SIZE)
        w(FILL + 0x258, 8, NOTIONAL)
        w(FILL + 0x268, 4, DATE)
        w(FILL + 0x274, 1, marker)
        w(FILL + 0x275, 1, DECOY)
        for k in (0, 1):
            w(FILL + 0x120 * k + 0x30, 8, 2)
            mem.put_bytes(FILL + 0x120 * k + 0xF8, USERS[k])
        mem.put_bytes(ENTRY, bytes(0xA0))
        put_window(mem, ENTRY + 0x28, ROWS, USER_WINDOW, 0)
        put_window(mem, DEX + 0x2F8, AGG_ROWS, AGG_WINDOW, 1)
        for k, value in enumerate(COUNTERS):
            w(ENTRY + 0x50 + 8 * k, 8, value)
        self.before = self.snapshot(mem)
        m.calls.update({HASH: self.on_hash, FIND: self.on_find, INSERT: self.on_insert})
        m.real = frozenset(WINDOW_CODE + (DEX_SEARCH,))
        mem.statics[DATE_SLOT] = MARK_DATE
        m.slots[MARK_DATE] = self.on_date
        self.m = m

    def snapshot(self, mem):
        return {"user": read_window(mem, ENTRY + 0x28), "agg": read_window(mem, DEX + 0x2F8),
                "counters": tuple(mem.read(ENTRY + 0x50 + 8 * k, 8) for k in range(3)),
                "flag": mem.read(ENTRY + 0x20, 8)}

    def key(self, address):
        return self.m.memory.bytes_at(address, 20)

    def on_hash(self, m):
        require(m.regs[x.RDI] == 0x1111 and m.regs[x.RSI] == 0x2222, "hash keys are DEX +0x98/+0xa0")
        self.calls.append(("hash", self.key(m.regs[x.RDX])))
        m.regs[x.RAX] = HASHVAL

    def on_find(self, m):
        require(m.regs[x.RDI] == DEX + 0x78 and m.regs[x.RSI] == HASHVAL, "find takes DEX +0x78 and the hash")
        self.calls.append(("find", self.key(m.memory.read(m.regs[x.RDX], 8))))
        m.regs[x.RAX] = BUCKET

    def on_insert(self, m):
        at = m.regs[x.RDI]
        require(m.memory.read(at, 8) == 0 and m.memory.read(at + 8, 8) == DEX + 0x60
                and m.memory.read(at + 16, 8) == BUCKET, "an occupied entry of the DEX +0x60 map")
        self.calls.append(("insert",))
        m.regs[x.RAX] = ENTRY

    def on_date(self, m):
        """Slot 0x64e0aa0 (RELA 0x16290d0, checked day addition) modeled as integer addition."""
        today, delta = m.regs[x.RDI] & x.MASK[4], m.regs[x.RSI] & x.MASK[4]
        require(today == DATE + 1 and 1 <= (-delta) & x.MASK[4] <= 14, "the readers step back 1..14 days")
        m.regs[x.RAX] = (today + delta) & x.MASK[4]

    def run(self):
        self.m.run(WRITER, {x.RDI: DEX, x.RSI: FILL, x.RDX: self.side, x.RCX: STATE})
        after = self.snapshot(self.m.memory)
        # The 14-day readers on the windows just written, with today = the fill date + 1.
        lane0 = self.m.run(USER_READER, {x.RDI: ENTRY + 0x28, x.RSI: DATE + 1, x.RDX: 14})
        after["read"] = (lane0, self.m.regs[x.RDX], self.m.run(DEX_READER, {x.RDI: DEX, x.RSI: DATE + 1, x.RDX: 14}))
        require(tuple(c[0] for c in self.calls) == ("hash", "find", "insert"), "one map lookup")
        users = {c[1] for c in self.calls if len(c) == 2}
        require(len(users) == 1, "one user key")
        user = users.pop()
        return {"user": USERS.index(user) if user in USERS else -1, "before": self.before, "after": after,
                "calls": tuple(c[0] for c in self.calls)}


def writer_observation(result):
    """(user side, per-user lane deltas of the fill date row, other rows unchanged, counter deltas,
    aggregate deltas)."""
    before, after = result["before"], result["after"]
    du = tuple(a - b for a, b in zip(after["user"][2][-1][1:], before["user"][2][-1][1:]))
    da = tuple(a - b for a, b in zip(after["agg"][2][-1][1:], before["agg"][2][-1][1:]))
    others = (after["user"][2][:-1] == before["user"][2][:-1] and after["agg"][2][:-1] == before["agg"][2][:-1]
              and after["user"][:2] == before["user"][:2] and after["agg"][:2] == before["agg"][:2])
    dc = tuple(a - b for a, b in zip(after["counters"], before["counters"]))
    sums = (sum(r[1] for r in after["user"][2]), sum(r[2] for r in after["user"][2]),
            sum(r[1] for r in after["agg"][2]))
    return result["user"], du, int(others), dc, da, after["flag"], after["read"], sums


class FeePass:
    """0x44859a0(rdi = DEX, esi = mode byte, rdx = fill, rcx = tracker) up to the quote call."""

    def __init__(self, image, side, marker, patches=None):
        self.case = ("perp quote", "plain", side, marker)
        self.side, self.marker = side, marker
        self.special_calls = []
        self.position = None
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        mem.statics[SPECIAL_SLOT] = MARK_SPECIAL
        mem.put_bytes(DEX, bytes(0x600))
        w = mem.write
        w(DEX + 0x378, 8, I64_MIN)
        mem.put_bytes(FILL, bytes(0x280))
        w(FILL + 0x240, 8, PRICE)
        w(FILL + 0x248, 8, ASSET)
        w(FILL + 0x250, 8, SIZE)
        w(FILL + 0x258, 8, NOTIONAL)
        w(FILL + 0x268, 4, DATE)
        w(FILL + 0x274, 1, marker)
        w(FILL + 0x275, 1, DECOY)
        for k in (0, 1):
            w(FILL + 0x120 * k + 0x30, 8, 2)
            w(FILL + 0x120 * k + 0xB8, 8, I64_MIN)
            mem.put_bytes(FILL + 0x120 * k + 0xF8, USERS[k])
        m.slots[MARK_SPECIAL] = self.on_special
        m.calls.update({POSITION: self.on_position, QUOTE: self.on_quote})
        self.m = m

    def key(self, address):
        return self.m.memory.bytes_at(address, 20)

    def on_special(self, m):
        user = self.key(m.regs[x.RDI])
        self.special_calls.append(USERS.index(user) if user in USERS else -1)
        # Side 1 is reached by letting the slot claim the side 0 user.
        m.regs[x.RAX] = int(self.side == 1 and len(self.special_calls) == 1)

    def on_position(self, m):
        r = m.regs
        size = r[x.R8] if r[x.R8] < 1 << 63 else r[x.R8] - (1 << 64)
        self.position = (USERS.index(self.key(r[x.R9])), size)
        require(r[x.RSI] == DEX and r[x.RDX] == ASSET and r[x.RCX] == PRICE, "position update arguments")
        m.memory.write(r[x.RDI], 2, 0x1A2)

    def on_quote(self, m):
        require(m.regs[x.RSI] == TRACKER, "the quote takes the tracker")
        self.input = m.memory.bytes_at(m.regs[x.RDX], 0x40)
        raise Captured()

    def run(self):
        try:
            self.m.run(FEE_PASS, {x.RDI: DEX, x.RSI: 1, x.RDX: FILL, x.RCX: TRACKER})
        except Captured:
            pass
        else:
            raise ValueError("returned before the quote")
        q = self.input
        user = q[0x28:0x3C]
        return {"user": USERS.index(user) if user in USERS else -1, "cross": q[0x3C], "mode": q[0x3D],
                "notional": struct.unpack_from("<Q", q, 0x18)[0], "builder": struct.unpack_from("<Q", q, 0x20)[0],
                "special": tuple(self.special_calls), "position": self.position}


class SpotFeePass:
    """0x3c0e500(rdi = state, esi = mode byte, edx = side, rcx = fill, r8) up to the spot quote."""

    def __init__(self, image, side, marker, patches=None):
        self.case = ("spot quote", "plain", side, marker)
        self.side, self.marker = side, marker
        m = x.Machine(image, patches)
        mem = m.memory
        mem.reset(USED)
        mem.put_bytes(STATE, bytes(0x100))
        mem.put_bytes(FILL, bytes(0x290))
        w = mem.write
        w(FILL + 0x250, 8, ASSET)
        w(FILL + 0x258, 8, SIZE)
        w(FILL + 0x268, 8, NOTIONAL)
        w(FILL + 0x278, 4, DATE)
        w(FILL + 0x284, 1, marker)
        w(FILL + 0x285, 1, DECOY)
        for k in (0, 1):
            w(FILL + 0x128 * k + 0xC0, 8, I64_MIN)
            mem.put_bytes(FILL + 0x128 * k + 0x100, USERS[k])
        m.calls[SPOT_QUOTE] = self.on_quote
        self.m = m

    def on_quote(self, m):
        require(m.regs[x.RSI] == STATE, "the spot quote takes the state")
        self.input = m.memory.bytes_at(m.regs[x.RDX], 0x38)
        raise Captured()

    def run(self):
        try:
            self.m.run(SPOT_FEE, {x.RDI: STATE, x.RSI: 1, x.RDX: self.side, x.RCX: FILL, x.R8: 0x77})
        except Captured:
            pass
        else:
            raise ValueError("returned before the spot quote")
        q = self.input
        user = q[0x20:0x34]
        return {"user": USERS.index(user) if user in USERS else -1, "flag": q[0x35], "mode": q[0x34]}


def run_all(image, patches=None):
    rows, seen = {}, set()
    for side in (0, 1):
        for marker in MARKERS:
            runs = [Writer(image, hip3, side, marker, patches) for hip3 in (False, True)]
            runs += [FeePass(image, side, marker, patches), SpotFeePass(image, side, marker, patches)]
            for run in runs:
                try:
                    result = run.run()
                    rows[run.case] = writer_observation(result) if run.case[0] == "writer" else result
                except (x.Halt, ValueError, x.EvidenceError) as error:
                    rows[run.case] = ("stopped", str(error))
                seen |= run.m.seen
    return rows, seen


def check_rows(image, rows):
    """The claims, case by case."""
    for (kind, mode, side, marker), row in rows.items():
        label = "%s %s side %d marker %d" % (kind, mode, side, marker)
        require(not (isinstance(row, tuple) and row[0] == "stopped"), "%s: %s" % (label, row))
        if kind == "writer":
            user, lanes, others, counters, aggregate, flag, read, sums = row
            a, b, c = amounts(image, mode == "hip3")
            require(read == sums, label + ": 0x3674670 returns both user lanes, 0x5b015a0 aggregate lane 0")
            lane = int(marker == side)
            require(user == side, label + ": the side's user keys the DEX map")
            require(lanes == ((0, a) if lane else (a, 0)), label + ": lane %d gets A" % lane)
            require(others == 1 and flag == 0, label + ": nothing else in either window moves")
            require(counters == (a, b, c), label + ": +0x50/+0x58/+0x60 get A, B, C")
            require(aggregate == ((a, b) if side else (0, 0)), label + ": side 1 alone adds (A, B)")
        elif kind == "perp quote":
            require(row["user"] == side and row["cross"] == int(side == marker), label + ": cross flag")
            require(row["mode"] == 1 and row["notional"] == NOTIONAL and row["builder"] == 0, label + ": input")
            require(row["special"] == ((0,) if side == 0 else (0, 1)), label + ": special-user slot calls")
            require(row["position"] == (None if side == 0 else (0, SIZE)), label + ": side 0 position update")
        else:
            require(row["user"] == side and row["mode"] == 1, label + ": spot input")
            require(row["flag"] == (marker if side else marker ^ 1), label + ": spot flag")


# (address, original byte, replacement, label): each must change some case's observation.
CONTROLS = [
    (0x4489ECD, 0x94, 0x95, "writer lane setne"),
    (0x4489B28, 0x74, 0x75, "writer reads fill +0x275"),
    (0x448A14C, 0x00, 0x01, "aggregate on side 0 instead of side 1"),
    (0x3F182E9, 0x08, 0x10, "pair pointer at row +0x10"),
    (0x367498C, 0x08, 0x10, "user reader takes lane 1 as lane 0"),
    (0x5B017D1, 0x08, 0x10, "exchange reader sums aggregate lane 1"),
    (0x4485B72, 0x94, 0x95, "perp cross flag setne"),
    (0x44859EC, 0x74, 0x75, "perp quote reads fill +0x275"),
    (0x3C0E6D6, 0x01, 0x00, "spot side 0 flag without the xor"),
    (0x3C0E53F, 0x84, 0x85, "spot side 1 flag reads fill +0x285"),
]


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x (%s)" % (va, text))
    relative = image.relative()
    require(relative.get(DATE_SLOT) == DATE_FN, "date slot RELA")
    for slot, (target, sites) in SLOTS.items():
        require(relative.get(slot) == target, "slot %#x" % slot)
        for site in sites:
            code = raw(image, site, 6)
            require(code[:2] == b"\xff\x15" and site + 6 + struct.unpack("<i", code[2:])[0] == slot,
                    "call through %#x at %#x" % (slot, site))
    return len(FDES), len(FACTS), sum(len(sites) for _, sites in SLOTS.values())


def lane_slots(image):
    """Every store of 0x44896f0 that overlaps the side slot rsp+0x2c or the marker slot rsp+0x58,
    and every jump into the set-maintenance loop that holds the third one."""
    rows = x.decode_range(image, WRITER, FDES[WRITER])
    stores = []
    for row in rows:
        a = row.a
        if a is not None and a[0] == "m" and a[1] == x.RSP and row.op not in ("cmp", "test"):
            low = a[4]
            high = low + (16 if row.op == "movx" else row.width)
            if a[2] is not None or low <= 0x2C < high or low <= 0x58 < high:
                stores.append(row.va)
    require(stores == [0x4489733, 0x4489B2C, 0x4489FA4], "lane slot stores %r" % [hex(v) for v in stores])
    loop = (0x4489F5A, 0x448A034)
    entries = sorted({row.va for row in rows if row.op in ("jcc", "jmp") and loop[0] <= row.target < loop[1]
                      and not loop[0] <= row.va < loop[1]})
    require(entries == [], "jumps into the set loop from outside: %r" % entries)
    require(any(row.va == 0x4489F54 and row.op == "jcc" and row.next == loop[0] for row in rows),
            "the set loop is entered by falling through 0x4489f54")
    return len(rows)


def tsv(rows):
    lines = ["# RE-004-node115-volume-maker-lane-115: node #115 fill-path volume lanes interpreted by verify.py",
             "# notional %d, DEX +0x4e0 %r, date %d; user i is the 20-byte key of fill side i" % (
                 NOTIONAL, RATE, DATE),
             "# writer: mode, side, marker, user, lane 0 delta, lane 1 delta (fill date row of the user's"
             " DEX window), +0x50 delta, +0x58 delta, +0x60 delta, aggregate lane 0 delta, lane 1 delta,"
             " then on the written windows 0x3674670 lane 0 and lane 1 and 0x5b015a0 (14 days to date + 1)",
             "# perp quote: -, side, marker, user, input +0x3c (cross flag), input +0x3d",
             "# spot quote: -, side, marker, user, input +0x35 (flag), input +0x34",
             "# today: the readers' today (fill date + 1); row: window, date, lane 0, lane 1 before the writer",
             "today\t%d" % (DATE + 1)]
    for name, window, base in (("user", USER_WINDOW, 0), ("aggregate", AGG_WINDOW, 1)):
        for date, (lane0, lane1) in zip(window[2], lanes_of(window, base)):
            lines.append("row\t%s\t%d\t%d\t%d" % (name, date, lane0, lane1))
    for (kind, mode, side, marker), row in sorted(rows.items(), key=lambda kv: (kv[0][0] != "writer", kv[0])):
        fields = [kind, mode if kind == "writer" else "-", str(side), str(marker)]
        if kind == "writer":
            user, lanes, _, counters, aggregate, _, read, _ = row
            fields += [str(user)] + [str(v) for v in lanes + counters + aggregate + read]
        elif kind == "perp quote":
            fields += [str(row["user"]), str(row["cross"]), str(row["mode"])]
        else:
            fields += [str(row["user"]), str(row["flag"]), str(row["mode"])]
        lines.append("\t".join(fields))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    fdes, facts, sites = static_facts(image)
    writer_instructions = lane_slots(image)
    rows, seen = run_all(image)
    check_rows(image, rows)
    base = repr(sorted(rows.items()))
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, {address: replacement})
        require(repr(sorted(mutated.items())) != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(rows)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    coverage = {}
    for start in (WRITER, FEE_PASS, SPOT_FEE) + WINDOW_CODE + (USER_READER, DEX_READER, DEX_SEARCH):
        end = FDES[start]
        coverage["%#x" % start] = sum(start <= va < end for va in seen)
    kinds = {}
    for kind, *_ in rows:
        kinds[kind] = kinds.get(kind, 0) + 1
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "slot_call_sites": sites,
        "writer_instructions_scanned": writer_instructions,
        "cases": kinds,
        "interpreted_instructions": coverage,
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
