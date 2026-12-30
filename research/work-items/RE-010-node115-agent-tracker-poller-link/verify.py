#!/usr/bin/env python3
"""RE-010 #3914: on the "fresh" arm of the local ABCI state loader 0x2cc1120, the layout-A box that the
materializer slot 0x64e73a0 returns at 0x2cc19ea becomes word +0x380 of the loader's result, which the parent
0x2cbbbe0 copies to its own result and the poller 0x2cb6500 passes as rdi to the selector slot 0x64e7440
(0x5a6bfb0).

Static evidence from the #115 ELF bytes. Paths use the restore-link engine (Flow and walk in
RE-010-node115-agent-tracker-restore-link/verify.py, pinned by digest) on the shared decoder tools/x86_115.py.
The census and reaching-definition scans use capstone CFGs with jump tables resolved. Nothing is executed.

1. checks the digest, sixteen exact FDE extents, the materializer, selector, memcpy and deallocator slots;
2. walks three explicit paths (every conditional branch has a stated outcome): the loader from the
   materializer argument setup 0x2cc19d4 through its Ready epilogue store 0x2cc9332 (23 branches); the parent's
   Ready path 0x2cbc4a2 through its epilogue store 0x2cbdb10; the poller 0x2cb775a..0x2cb7a0f (5 branches,
   three of them derived from the state byte the parent walk leaves at the poller's rbx+0x1749). The loader
   walk starts with r12 = self+0x50 and the parent walk with r14 = self+0x28 (SEEDS, each checked by a
   reaching-definition census). The three drops that receive a pointer into their caller's state (0x2c826a0,
   0x2ca5a00, 0x2ca66b0) are walked from their entry with the caller's rdi and known bytes (DROPS);
3. executes the decoded enum dispatch (0x2cc1457..0x2cc151d), its logged copy (0x2cc1349..0x2cc1363) and the
   name-table reads (0x2cc1363..0x2cc137c) on concrete inputs, the walk's stored tag among them, and checks the
   indices, the branch outcomes against the stated ones and the four variant names the loader logs; executes
   the enum drop 0x2cc28c3 (ENUM_DROP) the same way with the walk's r15, tag and payload at 0x2cc28c3, so its
   guard 0x2cc28d8 of the box drop call 0x2cc28f7 is derived, not stated;
4. derives the census: writers of the loader's self+0x18/+0x20/+0xe0 and of [rsp+0x20], the tag/payload
   definitions at the join 0x2cc1295, the output-pointer slots of the loader and the parent, and the
   reaching definitions of the selector rdi and the parent-call rdi in both pollers;
5. checks which calls on the walks receive a tracked value directly (an argument register points into it) or by
   reference (an argument reaches a stored word that holds it, within WINDOW bytes and DEPTH hops), and scans
   the callees that receive one by reference (ESCAPES) for writes, stores, returns and calls;
6. audits the other side of every stated branch that is not derived (24): its CFG region up to where it meets
   the walk, and, for regions of at most AUDIT_LIMIT instructions, every path through it from a copy of the
   walk's state at the branch (calls that receive a tracked value, words holding the box that it overwrites,
   how it ends); the three larger regions are other loader arms (their join definitions and drop calls are
   listed). They contain the box drop call 0x2cc39a1 and reach the join, so the audit follows every path through
   that call to the join and into the dispatch (ARM_DROP): the reaching definitions of its rdi and of the tag
   rbp, the instructions from the call to the join, and the decoded compare and dispatch executed on ARM_TAGS,
   under the stated assumption that the tag (a vector length) is at most isize::MAX / 4;
7. compares everything with the claims below and with facts.json, and checks that each of fifty-six patches
   (fifty-two of one byte, four of a run of bytes) breaks a claim (twenty-three of them a named one), and records
   the by-reference calls at a 0x1000-byte window.

    python3 verify.py            derive, compare and run the patch controls
    python3 verify.py --write    rewrite facts.json
"""
import bisect
import copy
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

import capstone
from capstone import x86 as cx

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ENGINE = ROOT / "research" / "work-items" / "RE-010-node115-agent-tracker-restore-link" / "verify.py"
ENGINE_SHA256 = "99663a9db0c4d5b19f72dd5355a60cdf92a420d819c2761d3ffd4cd5f9ed3cff"


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


require(hashlib.sha256(ENGINE.read_bytes()).hexdigest() == ENGINE_SHA256,
        "restore-link engine %s changed; review this packet against it" % ENGINE)
_spec = importlib.util.spec_from_file_location("restore_link_engine", ENGINE)
rl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rl)
x = rl.x

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MEMCPY_SLOT, MATERIALIZE_SLOT, SELECTOR_SLOT = 0x64DF508, 0x64E73A0, 0x64E7440
LOADER, PARENT, POLLER, TWIN, TWIN_PARENT = 0x2CC1120, 0x2CBBBE0, 0x2CB6500, 0x2AEAEF0, 0x2AF0660
CHILD_DROP = 0x2CA5A00                                  # called by the parent on its child future after Ready
SUB_DROP, WRAPPER_DROP, BOX_DROP = 0x2C826A0, 0x2CA66B0, 0x2CA6E30
DEALLOC_SLOT = 0x64DF4A0
FDES = {LOADER: 0x2CC971B, PARENT: 0x2CBFC3F, POLLER: 0x2CBBBDF, TWIN: 0x2AF0654, TWIN_PARENT: 0x2AF45E1,
        CHILD_DROP: 0x2CA5C9C, 0x3C13610: 0x3C136ED, 0x5A6BFB0: 0x5A6C8EC, SUB_DROP: 0x2C82750,
        WRAPPER_DROP: 0x2CA6779, BOX_DROP: 0x2CA7BB8, 0x2CBFD10: 0x2CC00BE, 0x5C9B830: 0x5C9B8FD,
        0x5A6DD30: 0x5A6E1E0, 0x25FFF90: 0x2600008, 0x2600490: 0x2600508}
# Callee-saved registers live into a walk, and their only reaching definitions (census "seeds"):
# loader r12 = self+0x50 (lea r12, [r15+0x50] with r15 = the entry rsi); parent r14 = its rbx+0x28.
SEEDS = {"loader fresh arm": {12: ("*at:rsp+0x0", 0x50)}, "parent ready": {14: ("*in:rbx", 0x28)}}
# Drops called on the walks with a pointer into self, walked from their entry with the caller's argument and the
# bytes the caller's walk knows at the call: name -> (caller path, call va, callee, decisions, stop (the ret)).
DROPS = {
    "sub-future drop": ("loader fresh arm", 0x2CC12AB, SUB_DROP, {0x2C826AB: "taken"}, 0x2C82707),
    "child drop": ("parent ready", 0x2CBC4E1, CHILD_DROP, {0x2CA5A12: "fall", 0x2CA5A1B: "fall", 0x2CA5A20: "taken"},
                   0x2CA5BC2),
    "wrapper drop": ("parent ready", 0x2CBC520, WRAPPER_DROP, {0x2CA66C0: "fall", 0x2CA66C5: "taken"}, 0x2CA6738),
}
STATE_READS = (0x2C826A4, 0x2CA5A0C, 0x2CA66B7)                # the drops' state-byte reads
BOX = "ret:*%#x@0x2cc19ea:rax" % MATERIALIZE_SLOT        # the materializer's return value
SELF, OUT = "at:rsp+0x0", "at:rsp+0x98"                  # the loader's self and result pointers
RESULT_WORDS = 0x3B8 // 8

PATHS = {
    "loader fresh arm": (LOADER, 0x2CC19D4, {
        0x2CC1334: "fall", 0x2CC1440: "taken", 0x2CC1483: "taken", 0x2CC151D: "taken", 0x2CC16B3: "fall",
        0x2CC16B9: "taken", 0x2CC1910: "taken", 0x2CC1A0E: "taken", 0x2CC1AAD: "taken", 0x2CC1D19: "fall",
        0x2CC1DC5: "taken", 0x2CC22E1: "fall", 0x2CC236A: "fall", 0x2CC23DC: "fall", 0x2CC2570: "fall",
        0x2CC25AF: "fall", 0x2CC25D1: "fall", 0x2CC27F9: "fall", 0x2CC2828: "taken", 0x2CC28D8: "taken",
        0x2CC29D1: "taken", 0x2CC2B9F: "taken", 0x2CC2BE3: "taken"}, 0x2CC9336),
    "parent ready": (PARENT, 0x2CBC4A2, {0x2CBC4C1: "taken", 0x2CBC53E: "fall"}, 0x2CBDB13),
    # 0x2cb77e8/0x2cb77ed/0x2cb77f1 test the state byte rbx+0x1749 that the parent's Ready path sets to 1
    # (its rsi+0x21 at 0x2cbdb10); the walk derives their outcomes from that byte (review of 9fcbf4d04a).
    "poller": (POLLER, 0x2CB775A, {0x2CB777E: "taken", 0x2CB77E8: "fall", 0x2CB77ED: "fall", 0x2CB77F1: "taken",
                                   0x2CB7953: "fall"}, 0x2CB7A0F),
}
POLLER_STATE = (0x2CB77E8, 0x2CB77ED, 0x2CB77F1)         # branches on the parent state byte
PARENT_STATE_STORE = 0x2CBDB10                           # mov byte [rbx+0x21], al
# The loader's drop of the enum at self+0x18 (tag) / self+0x20 (payload) on the walk, executed from its decoded bytes
# (review of 32178c036d, finding 1): start, and the ends where it skips the drop (0x2cc2915), calls the box drop
# 0x2ca6e30 on [r15+0x20] (0x2cc28f7), or frees a u32 vector through the deallocator slot (0x2cc2909, the shl
# before that call).
ENUM_DROP = (0x2CC28C3, (0x2CC2915, 0x2CC28F7, 0x2CC2909))
# Stated branches whose outcomes are derived by executing decoded bytes (the dispatch and the enum drop) or from
# tracked bytes (the poller's state branches); the off-walk audit covers every other stated branch.
EXECUTED = (0x2CC1483, 0x2CC151D, 0x2CC28D8)
AUDIT_LIMIT = 200           # off-walk regions up to this many instructions are explored path by path
# The loader's enum dispatch: tag word self+0x18; variant names come from the logging tables it indexes.
DISPATCH = (0x2CC1457, 0x2CC1489)
DISPATCH_TAIL = (0x2CC151A, 0x2CC1523)
NAME_LENGTHS, NAME_OFFSETS = 0x4588A0, 0x60FA04
# (va, before, after, what[, expectation that must break]): each must break at least one expectation. before and
# after are one byte (ints) or a run of bytes starting at va (bytes of equal length).
PATCHES = [
    (0x2CC19F4 + 3, 0xE0, 0xE8, "box store self+0xe0 -> self+0xe8"),
    (0x2CC2BBD + 3, 0xE0, 0xE8, "fresh arm reads self+0xe8 instead of self+0xe0"),
    (0x2CC2BCE + 3, 0x01, 0x02, "fresh tag 0x8000000000000001 -> 0x8000000000000002"),
    (0x2CC12A0 + 3, 0x20, 0x28, "payload store self+0x20 -> self+0x28"),
    (0x2CC1651 + 3, 0x20, 0x28, "payload load self+0x20 -> self+0x28"),
    (0x2CC16AE + 4, 0x20, 0x28, "result slot store rsp+0x20 -> rsp+0x28"),
    (0x2CC2949 + 4, 0x20, 0x28, "result slot load rsp+0x20 -> rsp+0x28"),
    (0x2CC294E + 4, 0x80, 0x88, "result field +0x380 -> +0x388"),
    (0x2CC1483 + 1, 0x83, 0x82, "dispatch jae -> jb"),
    (0x2CBC512 + 1, 0xB8, 0xB0, "parent copy size 0x3b8 -> 0x3b0"),
    (0x2CBC544 + 4, 0x50, 0x58, "parent result source rsp+0x2d50 -> rsp+0x2d58"),
    (0x2CB77A4 + 4, 0xB0, 0xB8, "poller box load rsp+0xab0 -> rsp+0xab8"),
    (0x2CB7A09 + 2, 0xEF, 0xDF, "poller passes rbx instead of rbp as rdi"),
    (0x2CB7769 + 2, 0xF6, 0xDE, "poller passes rbx instead of r14 as 0x2cbbbe0 rsi"),
    (0x2AEC141 + 4, 0xE0, 0xE8, "twin parent result rsp+0x3e0 -> rsp+0x3e8"),
    (0x2CC1363 + 3, 0x36, 0x3E, "name-length table base 0x4588a0 -> 0x4588a8"),
    (0x2CA5A1D + 2, 0x04, 0x01, "child drop compares state 1 instead of 4"),
    # review of 9fcbf4d04a, poller state branches
    (0x2CBC563 + 1, 0x01, 0x04, "parent Ready path stores state 4 instead of 1"),
    (0x2CB77DE + 3, 0x49, 0x4A, "poller state read rbx+0x1749 -> rbx+0x174a"),
    (0x2CB77E5 + 2, 0x04, 0x01, "poller compares the state with 1 instead of 4"),
    # review of 9fcbf4d04a, the sub-future drop 0x2c826a0(self+0x50) and the parent's wrapper drop
    (0x2CC2BD2 + 9, 0x01, 0x03, "fresh arm leaves the sub-future state self+0xfda at 3"),
    (0x2C826A4 + 6, 0x03, 0x01, "sub-future drop frees in state 1 instead of 3"),
    (0x2CC12A8 + 2, 0xE7, 0xFF, "the join passes self (r15) instead of r12 to 0x2c826a0", "receives directly"),
    (0x2CBC4FB + 6, 0x01, 0x03, "parent sets the wrapper state self+0x112a to 3"),
    (0x2CA66C2 + 2, 0x03, 0x01, "wrapper drop runs its child drop in state 1 instead of 3"),
    (0x2CC11C1 + 3, 0x50, 0x58, "r12 definition self+0x50 -> self+0x58"),
    (0x2CBBC79 + 3, 0x28, 0x30, "parent r14 definition self+0x28 -> self+0x30"),
    # review of 9fcbf4d04a, the dispatch and the name tables evaluated from decoded operands
    (0x2CC147F + 3, 0x02, 0x01, "dispatch cmp rcx, 2 -> 1"),
    (0x2CC1472 + 1, 0x02, 0x03, "dispatch default index mov eax, 2 -> 3"),
    (0x2CC1462 + 9, 0x80, 0x40, "dispatch movabs 2^63 -> 2^62"),
    (0x2CC147B + 3, 0xFE, 0xFD, "dispatch lea rcx, [rax-2] -> [rax-3]"),
    (0x2CC136A + 3, 0xC1, 0x81, "name-length table scale 8 -> 4"),
    (0x2CC1375 + 3, 0x82, 0xC2, "name-offset table scale 4 -> 8"),
    (0x2CC135A + 1, 0x02, 0x03, "logged default index mov eax, 2 -> 3"),
    # review of 9fcbf4d04a, finding 4: positive controls; each must break the named expectation
    (0x2CC18ED + 1, 0x8D, 0x8B, "0x2cbfd10 rsi lea [rsp+0xe70] -> mov (receives the box)", "receives directly"),
    (0x2CB7968 + 1, 0x8D, 0x8B, "slot 0x64e7438 rdx lea [rsp+0x118] -> mov (receives the box)", "receives directly"),
    (0x2CC293A + 2, 0xC8, 0xD0, "result copy through slot 0x64df510, not memcpy (receives the result)",
     "receives directly"),
    (0x2CB7960 + 5, 0x02, 0x00, "slot 0x64e7438 rdi rsp+0x278 -> rsp+0x78 (reaches the box slot)",
     "receives by reference"),
    (0x2CBFD2A + 1, 0x8B, 0x89, "0x2cbfd10 load [r13+0x20] -> store (writes into the box)", "escape writes"),
    (0x5C9B83B + 2, 0xF3, 0x33, "0x5c9b830 mov rbx, rsi -> mov [rbx], rsi (stores the arguments)", "escape stores"),
    (0x26004A2 + 3, 0x24, 0x20, "0x2600490 stores rdi at [rax+0x18], not its frame", "escape stores"),
    (0x25FFFA2 + 3, 0x24, 0x20, "0x25fff90 stores rdi at [rax+0x18], not its frame", "escape stores"),
    (0x5A6E034 + 1, 0x8B, 0x89, "0x5a6dd30 load [r12] -> store (writes the box slot)", "escape writes"),
    # review of 32178c036d, finding 1: the enum drop's guard and the off-walk audit
    (0x2CC28D8, 0x7C, 0x7D, "enum drop jl -> jge (the fresh tag runs the box drop 0x2ca6e30)", "enum drop"),
    (0x2CC28D1 + 3, 0x02, 0x01, "enum drop threshold 2^63+2 -> 2^63+1 (the fresh tag runs the box drop)", "enum drop"),
    (0x2CC2BA1 + 4, 0xD8, 0x30, "off-walk dealloc 0x2cc2bab frees [rsp+0x730] (the box), not [rsp+0x7d8]", "off-walk"),
    (0x2CC3C4D + 4, 0xD0, 0x30, "off-walk Once call 0x2cc3c5a gets rdx = rsp+0x730 (holds the box)", "off-walk"),
    (0x2CC1A1B + 1, 0x8B, 0x89, "off-walk load self+0xe0 at 0x2cc1a1b -> store (overwrites the box holder)", "off-walk"),
    # review of 32178c036d, finding 2: the escape scan's memcpy-store, return, memcpy-write and unmodelled-use legs
    (0x2CBFFC9 + 1, 0x90, 0xE0, "0x2cbfd10 memcpy size 0x90 -> 0xe0 (copies the frame slot holding box+0xd88 to its rdi)",
     "escape stores"),
    (0x2CBFFE4, b"\x48\x89\xd8", b"\x4c\x89\xe8", "0x2cbfd10 returns r13 (the box) instead of rbx: mov rax, rbx -> r13",
     "escape stores"),
    (0x2CBFFCE, b"\x48\x89\xdf", b"\x4c\x89\xef", "0x2cbfd10 memcpy destination rbx -> r13 (writes into the box)",
     "escape writes"),
    (0x5C9B859, b"\x84\xc0", b"\x01\xd8", "0x5c9b830 test al, al -> add eax, ebx (reads the argument array)",
     "escape uses"),
    # review of da2751c442, finding 1: every path through the other arms' box drop 0x2cc39a1 to the join
    (0x2CC3999, 0xBB, 0xBD, "mov ebx, 1 -> mov ebp, 1 at 0x2cc3999 (a second tag definition reaches 0x2cc39a1)",
     "arm drop"),
    (0x2CC39EF, b"\x4c\x8b\x3c\x24", b"\x48\x8b\x2c\x24",
     "mov r15, [rsp] -> mov rbp, [rsp] at 0x2cc39ef (redefines the tag between 0x2cc39a1 and the join)", "arm drop"),
    (0x2CC39F8 + 1, 0x85, 0x84, "jne 0x2cc1295 -> je at 0x2cc39f8 (a length tag goes to 0x2cc9321, not the join)",
     "arm drop"),
    (0x2CC1477 + 2, 0x48, 0x49, "dispatch cmovs -> cmovns (a length tag selects the fresh arm 0x2cc1649)", "arm drop"),
]


def patch(va, before, after):
    """A PATCHES entry as a patch map {va: byte}, the bytes it expects at va, and its label."""
    if isinstance(before, int):
        return {va: after}, bytes([before]), "%02x->%02x" % (before, after)
    require(len(before) == len(after) > 1, "patch at %#x: runs of equal length" % va)
    return {va + k: b for k, b in enumerate(after)}, before, "%s->%s" % (before.hex(), after.hex())


# Objects whose receipt by a call the walks check: name -> [(region, lo, hi)]. "Self" is the function's own state.
LOADER_SELF, OUTER_SELF = ("*at:rsp+0x0", 0, 1 << 20), ("*in:rbx", 0, 1 << 20)
TRACKED = {
    "loader fresh arm": [LOADER_SELF, ("rsp", 0x20, 0x28), ("*at:rsp+0x98", 0, 0x3B8),
                         ("*ret:*0x64e73a0@0x2cc19ea:rax", 0, 0x42C8)],
    "parent ready": [OUTER_SELF, ("rsp", 0x2D50, 0x2D50 + 0x3B8), ("rsp", 0x6A0, 0x6A0 + 0x3B8),
                     ("*at:rsp+0xa20", 0, 0x42C8)],
    "poller": [OUTER_SELF, ("rsp", 0xAB0, 0xAB8), ("*at:rsp+0xab0", 0, 0x42C8)],
}
WINDOW, DEPTH = 0x400, 3        # by-reference test: bytes scanned past each followed pointer, pointers followed
LOG_CALL, LOG_ARGUMENTS = 0x2CC2B8E, 6                  # the log call and its format-argument count


def run(code, name, seed=None, effects=None, snap=(), forks=()):
    function, start, decisions, stop = PATHS[name]
    flow = Flow(effects, snap, TRACKED.get(name, ()), forks)
    for reg, value in SEEDS.get(name, {}).items():
        flow.regs[reg] = value
    if seed:
        seed(flow)
    branches = rl.walk(code, start, decisions, stop, flow)
    return flow, dict(function="%#x" % function, start="%#x" % start, stop="%#x" % stop, branches=len(branches),
                      indexed=[["%#x" % va, text(base)] for va, base in flow.indexed],
                      indexed_stores=["%#x" % va for va in flow.unplaced],
                      watch={"%#x" % va: text(value) for va, value in sorted(flow.seen.items())},
                      derived={"%#x" % va: d for va, d in sorted(flow.derived.items())},
                      contradicted=["%#x" % va for va, d in sorted(flow.derived.items()) if decisions[va] != d],
                      byte_reads={"%#x" % va: [text(p), v] for va, (p, v) in sorted(flow.byte_reads.items())},
                      by_reference=flow.refs)


MASK = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: (1 << 64) - 1}
KEEPS_FLAGS = ("mov", "movzx", "movsx", "movsxd", "lea", "push", "pop", "jmp", "jcc", "movx", "movsd", "movq",
               "movss", "nop", "cmov", "set", "xorps", "movd", "movdout", "pushi", "pushm")


def condition(cc, f):
    """x86 condition code `cc` on known flags; None for the parity conditions."""
    base = {0: f["of"], 2: f["cf"], 4: f["zf"], 6: f["cf"] or f["zf"], 8: f["sf"], 12: f["sf"] != f["of"],
            14: f["zf"] or f["sf"] != f["of"]}.get(cc & ~1)
    return None if base is None else base != bool(cc & 1)


class Flow(rl.Flow):
    """The restore-link Flow plus:
    - indexed memory operands (`[base + index*scale + disp]`): a load gives an unknown value, an indirect call
      through one is an opaque call, and a store is recorded as unplaced (and forgets every known byte);
    - WATCH snapshots one register before the instruction at a VA;
    - concrete tracking: bytes stored from immediates or from registers with a known low byte, registers set
      from immediates, from known bytes (movzx) or by `xor r, r`, and the flags of `cmp`/`test` on known
      operands. A jcc met with known flags records its derived outcome. Any other write forgets what it
      overwrites; a call forgets the volatile registers, the flags and every byte of each region one of its
      argument registers points into (callees write only inside the objects their arguments designate);
    - `effects`: va -> function(flow, arguments), run after the call at that VA."""

    WATCH = {0x2CC1354: 3, 0x2CC9332: 15, 0x2CBDB10: 3}       # rbx, r15, rbx
    READS = (0x2CB77DE,) + STATE_READS                         # byte reads to record

    def __init__(self, effects=None, snap=(), tracked=(), forks=()):
        super().__init__()
        self.tracked, self.refs = list(tracked), []
        self.indexed, self.unplaced, self.seen = [], [], {}
        self.bytes, self.known, self.low, self.flags = {}, {}, {}, None
        self.derived, self.byte_reads, self.effects = {}, {}, effects or {}
        self.snap, self.snaps, self.snap_words = set(snap), {}, {}
        self.fork_at, self.forks, self.fragment = set(forks), {}, None

    def write(self, place, width, values, va):
        region, lo = place
        for k in range(lo, lo + width):
            self.bytes.pop((region, k), None)
        super().write(place, width, values, va)

    def holds(self, word):
        p = rl.Flow.pointer(word)
        return any(p[0] == region and lo <= p[1] < hi for region, lo, hi in self.tracked)

    def by_reference(self, va, label, arguments):
        """Tracked values a call can reach through its pointer arguments: words the walk has stored at most
        WINDOW bytes past an argument pointer, or past a stored pointer followed from there (up to DEPTH hops).
        Direct hits (an argument register itself pointing into a tracked object) are pointers_into's."""
        regions = {}
        for (region, off), word in self.store.items():
            regions.setdefault(region, []).append((off, word))
        offsets = {}
        for region, entries in regions.items():
            entries.sort(key=lambda e: e[0])
            offsets[region] = [e[0] for e in entries]
        for reg, value in arguments.items():
            frontier, seen = [(rl.Flow.pointer(value), [reg])], set()
            for _ in range(DEPTH):
                following = []
                for (region, base), path in frontier:
                    if (region, base) in seen:
                        continue
                    seen.add((region, base))
                    keys = offsets.get(region, [])
                    lo, hi = bisect.bisect_left(keys, base), bisect.bisect_left(keys, base + WINDOW)
                    for off, word in regions.get(region, [])[lo:hi]:
                        step = path + ["%s+%#x" % (text((region, base)), off - base)]
                        if self.holds(word):
                            self.refs.append(["%#x" % va, label] + step + [text(word)])
                        else:
                            following.append((rl.Flow.pointer(word), step))
                frontier = following

    def call(self, r, label):
        arguments = {rl.NAMES[g]: self.reg(g) for g in rl.ARGS}
        if r.va in self.snap:
            self.snaps[r.va] = (arguments, dict(self.bytes))
            self.snap_words[r.va] = dict(self.store)
        if self.tracked:
            self.by_reference(r.va, label, arguments)
        super().call(r, label)
        regions = {rl.Flow.pointer(v)[0] for v in arguments.values()}
        self.bytes = {k: v for k, v in self.bytes.items() if k[0] not in regions}
        if r.va in self.effects:
            self.effects[r.va](self, arguments)

    def value(self, op, width):
        if op[0] == "i":
            return op[1] & MASK[width]
        if op[0] == "r":
            if op[1] in self.known:
                return self.known[op[1]] & MASK[width]
            return self.low.get(op[1]) if width == 1 else None
        if op[0] == "m" and op[2] is None and width == 1:
            return self.bytes.get(self.where(op))
        return None

    def concrete(self, r):
        """Effects of `r` on the concrete state, computed before the symbolic step: (register update, store)."""
        if r.op == "jcc" and self.flags is not None:
            taken = condition(r.cc, self.flags)
            if taken is not None:
                self.derived[r.va] = "taken" if taken else "fall"
        if r.op in ("cmp", "test"):
            w = r.width
            x_, y_ = self.value(r.a, w), self.value(r.b, w)
            if r.va in self.READS and r.a[0] == "m" and r.a[2] is None and w == 1:
                self.byte_reads[r.va] = (self.where(r.a), x_)
            self.flags = None
            if x_ is not None and y_ is not None:
                top = 8 * w - 1
                res = ((x_ - y_) if r.op == "cmp" else (x_ & y_)) & MASK[w]
                self.flags = dict(zf=res == 0, sf=bool(res >> top & 1), cf=r.op == "cmp" and x_ < y_,
                                  of=r.op == "cmp" and bool(((x_ ^ y_) & (x_ ^ res)) >> top & 1))
            return None, None
        if r.op not in KEEPS_FLAGS:
            self.flags = None
        a, b = r.a, r.b
        if r.op in ("call", "calli", "jcc", "jmp", "push", "pushi", "pushm") or a is None:
            return None, None
        if a[0] == "m":
            if r.op != "mov" or a[2] is not None:
                return None, None
            v = self.value(b, r.width)
            return None, (self.where(a), None if v is None else list(v.to_bytes(r.width, "little")))
        if a[0] != "r":
            return None, None
        full, low = None, None
        if r.op == "mov" and b[0] in ("i", "r"):
            v = self.value(b, r.width)
            if r.width in (4, 8):
                full = v
            elif r.width == 1:
                low = v
        elif r.op == "movzx" and b[0] == "m" and r.cc == 1:
            full = self.value(b, 1)
            if r.va in self.READS:
                self.byte_reads[r.va] = (self.where(b), full)
        elif r.op == "xor" and a == b and r.width in (4, 8):
            full = 0
        return (a[1], full, low), None

    IMPLICIT = {"mul": (0, 2), "div": (0, 2), "imul1": (0, 2), "cdqe": (0,), "cwde": (0,), "cmpxchg": (0,)}

    def clobbered(self, r):
        """Registers `r` writes besides a register first operand."""
        regs = list(self.IMPLICIT.get(r.op, ()))
        if r.op in ("xchg", "cmpxchg") and r.b and r.b[0] == "r":
            regs.append(r.b[1])
        if r.a and r.a[0] == "h":
            regs.append(r.a[1])
        return regs

    def step(self, r):
        if r.va in self.WATCH:
            self.seen[r.va] = self.reg(self.WATCH[r.va])
        if r.va == ENUM_DROP[0]:            # the inputs of the executed enum drop: r15, [rsp], [r15+0x18], [r15+0x20]
            base = rl.Flow.pointer(self.reg(15))
            self.fragment = dict(r15=self.reg(15), rsp0=self.load(("rsp", 0)),
                                 tag=self.load((base[0], base[1] + 0x18)), payload=self.load((base[0], base[1] + 0x20)))
        if r.va in self.fork_at:            # a copy of the walk's state before a stated branch (off-walk audit)
            saved, self.fork_at, self.forks = (self.fork_at, self.forks), set(), {}
            twin = copy.deepcopy(self)
            self.fork_at, self.forks = saved
            self.forks[r.va] = twin
        update, store = self.concrete(r)
        self.symbolic(r)
        if r.op in ("call", "calli"):
            for g in rl.VOLATILE:
                self.known.pop(g, None)
                self.low.pop(g, None)
            self.flags = None
        for reg in self.clobbered(r):
            self.known.pop(reg, None)
            if r.a and r.a[0] != "h":
                self.low.pop(reg, None)
        if update:
            reg, full, low = update
            self.known.pop(reg, None)
            self.low.pop(reg, None)
            if full is not None:
                self.known[reg] = full
            elif low is not None:
                self.low[reg] = low
        if store and store[1] is not None:
            for k, byte in enumerate(store[1]):
                self.bytes[(store[0][0], store[0][1] + k)] = byte

    def symbolic(self, r):
        indexed = [o for o in (r.a, r.b) if o and o[0] == "m" and o[2] is not None]
        if not indexed:
            return super().step(r)
        base = indexed[0][1]
        self.indexed.append((r.va, self.reg(base) if isinstance(base, int) else "base:%s" % base))
        a, unknown = r.a, "indexed@%#x" % r.va
        if r.op in ("cmp", "test", "jcc", "jmp", "push", "pop"):
            return
        if r.op == "calli":
            self.call(r, unknown)
        elif a and a[0] == "r":
            self.regs[a[1]] = unknown
        elif a and a[0] == "x":
            self.xmm[a[1]] = (unknown, unknown)
        else:
            self.unplaced.append(r.va)
            self.bytes = {}


def pointers_into(flow, ranges, skip=(), start=0):
    """Calls (not memcpy, not the stated producers in `skip`; from the start-th call on) whose argument registers
    point into `ranges`; a symbolic value counts as a pointer to offset 0 of its own region."""
    hits = []
    for va, label, pointers in flow.calls[start:]:
        if label == "memcpy" or va in skip:
            continue
        for reg, value in pointers.items():
            value = rl.Flow.pointer(value)
            if any(value[0] == region and lo <= value[1] < hi for region, lo, hi in ranges):
                hits.append(["%#x" % va, label, reg, value[0], "%#x" % value[1]])
    return hits


def text(value):
    return value if isinstance(value, str) else "%s%+#x" % value


def audited(name):
    """The stated branches of a path whose outcomes are not derived (the off-walk audit's subjects)."""
    return [va for va in sorted(PATHS[name][2]) if va not in EXECUTED and va not in POLLER_STATE]


def hops(code, audit=False):
    out = {}
    flows = {}
    forks = lambda name: audited(name) if audit else ()       # noqa: E731
    flow, info = run(code, "loader fresh arm", snap=(0x2CC12AB, LOG_CALL), forks=forks("loader fresh arm"))
    flows["loader fresh arm"] = flow
    info["enum drop"] = enum_drop(code, flow.fragment)
    loader_end = {off: v for (region, off), v in flow.bytes.items() if region == "*" + SELF}
    info["self bytes at the end"] = {"%#x" % off: v for off, v in sorted(loader_end.items())}
    materialize = [[label, {k: text(p[k]) for k in ("rdi", "rsi", "rdx")}] for va, label, p in flow.calls
                   if va == 0x2CC19EA]
    stores = [s for s in flow.calls if s[1] == "memcpy" and isinstance(s[2]["rdi"], str) and s[2]["rdi"] == OUT]
    info.update(
        materialize=materialize,
        self_e0=text(flow.load(("*" + SELF, 0xE0))), self_18=text(flow.load(("*" + SELF, 0x18))),
        self_20=text(flow.load(("*" + SELF, 0x20))), rsp_20=text(flow.load(("rsp", 0x20))),
        result_380=text(flow.load(("*" + OUT, 0x380))),
        result_head=[["%#x" % va, text(p["rsi"])] for va, label, p in stores],
        into_calls=pointers_into(flow, [("*" + SELF, 0, 1 << 20), ("rsp", 0x20, 0x28), ("*" + OUT, 0, 0x3B8)]),
        into_box=pointers_into(flow, [("*" + BOX, 0, 0x42C8)]),
        tag=as_int(flow.load(("*" + SELF, 0x18))), **{"rbx at 0x2cc1354": as_int(flow.seen.get(0x2CC1354))})
    words = flow.snap_words[LOG_CALL]
    log = flow.snaps[LOG_CALL][0]
    region, base = rl.Flow.pointer(log["rsi"])
    entry = lambda k: [text(words.get((region, base + 16 * k + 8 * i))) for i in (0, 1)]    # noqa: E731
    info["log call"] = dict(rdi=text(log["rdi"]), rsi=text(log["rsi"]), rcx=text(log["rcx"]),
                            arguments=[entry(k) for k in range(LOG_ARGUMENTS)])
    out["loader fresh arm"] = info

    def loader_returns(f, arguments):       # the loader's walk leaves these bytes in its self (the parent's rsi)
        region, base = rl.Flow.pointer(arguments["rsi"])
        for off, v in loader_end.items():
            f.bytes[(region, base + off)] = v
        named_result(f, arguments)
    flow, info = run(code, "parent ready", effects={0x2CBC4B4: loader_returns}, snap=(0x2CBC4E1, 0x2CBC520),
                     forks=forks("parent ready"))
    flows["parent ready"] = flow
    info["self_calls"] = pointers_into(flow, [("*in:rbx", 0, 1 << 20)])
    # bytes the walk leaves known in the parent's self (in:rbx, its entry rsi per the census)
    parent_end = {off: v for (region, off), v in flow.bytes.items() if region == "*in:rbx"}
    info["self bytes at the end"] = {"%#x" % off: v for off, v in sorted(parent_end.items())}
    child = [[label, {k: text(p[k]) for k in ("rdi", "rsi", "rdx")}] for va, label, p in flow.calls if va == 0x2CBC4B4]
    drops = [["%#x" % va, label, text(p["rdi"])] for va, label, p in flow.calls if label == "%#x" % CHILD_DROP]
    result = [flow.load(("*" + OUT, 8 * k)) for k in range(RESULT_WORDS)]
    info.update(child=child, drops=drops, result=dict(all=result == ["at:rsp+%#x" % (0x6A0 + 8 * k) for k in range(RESULT_WORDS)],
                                         word_380=text(result[0x380 // 8])),
                checked_box=text(flow.reg(14)),
                into_calls=pointers_into(flow, [("rsp", 0x2D50, 0x2D50 + 0x3B8), ("rsp", 0x6A0, 0x6A0 + 0x3B8)],
                                         skip=(0x2CBC4B4,)),
                into_box=pointers_into(flow, [("*at:rsp+0xa20", 0, 0x42C8)]))
    out["parent ready"] = info

    def parent_returns(f, arguments):       # the parent's Ready path leaves these bytes at its rsi
        region, base = rl.Flow.pointer(arguments["rsi"])
        for off, v in parent_end.items():
            f.bytes[(region, base + off)] = v
        named_result(f, arguments)
    flow, info = run(code, "poller", effects={0x2CB7771: parent_returns}, forks=forks("poller"))
    flows["poller"] = flow
    info["self_calls"] = pointers_into(flow, [("*in:rbx", 0, 1 << 20)])
    parent = [[label, {k: text(p[k]) for k in ("rdi", "rsi")}] for va, label, p in flow.calls if va == 0x2CB7771]
    info.update(parent=parent, rdi=text(flow.reg(7)), rsi=text(flow.reg(6)), rdx=text(flow.reg(2)),
                setter_copy=[["%#x" % va, text(p["rdi"]), text(p["rsi"])] for va, label, p in flow.calls
                             if label == "memcpy"],
                into_calls=pointers_into(flow, [("rsp", 0xAB0, 0xAB8)]),
                into_box=pointers_into(flow, [("*at:rsp+0xab0", 0, 0x42C8)]))
    out["poller"] = info
    for name, (caller, va, callee, decisions, stop) in DROPS.items():
        out[name] = drop_walk(code, flows[caller], va, callee, decisions, stop)
    if audit:
        out["off-walk"] = off_walk(code, {name: flows[name].forks for name in PATHS})
        out["arm drop"] = arm_drop(code)
    return out


def named_result(flow, arguments):
    """A producer call wrote its 0x3b8-byte result at its rdi: name those words (as loads would) in the store, so
    that the by-reference test sees the box word of the result block (review of 32178c036d, finding 1 audit)."""
    region, base = rl.Flow.pointer(arguments["rdi"])
    for k in range(RESULT_WORDS):
        flow.store[(region, base + 8 * k)] = "at:%s+%#x" % (region, base + 8 * k)


def drop_walk(code, caller, va, callee, decisions, stop):
    """Walk a drop called at `va` from its entry to its `ret`, with the caller's rdi and the bytes the caller's
    walk knows at the call (renamed so they cannot alias the callee's own frame)."""
    arguments, known = caller.snaps[va]
    flow = Flow()
    region, base = rl.Flow.pointer(arguments["rdi"])
    flow.regs[7] = ("caller:" + region, base)
    flow.bytes = {("caller:" + r, off): v for (r, off), v in known.items() if r != "rsp"}
    branches = rl.walk(code, callee, decisions, stop, flow)
    r = x.decode(code.read, stop)
    return dict(call="%#x" % va, callee="%#x" % callee, rdi=text(arguments["rdi"]), branches=len(branches),
                state={"%#x" % v: [text(p), b] for v, (p, b) in sorted(flow.byte_reads.items())},
                derived={"%#x" % v: d for v, d in sorted(flow.derived.items())},
                contradicted=["%#x" % v for v, d in sorted(flow.derived.items()) if decisions[v] != d],
                calls=["%#x" % c[0] for c in flow.calls], stores=sorted({k[0] for k in flow.store}),
                ends=r.op)


def walk_vas(code, name):
    """The VAs of a path, in order."""
    function, va, decisions, stop = PATHS[name]
    out = []
    while va != stop:
        r = x.decode(code.read, va)
        out.append(va)
        va = (r.target if decisions[va] == "taken" else r.next) if r.op == "jcc" else (r.target if r.op == "jmp" else r.next)
    return out


DROP_CALLEES = {"%#x" % va for va in (BOX_DROP, SUB_DROP, CHILD_DROP, WRAPPER_DROP)}
# the tag (rbp) and payload (rbx) definitions that reach the join 0x2cc1295 (loader census)
JOIN_DEFINITIONS = (0x2CC1283, 0x2CC2BCE, 0x2CC376F, 0x2CC3958, 0x2CC3BEB, 0x2CC121C, 0x2CC2BBD, 0x2CC35D6, 0x2CC3985,
                    0x2CC3999)


def off_walk(code, forks):
    """Each audited stated branch's other side: the CFG region forward from the successor the walk does not take,
    up to the VAs where it meets the walk again. Regions of at most AUDIT_LIMIT instructions are explored path by
    path from a copy of the walk's state at the branch (explore). Larger regions are other arms of the loader:
    the join definitions and drop calls they contain are listed instead."""
    out = {}
    for name, (function, start, decisions, stop) in PATHS.items():
        g = Cfg(code, function, FDES[function])
        on = set(walk_vas(code, name))
        for va in audited(name):
            r = x.decode(code.read, va)
            entry = r.next if decisions[va] == "taken" else r.target
            region, meets, todo = set(), set(), [entry]
            while todo:
                v = todo.pop()
                if v in region:
                    continue
                if v in on:
                    meets.add(v)
                    continue
                require(v in g.index, "off-walk region of %#x leaves the FDE at %#x" % (va, v))
                region.add(v)
                todo += g.succ[v]
            info = dict(path=name, entry="%#x" % entry, instructions=len(region),
                        meets=["%#x" % v for v in sorted(meets)],
                        drop_calls=[r_ for r_ in (row(g, v) for v in sorted(region))
                                    if r_[1] == "call" and r_[2] in DROP_CALLEES])
            if len(region) <= AUDIT_LIMIT:
                info.update(explore(code, g, forks[name][va], entry, on, TRACKED[name], BOXES[name]))
            else:
                info["join definitions"] = ["%#x" % v for v in sorted(region) if v in JOIN_DEFINITIONS]
            out["%#x" % va] = info
    return out


# The other arms' box drop (review of da2751c442, finding 1). The regions on the other side of 0x2cc1d19, 0x2cc29d1 and
# 0x2cc2be3 call the box drop 0x2ca6e30 at 0x2cc39a1 (rdi = r14 = [self+0xe0], loaded at 0x2cc37a2) and reach the join
# 0x2cc1295. On every path through that call the tag rbp is the word loaded at 0x2cc3958, [self+0xf8]: the length of
# the vector of 4-byte elements whose capacity word is self+0xe8 and buffer self+0xf0 (0x2cc396b..0x2cc3991 copy
# length*4 bytes from the buffer into a new allocation; 0x2cc39b1..0x2cc39cb free capacity*4 bytes of the buffer).
# ASSUMED, not derived from the bytes: that length is at most isize::MAX / 4 (a Rust vector of 4-byte elements cannot
# hold more), so its bit 63 is clear. The compare 0x2cc39de..0x2cc39f8 and the dispatch are executed on ARM_TAGS,
# which include LENGTH_BOUND and the largest word whose bit 63 is clear.
ARM_DROP, ARM_TAG, ARM_RDI = 0x2CC39A1, 0x2CC3958, 0x2CC399E
ARM_EXITS = (0x2CC1295, 0x2CC9321)          # the join, and 0x2cc9321 (stores tag 2 to the result, state 3)
ARM_COMPARE = (0x2CC39DE, (0x2CC1295, 0x2CC39FE))
TAG_STORE, PAYLOAD_STORE = 0x2CC129C, 0x2CC12A0       # the join's stores of the tag and payload into self+0x18/+0x20
LENGTH_BOUND = ((1 << 63) - 1) // 4
ARM_TAGS = (0, 1, 0x10, LENGTH_BOUND, (1 << 63) - 1)
ARM_ROWS = (0x2CC3797, 0x2CC37A2, 0x2CC3843, 0x2CC3847, 0x2CC3954, 0x2CC3958, 0x2CC395F, 0x2CC3962, 0x2CC3964,
            0x2CC396B, 0x2CC3973, 0x2CC3976, 0x2CC3985, 0x2CC3991, 0x2CC3999, 0x2CC399E, 0x2CC39A1, 0x2CC39B1,
            0x2CC39BE, 0x2CC39C5, 0x2CC39CB, 0x2CC39DE, 0x2CC39E8, 0x2CC39EC, 0x2CC39F8, 0x2CC39FE)
# [rsp] (self) is read at these VAs on the way from the box drop to the dispatch
SELF_READS = (0x2CC3797, 0x2CC3954, 0x2CC39EF, DISPATCH[0])


def arm_drop(code):
    """Every path through the box drop call ARM_DROP: reaching definitions of its rdi (and of that register's
    sources) and of the tag rbp, of [rsp] where self is read, the instructions from the call to ARM_EXITS (no rbp
    writer), whether the join's tag store can run again before the dispatch, and the decoded compare (to the join or
    0x2cc9321) and dispatch executed on each tag in ARM_TAGS."""
    g = Cfg(code, LOADER, FDES[LOADER])

    def reach(va, test):
        defs, entry = g.reaching(va, test)
        return dict(defs=[row(g, d) for d in defs], entry=entry)
    after = g.forward(ARM_DROP, stop=ARM_EXITS)
    inside = sorted(after - set(ARM_EXITS))
    out = dict(
        rows=[row(g, va) for va in ARM_ROWS],
        rdi=reach(ARM_DROP, writes_reg("rdi")), r14=reach(ARM_RDI, writes_reg("r14")),
        rdx=reach(0x2CC37A2, writes_reg("rdx")), rbp=reach(ARM_DROP, writes_reg("rbp")),
        rax=reach(ARM_TAG, writes_reg("rax")), r12=reach(0x2CC39B1, writes_reg("r12")),
        rsp0={"%#x" % va: reach(va, lambda i: stores_to(i, rsp_base, 0, 8)) for va in SELF_READS},
        self_e0_writers_reaching=["%#x" % w for w in (0x2CC19F4, 0x2CC20C7) if 0x2CC37A2 in g.forward(w)],
        after=dict(instructions=len(inside), exits=["%#x" % v for v in sorted(after) if v in ARM_EXITS],
                   rbp_writers=[row(g, v) for v in inside if writes_reg("rbp")(g.ins(v))]),
        join=[row(g, va) for va in (TAG_STORE, PAYLOAD_STORE)],
        tag_store_before_dispatch=TAG_STORE in g.forward(PAYLOAD_STORE, stop={DISPATCH[0]}),
        dispatch_after_join=DISPATCH[0] in g.forward(PAYLOAD_STORE))
    tags = {}
    for tag in ARM_TAGS:
        end, _, trace = execute(code, ARM_COMPARE[0], ARM_COMPARE[1], {5: tag, 4: ("rsp", 0)},
                                {("rsp", 0): ("self", 0), ("rsp", 8): ("at:rsp+0x8", 0)})
        d_end, _, d_trace = execute(code, DISPATCH[0], DISPATCH_ENDS, {4: ("rsp", 0)},
                                    {("rsp", 0): ("self", 0), ("self", 0x18): tag})
        tags["%#x" % tag] = [{t[0]: t[1] for t in trace}, "%#x" % end, d_trace[0][2], {t[0]: t[1] for t in d_trace},
                             "%#x" % d_end]
    out["tags"] = tags
    return out


def forget(flow, ins):
    """An instruction the shared decoder does not decode (here `lock xadd`): forget what it writes."""
    require(not (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL) or ins.group(capstone.CS_GRP_RET)),
            "undecoded control transfer at %#x" % ins.address)
    for reg in ins.regs_access()[1]:
        reg = full(ins.reg_name(reg))
        if reg in rl.NAMES:
            n = rl.NAMES.index(reg)
            flow.regs[n] = "undecoded@%#x" % ins.address
            flow.known.pop(n, None)
            flow.low.pop(n, None)
    for op in mem_ops(ins):
        if op.access & capstone.CS_AC_WRITE:
            require(op.mem.index == 0 and op.mem.base not in (0, cx.X86_REG_RIP), "undecoded store at %#x" % ins.address)
            base = full(ins.reg_name(op.mem.base))
            region, offset = ("rsp", 0) if base == "rsp" else rl.Flow.pointer(flow.reg(rl.NAMES.index(base)))
            flow.write((region, offset + op.mem.disp), op.size, None, ins.address)
    flow.flags = None


# the box as each path names it: the materializer's return value, then the loader's result word +0x380 in the parent
# (rsp+0x6a0+0x380) and the parent's result word +0x380 in the poller (rsp+0x730+0x380)
BOXES = {"loader fresh arm": BOX, "parent ready": "at:rsp+0xa20", "poller": "at:rsp+0xab0"}


def explore(code, g, twin, entry, on, tracked, box, limit=4000):
    """Run every path from `entry` with a copy of the walk's state `twin` until it meets the walk (`on`), returns,
    traps (ud2) or jumps indirectly; a VA is run at most twice per path. Reports how the paths end, the calls whose
    argument registers point into a tracked object (directly, or by reference as on the walk), and the words that
    hold the box before the branch that a path leaves holding something else."""
    holders = sorted(k for k, v in twin.store.items() if v == box)
    calls, refs = len(twin.calls), len(twin.refs)
    todo, ends, receives, by_reference, moved, paths = [(entry, copy.deepcopy(twin), {})], set(), set(), set(), set(), 0
    while todo:
        va, flow, visits = todo.pop()
        paths += 1
        require(paths <= limit, "too many off-walk paths from %#x" % entry)
        while True:
            if va in on:
                end = ("meets", va)
                break
            require(va in g.index, "off-walk path leaves the FDE at %#x" % va)
            visits[va] = visits.get(va, 0) + 1
            if visits[va] > 2:
                end = ("loop", va)
                break
            try:
                r = x.decode(code.read, va)
            except x.EvidenceError:
                ins = g.ins(va)
                forget(flow, ins)
                va = ins.address + ins.size
                continue
            if r.op in ("ret", "ud2", "jmpi"):
                end = (r.op, va)
                break
            flow.step(r)
            if r.op == "jcc":
                todo.append((r.target, copy.deepcopy(flow), dict(visits)))
                va = r.next
            else:
                va = r.target if r.op == "jmp" else r.next
        ends.add(end)
        receives.update(tuple(h) for h in pointers_into(flow, tracked, start=calls))
        by_reference.update(tuple(h) for h in flow.refs[refs:])
        moved.update(k for k in holders if flow.load(k) != box)
    return dict(paths=paths, ends=sorted("%s %#x" % e for e in ends), receives=sorted(list(h) for h in receives),
                by_reference=sorted(list(h) for h in by_reference), moved=sorted(text(k) for k in moved),
                holders=[text(k) for k in holders])


class Cfg:
    """Capstone sweep and CFG of one FDE over (possibly patched) bytes; jump tables are resolved."""

    def __init__(self, code, start, end):
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        cs.detail = True
        self.start, self.end, self.code = start, end, code
        self.rows = list(cs.disasm(code.read(start, end - start), start))
        require(self.rows and self.rows[-1].address + self.rows[-1].size == end, "sweep %#x..%#x" % (start, end))
        self.index = {ins.address: n for n, ins in enumerate(self.rows)}
        bases = {}
        for n, ins in enumerate(self.rows):
            if ins.mnemonic == "jmp" and ins.operands[0].type == cx.X86_OP_REG:
                bases[ins.address] = self.table_base(n)
        ordered = sorted(b for b in bases.values() if b is not None)
        self.tables, self.succ, self.pred = {}, {}, {}
        for ins in self.rows:
            nxt, m = ins.address + ins.size, ins.mnemonic
            if m in ("ret", "ud2") or (m == "call" and ins.op_str == "%#x" % rl.UNWIND_RESUME):
                succ = []
            elif m == "jmp" and ins.operands[0].type == cx.X86_OP_IMM:
                succ = [ins.operands[0].imm]
            elif m == "jmp" and ins.operands[0].type == cx.X86_OP_MEM:
                succ = []                                       # tail call through a slot
            elif m == "jmp":
                base = bases[ins.address]
                require(base is not None, "unresolved indirect jump %#x" % ins.address)
                limit = next((b for b in ordered if b > base), base + 4 * 256)
                targets = []
                for k in range((limit - base) // 4):
                    t = base + struct.unpack("<i", code.read(base + 4 * k, 4))[0]
                    if t not in self.index:
                        break
                    targets.append(t)
                require(targets, "empty jump table at %#x" % ins.address)
                self.tables[ins.address] = ["%#x" % base, len(targets)]
                succ = sorted(set(targets))
            elif m.startswith("j"):
                succ = [ins.operands[0].imm, nxt]
            else:
                succ = [nxt]
            self.succ[ins.address] = succ
            for t in succ:
                self.pred.setdefault(t, []).append(ins.address)

    def table_base(self, n):
        for back in range(n - 1, max(n - 12, -1), -1):
            p = self.rows[back]
            if p.mnemonic == "lea" and p.operands[1].type == cx.X86_OP_MEM and p.operands[1].mem.base == cx.X86_REG_RIP:
                return p.address + p.size + p.operands[1].mem.disp
        return None

    def ins(self, va):
        return self.rows[self.index[va]]

    def forward(self, src, stop=()):
        seen, todo = set(), [src]
        while todo:
            va = todo.pop()
            if va in seen or va not in self.index:
                continue
            seen.add(va)
            if va not in stop:
                todo += self.succ[va]
        return seen

    def reaching(self, use, is_def):
        defs, seen, todo, entry = set(), set(), list(self.pred.get(use, [])), False
        while todo:
            va = todo.pop()
            if va in seen:
                continue
            seen.add(va)
            if is_def(self.ins(va)):
                defs.add(va)
                continue
            entry |= va == self.start
            todo += self.pred.get(va, [])
        return sorted(defs), entry


FULL = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp",
        "ax": "rax", "al": "rax", "bx": "rbx", "bl": "rbx", "cx": "rcx", "cl": "rcx", "dx": "rdx", "dl": "rdx",
        "si": "rsi", "sil": "rsi", "di": "rdi", "dil": "rdi", "bp": "rbp", "bpl": "rbp"}
VOLATILE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")


def full(name):
    if name in FULL:
        return FULL[name]
    for r in ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
        if name.startswith(r) and name[len(r):] in ("", "d", "w", "b"):
            return r
    return name


def writes_reg(reg):
    def test(ins):
        if ins.mnemonic in ("cmp", "test") or ins.mnemonic.startswith("j"):
            return False
        if ins.mnemonic == "call":
            return reg in VOLATILE
        return reg in [full(ins.reg_name(r)) for r in ins.regs_access()[1]]
    return test


def reads_reg(ins, reg):
    return reg in [full(ins.reg_name(r)) for r in ins.regs_access()[0]]


def mem_ops(ins):
    for op in ins.operands:
        if op.type == cx.X86_OP_MEM:
            yield op


def stores_to(ins, base_test, lo, hi):
    if ins.mnemonic in ("cmp", "test", "lea", "call", "push", "pop") or ins.mnemonic.startswith("j"):
        return False
    return any(op.access & capstone.CS_AC_WRITE and op.mem.index == 0 and base_test(ins, op.mem.base)
               and op.mem.disp < hi and op.mem.disp + op.size > lo for op in mem_ops(ins))


def row(g, va):
    return ["%#x" % va, g.ins(va).mnemonic, g.ins(va).op_str]


def self_classifier(g):
    """'self' when every reaching definition of the base register loads [rsp] (or copies such a register)."""
    memo = {}

    def kind(va, reg, depth=0):
        key = (va, reg)
        if key in memo:
            return memo[key]
        memo[key] = "other"
        defs, entry = g.reaching(va, writes_reg(reg))
        kinds = {"entry"} if entry else set()
        for d in defs:
            ins = g.ins(d)
            ops = ins.operands
            if ins.mnemonic == "mov" and ops[1].type == cx.X86_OP_MEM and ops[1].mem.base == cx.X86_REG_RSP \
                    and ops[1].mem.disp == 0 and ops[1].mem.index == 0 and ops[1].size == 8:
                kinds.add("self")
            elif ins.mnemonic == "mov" and ops[1].type == cx.X86_OP_REG and ops[1].size == 8 and depth < 6:
                kinds.add(kind(d, full(ins.reg_name(ops[1].reg)), depth + 1))
            else:
                kinds.add("other")
        memo[key] = "self" if kinds == {"self"} else ("other" if "self" not in kinds else "mixed")
        return memo[key]

    def base_test(ins, base):
        if base in (0, cx.X86_REG_RSP, cx.X86_REG_RIP):
            return False
        return kind(ins.address, full(ins.reg_name(base))) != "other"
    return kind, base_test


def rsp_base(ins, base):
    return base == cx.X86_REG_RSP


def loader_census(code):
    g = Cfg(code, LOADER, FDES[LOADER])
    kind, self_base = self_classifier(g)
    out = {"jump tables": len(g.tables)}
    for off in (0x18, 0x20, 0xE0):
        out["self+%#x writers" % off] = [row(g, i.address) + [kind(i.address, full(i.reg_name(op.mem.base)))]
                                         for i in g.rows if stores_to(i, self_base, off, off + 8)
                                         for op in mem_ops(i) if op.access & capstone.CS_AC_WRITE][:8]
    out["self address leas below +0x28"] = [row(g, i.address) for i in g.rows if i.mnemonic == "lea"
                                            and self_base(i, i.operands[1].mem.base)
                                            and 0 <= i.operands[1].mem.disp < 0x28]
    pads = [int(r[0], 16) for r in out["self address leas below +0x28"]]
    out["those leas reach the dispatch"] = any(DISPATCH[0] in g.forward(v) for v in pads)
    defs, entry = g.reaching(0x2CC2949, lambda i: stores_to(i, rsp_base, 0x20, 0x28))
    out["[rsp+0x20] at 0x2cc2949"] = dict(defs=[row(g, d) for d in defs], entry=entry)
    between = g.forward(0x2CC16AE, stop={0x2CC2949})
    out["rsp leas below +0x28 after 0x2cc16ae"] = sorted({"%#x" % op.mem.disp for v in between
                                                          if g.ins(v).mnemonic == "lea" for op in mem_ops(g.ins(v))
                                                          if op.mem.base == cx.X86_REG_RSP and op.mem.disp < 0x28})
    for reg, va in (("r15", 0x2CC16AE), ("rbp", 0x2CC129C), ("rbx", 0x2CC12A0)):
        defs, entry = g.reaching(va, writes_reg(reg))
        out["%s at %#x" % (reg, va)] = dict(defs=[row(g, d) for d in defs], entry=entry)
    out["join predecessors"] = ["%#x" % p for p in sorted(g.pred.get(0x2CC1295, []))]
    out["dispatch only after the join"] = DISPATCH[0] not in g.forward(LOADER, stop={0x2CC1295})
    out["0x2cc20c7 reaches the fresh or upgrade reads"] = any(v in g.forward(0x2CC20C7) for v in (0x2CC2BBD, 0x2CC35D6))
    out["ready epilogue"] = [row(g, va) for va in (0x2CC2988, 0x2CC298A, 0x2CC9332)]
    out["dispatch arms 0 and 1"] = [row(g, va) for va in (0x2CC1523, 0x2CC1527, 0x2CC152B, 0x2CC1649, 0x2CC164D,
                                                          0x2CC1651)]
    out["pending stores"] = [row(g, va) for va in (0x2CC73F5, 0x2CC9329)]
    out["enum drop"] = [row(g, va) for va in (0x2CC28C3, 0x2CC28D1, 0x2CC28D5, 0x2CC28D8, 0x2CC28DA, 0x2CC28F1,
                                              0x2CC28F3, 0x2CC28F7, 0x2CC290F)]
    tail = g.ins(0x2CC290F)
    out["enum drop dealloc slot"] = "%#x" % (tail.address + tail.size + tail.operands[0].mem.disp)
    out["drop calls"] = [row(g, i.address) for i in g.rows if i.mnemonic == "call" and i.op_str in DROP_CALLEES]
    out["seed r12"] = seed_chain(g, PATHS["loader fresh arm"][1], "r12")
    out["output pointer"] = dict(
        writers=[row(g, i.address) for i in g.rows if stores_to(i, rsp_base, 0x98, 0xA0)],
        loads=[row(g, i.address) for i in g.rows if i.mnemonic == "mov" and i.op_str.endswith("[rsp + 0x98]")],
        rdi_from_entry=[row(g, i.address) for i in g.rows if reads_reg(i, "rdi")
                        and g.reaching(i.address, writes_reg("rdi"))[1]])
    return out


def seed_chain(g, va, reg):
    """Reaching definitions of `reg` at `va`, then of the base register of each `lea`/`mov` definition, then of
    that register's own source when it is a register copy (enough to reach the entry register)."""
    defs, entry = g.reaching(va, writes_reg(reg))
    out = dict(defs=[row(g, d) for d in defs], entry=entry, bases={})
    for d in defs:
        ins = g.ins(d)
        src = ins.operands[1]
        base = full(ins.reg_name(src.mem.base if src.type == cx.X86_OP_MEM else src.reg))
        bdefs, bentry = g.reaching(d, writes_reg(base))
        hop = dict(reg=base, defs=[row(g, b) for b in bdefs], entry=bentry)
        for b in bdefs:
            bins = g.ins(b)
            if bins.mnemonic == "mov" and bins.operands[1].type == cx.X86_OP_REG:
                srcreg = full(bins.reg_name(bins.operands[1].reg))
                sdefs, sentry = g.reaching(b, writes_reg(srcreg))
                hop["%#x %s" % (b, srcreg)] = dict(defs=[row(g, z) for z in sdefs], entry=sentry)
        out["bases"]["%#x" % d] = hop
    return out


# The calls that can read a tracked value through a pointer argument (by_reference), and what their callees do
# with that pointer: name -> (function, {register: loads needed from the register to reach the tracked value}).
ESCAPES = {
    "0x2cc18f5 -> 0x2cbfd10": (0x2CBFD10, {"rsi": 1}),                  # rsi = rsp+0xe70, which holds the box
    "0x2cc2b8e -> 0x5c9b830": (0x5C9B830, {"rsi": 2, "rcx": 1}),        # rsi = format arguments, rcx = rsp+0x730
    "log argument 3 formatter 0x2600490": (0x2600490, {"rdi": 1}),      # its rdi is rsp+0x690 (box at +0xa0)
    "log arguments 4, 5 formatter 0x25fff90": (0x25FFF90, {"rdi": 1}),  # rsp+0xa0 (self+0x50), rsp+0x730 (box)
    "0x2cb7970 -> 0x5a6dd30": (0x5A6DD30, {"rdx": 1}),                  # rdx = rsp+0x118, which holds the box
}
ARG_NAMES = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
# The calls inside each scanned callee that may receive a tracked value (over-approximate; not followed)
ESCAPE_PASSES = {
    "0x2cc18f5 -> 0x2cbfd10": [["0x2cbfd92", "*0x64e5be8", "rsi"], ["0x2cbfe14", "0x451d490", "rdi"],
                               ["0x2cbfe14", "0x451d490", "rsi"], ["0x2cbfe14", "0x451d490", "rcx"],
                               ["0x2cbfe99", "0x22bd170", "rsi"], ["0x2cbff63", "0x2af6580", "rdi"],
                               ["0x2cbff63", "0x2af6580", "rsi"], ["0x2cbff63", "0x2af6580", "rcx"],
                               ["0x2cbff8b", "0x5acfd40", "rdi"], ["0x2cbffa5", "0x5ad0110", "rdi"],
                               ["0x2cbffdf", "0x2ca03a0", "rdi"]],
    "0x2cc2b8e -> 0x5c9b830": [["0x5c9b854", "0x5c9b5d0", "rsi"], ["0x5c9b854", "0x5c9b5d0", "rcx"],
                               ["0x5c9b884", "*0x64e7368", "rdx"]],
    "log argument 3 formatter 0x2600490": [["0x26004cb", "*0x64df6f0", "rdi"], ["0x26004cb", "*0x64df6f0", "rcx"]],
    "log arguments 4, 5 formatter 0x25fff90": [["0x25fffcb", "*0x64df6f0", "rdi"], ["0x25fffcb", "*0x64df6f0", "rcx"]],
    "0x2cb7970 -> 0x5a6dd30": [["0x5a6dd5b", "*0x64e0990", "rdx"], ["0x5a6deb8", "0x4e4a740", "rdi"],
                               ["0x5a6deb8", "0x4e4a740", "rsi"], ["0x5a6dece", "*%#x" % DEALLOC_SLOT, "rsi"]],
}

VECTOR_MOVES = ("movups", "movaps", "movdqu", "movdqa", "movupd", "movapd")


def uses(code, function, sources):
    """Where a function's pointer arguments go, over its whole CFG (a may-analysis iterated to a fixpoint).
    A location (a register, or an 8-byte slot of the function's frame keyed by its offset from the entry rsp)
    holds facts: a level (the number of loads still needed to reach the tracked value; 0 = the tracked pointer
    or a pointer derived from it by an offset), ("addr", off) for a frame address, or ("imm", v).
    - A load through a level-L pointer (any displacement) gives level L-1; loads through frame addresses read the
      exact slot. Loads through a level-0 pointer read the tracked object's contents, which are not followed.
    - memcpy through the slot 0x64df508 with an immediate size copies the facts of the source slots.
    - Any other call or tail jump "may receive" a tracked value when an argument register holds a level, or a
      frame address with a held slot within WINDOW bytes past it; such calls are reported, not followed.
    Reports writes through a held pointer, stores of a held value outside the frame, the calls that may receive
    one, returns of a held rax, and any other instruction that reads a held value (unmodelled)."""
    g = Cfg(code, function, FDES[function])
    order = {ins.address: n for n, ins in enumerate(g.rows)}
    state, todo = {function: (0, frozenset(sources.items()))}, [function]

    def transfer(ins, delta, current):
        held = {}
        for loc, fact in current:
            held.setdefault(loc, set()).add(fact)
        events, ops, m, here = [], ins.operands, ins.mnemonic, "%#x" % ins.address
        name = lambda r: full(ins.reg_name(r))
        new = {k: set(v) for k, v in held.items()}

        def levels(facts):
            return {f for f in facts if isinstance(f, int)}

        def addrs(facts):
            return {f[1] for f in facts if isinstance(f, tuple) and f[0] == "addr"}

        def slots(lo, hi):
            return {f for loc, fs in held.items() if isinstance(loc, int) and lo <= loc < hi for f in fs}

        def reaching(facts):            # levels a callee can reach from a value
            return levels(facts) | {lv + 1 for off in addrs(facts) for lv in levels(slots(off, off + WINDOW))}

        def frame_of(op):               # exact frame offsets an rsp- or frame-address-based operand may denote
            if op.type != cx.X86_OP_MEM or op.mem.index:
                return None
            if op.mem.base == cx.X86_REG_RSP:
                return {op.mem.disp + delta}
            got = addrs(held.get(name(op.mem.base), set())) if op.mem.base not in (0, cx.X86_REG_RIP) else set()
            return {off + op.mem.disp for off in got} or None

        def base_levels(op):
            if op.type != cx.X86_OP_MEM or op.mem.base in (0, cx.X86_REG_RSP, cx.X86_REG_RIP):
                return set()
            return levels(held.get(name(op.mem.base), set()))

        def value(op, width):           # facts of a source operand
            if op.type == cx.X86_OP_REG:
                return set(held.get(name(op.reg), set()))
            if op.type == cx.X86_OP_IMM:
                return {("imm", op.imm)}
            facts = set()
            for off in frame_of(op) or ():
                facts |= slots(off, off + width)
            return facts | {lv - 1 for lv in base_levels(op) if lv >= 1}

        def put(offsets, facts, size, strong):
            for off in offsets:
                for k in range(off - off % 8, off + max(size, 8), 8):
                    if strong:
                        new.pop(k, None)
                    if facts and size >= 8:
                        new.setdefault(k, set()).update(facts)

        def clobber_frame(op):
            for off in frame_of(op) or ():
                for loc in [l for l in new if isinstance(l, int) and off - 7 <= l < off + max(op.size, 1)]:
                    new.pop(loc, None)

        value_reads = {name(op.reg) for op in ops if op.type == cx.X86_OP_REG and op.access & capstone.CS_AC_READ}
        value_reads |= {name(r) for r in ins.regs_read} - {"rsp", "rip", "rflags"}
        index_held = any(op.type == cx.X86_OP_MEM and op.mem.index and levels(held.get(name(op.mem.index), ()))
                         for op in ops)
        for op in ops:
            if op.type == cx.X86_OP_MEM and op.access & capstone.CS_AC_WRITE and base_levels(op):
                events.append(["write", here, m + " " + ins.op_str])
        delta_next = delta
        if m == "push":
            delta_next -= 8
            if ops[0].type == cx.X86_OP_REG and held.get(name(ops[0].reg)):
                events.append(["unmodelled", here, m + " " + ins.op_str])
        elif m == "pop":
            delta_next += 8
        elif m in ("sub", "add") and ops[0].type == cx.X86_OP_REG and ops[0].reg == cx.X86_REG_RSP:
            require(ops[1].type == cx.X86_OP_IMM, "rsp adjust at %s" % here)
            delta_next += -ops[1].imm if m == "sub" else ops[1].imm
            return delta_next, new, events
        elif m == "and" and ops[0].type == cx.X86_OP_REG and ops[0].reg == cx.X86_REG_RSP:
            require(False, "rsp realignment at %s" % here)
        if m == "call" or (m == "jmp" and ops[0].type != cx.X86_OP_IMM):
            target = ins.op_str
            if ops[0].type == cx.X86_OP_MEM and ops[0].mem.base == cx.X86_REG_RIP:
                target = "*%#x" % (ins.address + ins.size + ops[0].mem.disp)
            size = {f[1] for f in held.get("rdx", ()) if isinstance(f, tuple) and f[0] == "imm"}
            if target == "*%#x" % MEMCPY_SLOT and m == "call" and len(size) == 1:
                size = size.pop()
                src, dst = held.get("rsi", set()), held.get("rdi", set())
                copied = {lv - 1 for lv in levels(src) if lv >= 1}
                for off in addrs(src):
                    copied |= slots(off, off + size)
                if levels(dst):
                    events.append(["write", here, "memcpy"])
                if addrs(dst):
                    put(addrs(dst), copied, size, len(addrs(dst)) == 1 and not levels(dst))
                elif levels(copied):
                    events.append(["store", here, "memcpy"])
            else:
                for r in ARG_NAMES:
                    if reaching(held.get(r, set())):
                        events.append(["pass", here, target, r, sorted(reaching(held[r]))])
            if m == "jmp":
                return delta_next, new, events
            for r in VOLATILE + tuple("xmm%d" % k for k in range(16)):
                new.pop(r, None)
            return delta_next, new, events
        if m == "ret":
            if reaching(held.get("rax", set())):
                events.append(["return", here, sorted(reaching(held["rax"]))])
            return delta_next, new, events
        dest, facts, modelled = None, set(), m in ("cmp", "test", "push", "pop")
        if m in ("mov", "movsd", "movq") + VECTOR_MOVES or m.startswith("cmov"):
            dst, src = ops[0], ops[1]
            width = 16 if m in VECTOR_MOVES else 8
            if dst.type == cx.X86_OP_REG:
                modelled = True
                if dst.size >= 8:
                    dest, facts = name(dst.reg), value(src, width)
                    if m.startswith("cmov"):
                        facts |= held.get(dest, set())
                elif src.type == cx.X86_OP_IMM and dst.size == 4:
                    dest, facts = name(dst.reg), {("imm", src.imm)}
            elif dst.type == cx.X86_OP_MEM:
                modelled = True
                stored = value(src, width) if src.type != cx.X86_OP_IMM else set()
                where = frame_of(dst)
                if where is not None:
                    base_facts = held.get(name(dst.mem.base), set()) if dst.mem.base != cx.X86_REG_RSP else set()
                    put(where, stored, dst.size, len(where) == 1 and not levels(base_facts))
                elif reaching(stored):
                    events.append(["store", here, m + " " + ins.op_str])
        elif m == "lea" and ops[0].size == 8:
            dest, src, modelled = name(ops[0].reg), ops[1], True
            where = frame_of(src)
            if where is not None:
                facts = {("addr", off) for off in where}
            elif src.mem.base not in (0, cx.X86_REG_RIP):
                facts = levels(held.get(name(src.mem.base), set()))
        elif m in ("add", "sub") and ops[0].type == cx.X86_OP_REG and ops[0].size == 8 \
                and ops[1].type == cx.X86_OP_IMM:
            dest, modelled = name(ops[0].reg), True
            facts = levels(held.get(dest, set())) | {("addr", off + (ops[1].imm if m == "add" else -ops[1].imm))
                                                     for off in addrs(held.get(dest, set()))}
        if m in ("xor", "sub") and len(ops) == 2 and ops[0].type == ops[1].type == cx.X86_OP_REG \
                and ops[0].reg == ops[1].reg:
            modelled = True                        # zeroing idiom: the register is written below
        wide_reads = [op for op in ops if op.type == cx.X86_OP_MEM and op.access & capstone.CS_AC_READ
                      and op.size >= 8 and m != "lea"]
        if not modelled and (index_held or any(reaching(held.get(r, set())) for r in value_reads)
                             or any(lv >= 1 for op in wide_reads for lv in base_levels(op))
                             or any(levels(value(op, op.size)) for op in wide_reads)):
            events.append(["unmodelled", here, m + " " + ins.op_str])
        if not modelled:
            for op in ops:                  # other stores into the frame forget what they overwrite
                if op.access & capstone.CS_AC_WRITE:
                    clobber_frame(op)
        for r in ins.regs_access()[1]:
            new.pop(name(r), None)
        if dest is not None:
            new.pop(dest, None)
            facts = {f for f in facts if not isinstance(f, int) or f >= 0}
            if facts:
                new[dest] = facts
        return delta_next, new, events

    def freeze(held):
        return frozenset((loc, f) for loc, fs in held.items() for f in fs)

    while todo:
        va = todo.pop()
        delta, current = state[va]
        delta_out, out, _ = transfer(g.ins(va), delta, current)
        out = freeze(out)
        for t in g.succ[va]:
            if t not in g.index:
                continue
            if t in state:
                require(state[t][0] == delta_out, "rsp delta mismatch at %#x" % t)
                merged = state[t][1] | out
                if merged == state[t][1]:
                    continue
            else:
                merged = out
            state[t] = (delta_out, merged)
            todo.append(t)
    events = []
    for va in sorted(state, key=order.get):
        events += transfer(g.ins(va), *state[va])[2]
    kinds = ("write", "store", "pass", "return", "unmodelled")
    return {k: [e[1:] for e in events if e[0] == k] for k in kinds}


def wide_window(code):
    """The calls with by-reference rows when the scan uses a 0x1000-byte window and four hops."""
    global WINDOW, DEPTH
    saved = WINDOW, DEPTH
    WINDOW, DEPTH = 0x1000, 4
    try:
        h = hops(code)
    finally:
        WINDOW, DEPTH = saved
    return {name: sorted({row[0] for row in h[name]["by_reference"]}) for name in PATHS}


def escapes(code):
    return {name: uses(code, function, sources) for name, (function, sources) in ESCAPES.items()}


def drop_facts(code):
    """What the freeing arms the walked drops skip would do: 0x2c826a0's state-3 arm passes [rdi+0x90]
    (self+0x50+0x90 = self+0xe0, the box) to 0x2ca6e30, which ends by deallocating 0x42c8 bytes."""
    g = Cfg(code, SUB_DROP, FDES[SUB_DROP])
    b = Cfg(code, BOX_DROP, FDES[BOX_DROP])
    return dict(sub_drop_state_3=[row(g, va) for va in (0x2C826A4, 0x2C826AB, 0x2C826ED, 0x2C826F4)],
                box_drop_tail=[row(b, va) for va in (0x2CA7760, 0x2CA7765, 0x2CA7778)],
                box_drop_tail_slot="%#x" % (0x2CA7778 + b.ins(0x2CA7778).size + b.ins(0x2CA7778).operands[0].mem.disp),
                box_drop_rets=[row(b, i.address) for i in b.rows if i.mnemonic == "ret"],
                wrapper_state_3=[row(c, va) for c in [Cfg(code, WRAPPER_DROP, FDES[WRAPPER_DROP])]
                                 for va in (0x2CA66C7, 0x2CA66CB)])


def child_drop(code):
    """The parent's drop of its child future: which arm the child state byte +0x4e = 1 selects, and what it runs."""
    g = Cfg(code, CHILD_DROP, FDES[CHILD_DROP])
    return dict(head=[row(g, va) for va in (0x2CA5A0C, 0x2CA5A10, 0x2CA5A12, 0x2CA5A18, 0x2CA5A1B, 0x2CA5A1D,
                                             0x2CA5A20)],
                state_1_arm=[row(g, va) for va in sorted(g.forward(0x2CA5BB9))])


def parent_census(code):
    g = Cfg(code, PARENT, FDES[PARENT])
    reach = g.forward(0x2CBEE73)
    rbx, rbx_entry = g.reaching(PATHS["parent ready"][1], writes_reg("rbx"))
    return {"jump tables": len(g.tables), "pending stores": [row(g, va) for va in (0x2CBC4D0, 0x2CBDB07)],
            "rbx at the walk start": dict(defs=[row(g, d) for d in rbx], entry=rbx_entry),
            "seed r14": seed_chain(g, PATHS["parent ready"][1], "r14"),
            "ready state store": [row(g, va) for va in (0x2CBC563, 0x2CBC565, PARENT_STATE_STORE)],
            "output pointer": dict(
                writers=[row(g, i.address) for i in g.rows if stores_to(i, rsp_base, 0x98, 0xA0)],
                loads=[row(g, i.address) for i in g.rows if i.mnemonic == "mov" and i.op_str.endswith("[rsp + 0x98]")],
                rdi_from_entry=[row(g, i.address) for i in g.rows if reads_reg(i, "rdi")
                                and g.reaching(i.address, writes_reg("rdi"))[1]]),
            "0x2cbee73 reaches": sorted({"%#x" % v for v in reach if v in (0x2CBC4C8, 0x2CBC551, 0x2CBDAFF)}
                                        | {"ret" for v in reach if g.ins(v).mnemonic == "ret"})}


def poller_census(code):
    out = {}
    for function, use, call in ((POLLER, 0x2CB7A09, 0x2CB7771), (TWIN, 0x2AEC3E9, 0x2AEC151)):
        g = Cfg(code, function, FDES[function])
        defs, entry = g.reaching(use, writes_reg("rbp"))
        rdi, rdi_entry = g.reaching(call, writes_reg("rdi"))
        out["%#x rbp at %#x" % (function, use)] = dict(defs=[row(g, d) for d in defs], entry=entry,
                                                        parent_call=row(g, call),
                                                        parent_rdi=dict(defs=[row(g, d) for d in rdi], entry=rdi_entry))
    return out


def execute(code, start, ends, regs, memory, limit=64):
    """Run decoded instructions concretely from `start` until a VA in `ends`. A value is an int or a symbol
    (name, offset); `memory` maps symbolic addresses to values, and integer addresses read the (patched) image.
    Only the operations met in the dispatch and the name decode are supported; anything else halts.
    Returns the end VA, the registers, and (jcc va, outcome, rax) for every conditional branch."""
    regs, flags, trace, va = dict(regs), None, [], start

    def add(v, k):
        return (v[0], v[1] + k) if isinstance(v, tuple) else (v + k) & MASK[8]

    def ea(op):
        _, base, index, scale, disp, _ = op
        v = disp
        if base is not None:
            v = add(regs[base], disp)
        if index is not None:
            require(isinstance(regs[index], int), "symbolic index at %#x" % va)
            v = add(v, regs[index] * scale)
        return v

    def load(address, width, signed=False):
        if isinstance(address, tuple):
            require(address in memory and width == 8, "load %s at %#x" % (address, va))
            return memory[address]
        return int.from_bytes(code.read(address, width), "little", signed=signed) & MASK[8]

    def read(op, width):
        if op[0] == "i":
            return op[1] & MASK[width]
        if op[0] == "r":
            v = regs[op[1]]
            require(isinstance(v, int) or width == 8, "symbolic %d-byte operand at %#x" % (width, va))
            return v if not isinstance(v, int) else v & MASK[width]
        return load(ea(op), width)

    for _ in range(limit):
        if va in ends:
            return va, regs, trace
        r = x.decode(code.read, va)
        a, b, w = r.a, r.b, r.width
        if r.op == "jcc":
            require(flags is not None, "unknown flags at %#x" % va)
            taken = condition(r.cc, flags)
            require(taken is not None, "condition at %#x" % va)
            trace.append(("%#x" % va, "taken" if taken else "fall", regs.get(0)))
            va = r.target if taken else r.next
            continue
        if r.op == "jmp":
            va = r.target
            continue
        require(a is not None and a[0] == "r" and w in (4, 8), "unsupported %s at %#x" % (r.op, va))
        if r.op == "mov":
            regs[a[1]] = read(b, w)
        elif r.op == "movsxd":
            regs[a[1]] = load(ea(b), 4, signed=True) & MASK[8]
        elif r.op == "lea":
            regs[a[1]] = ea(b)
        elif r.op in ("xor", "test", "cmp", "add"):
            x_, y_ = read(a, w), read(b, w)
            require(isinstance(x_, int) and isinstance(y_, int), "symbolic %s at %#x" % (r.op, va))
            res = {"xor": x_ ^ y_, "test": x_ & y_, "cmp": x_ - y_, "add": x_ + y_}[r.op] & MASK[w]
            top = 8 * w - 1
            flags = dict(zf=res == 0, sf=bool(res >> top & 1), cf=r.op == "cmp" and x_ < y_,
                         of=r.op == "cmp" and bool(((x_ ^ y_) & (x_ ^ res)) >> top & 1))
            if r.op == "add":
                flags = None
            if r.op in ("xor", "add"):
                regs[a[1]] = res
        elif r.op == "cmov":
            require(flags is not None and w == 8, "cmov at %#x" % va)
            if condition(r.cc, flags):
                regs[a[1]] = read(b, 8)
        else:
            require(False, "unsupported %s at %#x" % (r.op, va))
        va = r.next
    require(False, "no end reached from %#x" % start)


TAGS = (1 << 63, (1 << 63) + 1, (1 << 63) + 2, (1 << 63) + 3, 0x10)
DISPATCH_ENDS = (0x2CC1489, 0x2CC1523, 0x2CC1649)        # indices 2/3, index 0, index 1
LOGGED_INDEX = (0x2CC1349, 0x2CC1363)                    # the logged copy of the index decoding
NAME_DECODE = (0x2CC1363, 0x2CC137C)                     # rcx = length, rax = text, for index rax


def as_int(value):
    """The integer of an immediate-derived value of the walk (`imm:...`, or a pointer tuple based on one)."""
    if isinstance(value, tuple) and value[0].startswith("*imm:"):
        return (int(value[0][5:], 16) + value[1]) & MASK[8]
    if isinstance(value, str) and value.startswith("imm:"):
        return int(value[4:], 16)
    return None


def dispatch(code, stored, rbx):
    """Evaluate the decoded dispatch on tags (the walk's stored tag among them), the logged index decoding with
    the walk's rbx, and the decoded name tables for indices 0..3."""
    rows, va = [], DISPATCH[0]
    for lo, hi in (DISPATCH, DISPATCH_TAIL):
        va = lo
        while va < hi:
            r = x.decode(code.read, va)
            rows.append(r)
            va = r.next
    shown = [["%#x" % r.va, r.op] + ([r.cc] if r.op == "jcc" else []) for r in rows]
    outcomes, logged = {}, {}
    for tag in TAGS + ((stored,) if stored not in TAGS else ()):
        memory = {("rsp", 0): ("self", 0), ("self", 0x18): tag}
        end, regs, trace = execute(code, DISPATCH[0], DISPATCH_ENDS, {4: ("rsp", 0)}, memory)
        outcomes["%#x" % tag] = [trace[0][2], {t[0]: t[1] for t in trace}, "%#x" % end]
        end, regs, _ = execute(code, LOGGED_INDEX[0], (LOGGED_INDEX[1],), {4: ("rsp", 0), 3: rbx}, memory)
        logged["%#x" % tag] = regs[0]
    names = []
    for k in range(4):
        _, regs, _ = execute(code, NAME_DECODE[0], (NAME_DECODE[1],), {0: k}, {})
        require(isinstance(regs[1], int) and regs[1] < 0x100, "name length %s" % (regs[1],))
        names.append(code.read(regs[0], regs[1]).decode("utf-8", "replace"))
    return dict(instructions=shown, names=names, stored="%#x" % stored, outcomes=outcomes, logged=logged)


# the dispatch tags plus the boundaries of the enum drop's signed compare and of its index decoding
DROP_TAGS = TAGS + (0, (1 << 63) - 1, (1 << 64) - 1)


def symbol(value):
    """A pointer to offset 0 of a symbol's own region is shown as the symbol."""
    if isinstance(value, tuple) and value[1] == 0 and value[0].startswith("*"):
        return value[0][1:]
    return text(value) if isinstance(value, (tuple, str)) else "%#x" % value


def enum_drop(code, fragment):
    """Execute the decoded enum drop from ENUM_DROP[0] to one of its ends with the walk's r15, [rsp] and payload
    self+0x20 at that VA, for the walk's tag self+0x18 and for DROP_TAGS. Each outcome lists the conditional
    branches met, the end, and at the box drop call 0x2cc28f7 its rdi."""
    if fragment is None or as_int(fragment["tag"]) is None:
        return None
    r15, stored = rl.Flow.pointer(fragment["r15"]), as_int(fragment["tag"])
    memory = {("rsp", 0): rl.Flow.pointer(fragment["rsp0"]),
              (r15[0], r15[1] + 0x20): rl.Flow.pointer(fragment["payload"])}
    outcomes = {}
    for tag in DROP_TAGS + ((stored,) if stored not in DROP_TAGS else ()):
        memory[(r15[0], r15[1] + 0x18)] = tag
        end, regs, trace = execute(code, ENUM_DROP[0], ENUM_DROP[1], {4: ("rsp", 0), 15: r15}, memory)
        outcomes["%#x" % tag] = [{t[0]: t[1] for t in trace}, "%#x" % end] + (
            [symbol(regs[7])] if end == ENUM_DROP[1][1] else [])
    return dict(state={k: symbol(v) for k, v in sorted(fragment.items())}, stored="%#x" % stored, outcomes=outcomes)


def slots(image):
    rel = image.relative()
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    names = {}
    for slot, kind, addend, index in image.relocations():
        if slot == MEMCPY_SLOT and kind == 6:
            name = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
            end = image.blob.index(b"\0", dynstr["offset"] + name)
            names["%#x" % slot] = image.blob[dynstr["offset"] + name:end].decode()
    for slot in (MATERIALIZE_SLOT, SELECTOR_SLOT, DEALLOC_SLOT):
        names["%#x" % slot] = "%#x" % rel.get(slot, 0)
    return names


def analyse(image, patches=None, audit=False):
    code = rl.Code(image, patches)
    h = hops(code, audit)
    f = h["loader fresh arm"]
    stored, rbx = f.pop("tag"), f.pop("rbx at 0x2cc1354")
    require(stored is not None and rbx is not None, "the walk's tag and logged-index rbx are immediates")
    return dict(hops=h, dispatch=dispatch(code, stored, rbx), loader=loader_census(code), parent=parent_census(code),
                child_drop=child_drop(code), pollers=poller_census(code), drops=drop_facts(code),
                escapes=escapes(code))


def seed_expected(reg, base, leas, entry_copy):
    """The census shape of a seeded register: `lea reg, [base + disp]` definitions whose base is only the entry
    rsi, copied at `entry_copy`; disp is the seed's offset."""
    number = rl.NAMES.index(reg)
    disp = next(v[number][1] for v in SEEDS.values() if number in v)
    hop = {"reg": base, "defs": [[entry_copy, "mov", "%s, rsi" % base]], "entry": False,
           "%s rsi" % entry_copy: {"defs": [], "entry": True}}
    return {"defs": [[va, "lea", "%s, [%s + %#x]" % (reg, base, disp)] for va in leas], "entry": False,
            "bases": {va: hop for va in leas}}


def expectations(facts):
    h = facts["hops"]
    f = h["loader fresh arm"]
    fresh = "*imm:0x8000000000000000+0x1"
    yield "loader fresh arm", (f["branches"] == 23 and not f["indexed_stores"]
                               and f["indexed"] == [["0x2cc136a", "abs+0x4588a0"], ["0x2cc1375", "abs+0x60fa04"],
                                                    ["0x2cc25c1", "at:*at:rsp+0x0+0x0"]]
                               and f["watch"] == {"0x2cc1354": "imm:0x8000000000000000", "0x2cc9332": SELF} and f["self_e0"] == BOX and f["self_20"] == BOX and f["rsp_20"] == BOX
                               and f["result_380"] == BOX and f["self_18"] == fresh
                               and f["materialize"] == [["*%#x" % MATERIALIZE_SLOT,
                                                         {"rdi": "in:r15", "rsi": "rsp+0x140", "rdx": "rsp+0x1440"}]]
                               and f["result_head"] == [["0x2cc293a", "rsp+0x1e60"]])
    # the enum drop 0x2cc28c3, executed on the walk's tag: variants 0 and 1 skip it (their box was moved out), and no
    # tag reaches the box drop call 0x2cc28f7 (index 2 frees a u32 vector instead); review of 32178c036d, finding 1
    n = f["enum drop"]
    skip, vector = "0x2cc2915", "0x2cc2909"
    index_2 = {"0x2cc28d8": "fall", "0x2cc28f1": "taken", "0x2cc2902": "fall"}
    yield "enum drop", (
        n is not None and n["state"] == dict(payload=BOX, r15=SELF, rsp0=SELF, tag=fresh)
        and n["stored"] == "0x8000000000000001"
        and n["outcomes"] == {
            "0x8000000000000000": [{"0x2cc28d8": "taken"}, skip],
            "0x8000000000000001": [{"0x2cc28d8": "taken"}, skip],
            "0x8000000000000002": [dict(index_2, **{"0x2cc2907": "fall"}), vector],
            "0x8000000000000003": [{"0x2cc28d8": "fall", "0x2cc28f1": "taken", "0x2cc2902": "taken"}, skip],
            "0x10": [dict(index_2, **{"0x2cc2907": "fall"}), vector],
            "0x0": [dict(index_2, **{"0x2cc2907": "taken"}), skip],
            "0x7fffffffffffffff": [dict(index_2, **{"0x2cc2907": "fall"}), vector],
            "0xffffffffffffffff": [{"0x2cc28d8": "fall", "0x2cc28f1": "taken", "0x2cc2902": "taken"}, skip]}
        and n["outcomes"][n["stored"]][0] == {"0x2cc28d8": PATHS["loader fresh arm"][2][0x2CC28D8]})
    d = facts["dispatch"]
    stored = d["stored"]
    stated = PATHS["loader fresh arm"][2]
    yield "dispatch", (d["names"] == ["network upgrade", "fresh", "stale", "missing"]
                       and stored == "0x8000000000000001"
                       and d["outcomes"][stored] == [1, {"0x2cc1483": "taken", "0x2cc151d": "taken"}, "0x2cc1649"]
                       and {va: stated[int(va, 16)] for va in d["outcomes"][stored][1]} == d["outcomes"][stored][1]
                       and d["outcomes"]["0x8000000000000000"] == [0, {"0x2cc1483": "taken", "0x2cc151d": "fall"},
                                                                   "0x2cc1523"]
                       and d["outcomes"]["0x8000000000000002"] == [2, {"0x2cc1483": "fall"}, "0x2cc1489"]
                       and d["outcomes"]["0x8000000000000003"] == [3, {"0x2cc1483": "fall"}, "0x2cc1489"]
                       and d["outcomes"]["0x10"] == [2, {"0x2cc1483": "fall"}, "0x2cc1489"]
                       and d["logged"] == {t: o[0] for t, o in d["outcomes"].items()})
    p = h["parent ready"]
    yield "parent ready", (p["child"] == [["%#x" % LOADER, {"rdi": "rsp+0x6a0", "rsi": "*in:rbx+0x68", "rdx": "in:rbp"}]]
                           and p["result"] == dict(all=True, word_380="at:rsp+0xa20") and p["checked_box"] == "at:rsp+0xa20"
                           and p["branches"] == 2 and not p["indexed"] and p["watch"] == {"0x2cbdb10": "in:rbx"}
                           and p["drops"] == [["0x2cbc4e1", "%#x" % CHILD_DROP, "*in:rbx+0x68"]])
    # each drop that receives a pointer into its caller's self runs a no-op arm, derived from the state byte
    states = {"sub-future drop": ("0x2c826a4", "caller:*at:rsp+0x0+0xfda", "*at:rsp+0x0+0x50"),
              "child drop": ("0x2ca5a0c", "caller:*in:rbx+0xb6", "*in:rbx+0x68"),
              "wrapper drop": ("0x2ca66b7", "caller:*in:rbx+0x112a", "*in:rbx+0x28")}
    yield "drops", all(
        h[name]["state"] == {states[name][0]: [states[name][1], 1]} and h[name]["rdi"] == states[name][2]
        and h[name]["derived"] == {"%#x" % v: d for v, d in DROPS[name][3].items()} and not h[name]["contradicted"]
        and not h[name]["calls"] and not h[name]["stores"] and h[name]["ends"] == "ret"
        and h[name]["branches"] == len(DROPS[name][3]) for name in DROPS)
    yield "self calls", (h["parent ready"]["self_calls"] == [["0x2cbc4b4", "%#x" % LOADER, "rsi", "*in:rbx", "0x68"],
                                                           ["0x2cbc4e1", "%#x" % CHILD_DROP, "rdi", "*in:rbx", "0x68"],
                                                           ["0x2cbc520", "%#x" % WRAPPER_DROP, "rdi", "*in:rbx", "0x28"]]
                         and h["poller"]["self_calls"] == [["0x2cb7771", "%#x" % PARENT, "rsi", "*in:rbx", "0x1728"]]
                         and h["loader fresh arm"]["self bytes at the end"].get("0x4e") == 1)
    r = facts["drops"]
    yield "drop facts", (r["sub_drop_state_3"] == [["0x2c826a4", "cmp", "byte ptr [rdi + 0xf8a], 3"],
                                                   ["0x2c826ab", "jne", "0x2c82700"],
                                                   ["0x2c826ed", "mov", "rdi, qword ptr [rbx + 0x90]"],
                                                   ["0x2c826f4", "call", "%#x" % BOX_DROP]]
                         and r["box_drop_tail"] == [["0x2ca7760", "mov", "esi, 0x42c8"], ["0x2ca7765", "mov", "rdi, rbp"],
                                                    ["0x2ca7778", "jmp", "qword ptr [rip + 0x3837d22]"]]
                         and r["box_drop_tail_slot"] == "%#x" % DEALLOC_SLOT and not r["box_drop_rets"]
                         and r["wrapper_state_3"] == [["0x2ca66c7", "lea", "rdi, [rbx + 0x40]"],
                                                      ["0x2ca66cb", "call", "%#x" % CHILD_DROP]]
                         # the off-walk box free in the loader's enum drop and its guard (executed in "enum drop")
                         and facts["loader"]["enum drop"] == [
                             ["0x2cc28c3", "mov", "rsi, qword ptr [r15 + 0x18]"], ["0x2cc28d1", "lea", "rax, [rcx + 2]"],
                             ["0x2cc28d5", "cmp", "rsi, rax"], ["0x2cc28d8", "jl", "0x2cc2915"],
                             ["0x2cc28da", "mov", "rdi, qword ptr [r15 + 0x20]"], ["0x2cc28f1", "jae", "0x2cc28fe"],
                             ["0x2cc28f3", "mov", "r15, qword ptr [rsp]"], ["0x2cc28f7", "call", "%#x" % BOX_DROP],
                             ["0x2cc290f", "call", "qword ptr [rip + 0x381cb8b]"]]
                         and facts["loader"]["enum drop dealloc slot"] == "%#x" % DEALLOC_SLOT)
    k = facts["child_drop"]
    yield "child drop", (k["head"] == [["0x2ca5a0c", "movzx", "eax, byte ptr [rdi + 0x4e]"],
                                       ["0x2ca5a10", "test", "eax, eax"], ["0x2ca5a12", "je", "0x2ca5aaa"],
                                       ["0x2ca5a18", "cmp", "eax, 3"], ["0x2ca5a1b", "je", "0x2ca5a9c"],
                                       ["0x2ca5a1d", "cmp", "eax, 4"], ["0x2ca5a20", "jne", "0x2ca5bb9"]]
                         and [r[1] for r in k["state_1_arm"]] == ["add", "pop", "pop", "pop", "ret"])
    q = h["poller"]
    yield "poller", (q["parent"] == [["%#x" % PARENT, {"rdi": "rsp+0x730", "rsi": "*in:rbx+0x1728"}]]
                     and q["rdi"] == "at:rsp+0xab0" and q["rsi"] == "rsp+0x730" and q["branches"] == 5
                     and q["setter_copy"][-1] == ["0x2cb79fa", "rsp+0x730", "*in:rbx+0xb30"])
    # direct receipt (an argument register points into a tracked object) and receipt by reference (an argument
    # reaches a stored word that holds a tracked pointer); each by-reference call is walked or scanned below
    box = "ret:*%#x@0x2cc19ea:rax" % MATERIALIZE_SLOT
    yield "receives directly", (f["into_calls"] == [["0x2cc12ab", "%#x" % SUB_DROP, "rdi", "*" + SELF, "0x50"]]
                                and not f["into_box"] and not p["into_calls"] and not p["into_box"]
                                and not q["into_calls"] and not q["into_box"])
    log = "*%#x" % 0x64E0AE8
    yield "receives by reference", (
        not p["by_reference"]
        and f["by_reference"] == [["0x2cc2b8e", log, "rsi", "rsp+0x140+0x30", "rsp+0x690+0xa0", box],
                                  ["0x2cc2b8e", log, "rsi", "rsp+0x140+0x40", "rsp+0xa0+0x0", "*" + SELF + "+0x50"],
                                  ["0x2cc2b8e", log, "rsi", "rsp+0x140+0x50", "rsp+0x730+0x0", box],
                                  ["0x2cc2b8e", log, "rcx", "rsp+0x730+0x0", box],
                                  ["0x2cc12ab", "%#x" % SUB_DROP, "rdi", "*" + SELF + "+0x50+0x90", box],
                                  ["0x2cc18f5", "0x2cbfd10", "rsi", "rsp+0xe70+0x0", box]]
        and q["by_reference"] == [["0x2cb7970", "*0x64e7438", "rdx", "rsp+0x118+0x0", "at:rsp+0xab0"]]
        and f["log call"] == dict(rdi="abs+0x43dfbc", rsi="rsp+0x140", rcx="rsp+0x730", arguments=[
            ["rsp+0x7d0", "abs+0x2e41fb0"], ["rsp+0x16b0", "abs+0x24a7c50"], ["rsp+0xec0", "abs+0x2600610"],
            ["rsp+0x690", "abs+0x2600490"], ["rsp+0xa0", "abs+0x25fff90"], ["rsp+0x730", "abs+0x25fff90"]]))
    e = facts["escapes"]
    yield "escape writes", sorted(e) == sorted(ESCAPES) and not any(e[k]["write"] for k in e)
    yield "escape stores", not any(e[k]["store"] or e[k]["return"] for k in e)
    yield "escape uses", (not any(e[k]["unmodelled"] for k in e)
                          and {k: [r[:3] for r in v["pass"]] for k, v in e.items()} == ESCAPE_PASSES)
    # the poller's state branches follow from the byte the parent's Ready path stores at its rsi+0x21
    yield "poller state", (p["self bytes at the end"].get("0x21") == 1
                           and q["byte_reads"] == {"0x2cb77de": ["*in:rbx+0x1749", 1]}
                           and q["derived"] == {"%#x" % va: PATHS["poller"][2][va] for va in POLLER_STATE}
                           and [PATHS["poller"][2][va] for va in POLLER_STATE] == ["fall", "fall", "taken"]
                           and not any(h[name]["contradicted"] for name in PATHS))
    c = facts["loader"]
    pair = lambda k: [r[0] for r in c[k]["defs"]]                                    # noqa: E731
    yield "loader census", (
        [r[:3] for r in c["self+0x20 writers"]] == [["0x2cc12a0", "mov", "qword ptr [r15 + 0x20], rbx"]]
        and [r[:3] for r in c["self+0x18 writers"]] == [["0x2cc129c", "mov", "qword ptr [r15 + 0x18], rbp"]]
        and [r[:3] for r in c["self+0xe0 writers"]] == [["0x2cc19f4", "mov", "qword ptr [r14 + 0xe0], rax"],
                                                        ["0x2cc20c7", "mov", "qword ptr [r15 + 0xe0], rcx"]]
        and not c["those leas reach the dispatch"]
        and c["[rsp+0x20] at 0x2cc2949"] == dict(defs=[["0x2cc16ae", "mov", "qword ptr [rsp + 0x20], r15"]], entry=False)
        and not c["rsp leas below +0x28 after 0x2cc16ae"]
        and c["r15 at 0x2cc16ae"]["defs"] == [["0x2cc1651", "mov", "r15, qword ptr [rax + 0x20]"],
                                              ["0x2cc6f86", "mov", "r15, qword ptr [rsp + 0x760]"]]
        and pair("rbp at 0x2cc129c") == ["0x2cc1283", "0x2cc2bce", "0x2cc376f", "0x2cc3958", "0x2cc3beb"]
        and pair("rbx at 0x2cc12a0") == ["0x2cc121c", "0x2cc2bbd", "0x2cc35d6", "0x2cc3985", "0x2cc3999"]
        and c["dispatch only after the join"] and not c["0x2cc20c7 reaches the fresh or upgrade reads"]
        and c["dispatch arms 0 and 1"] == [
            ["0x2cc1523", "mov", "rax, qword ptr [rsp]"], ["0x2cc1527", "mov", "byte ptr [rax + 0x49], 0"],
            ["0x2cc152b", "jmp", "0x2cc1651"], ["0x2cc1649", "mov", "rax, qword ptr [rsp]"],
            ["0x2cc164d", "mov", "byte ptr [rax + 0x4a], 0"], ["0x2cc1651", "mov", "r15, qword ptr [rax + 0x20]"]]
        and [r[1:] for r in c["pending stores"]] == [["mov", "qword ptr [rax], 2"]] * 2
        and c["ready epilogue"] == [["0x2cc2988", "mov", "al, 1"], ["0x2cc298a", "jmp", "0x2cc9332"],
                                    ["0x2cc9332", "mov", "byte ptr [r15 + 0x4e], al"]]
        and c["seed r12"] == seed_expected("r12", "r15", ("0x2cc11c1", "0x2cc11db"), "0x2cc1154")
        and [r[:3] for r in c["drop calls"]] == [["0x2cc12ab", "call", "%#x" % SUB_DROP]] + [
            ["%#x" % va, "call", "%#x" % BOX_DROP] for va in (0x2CC28F7, 0x2CC39A1, 0x2CC41BC, 0x2CC4482, 0x2CC4896,
                                                             0x2CC626B, 0x2CC7915, 0x2CC79A7, 0x2CC7E2B, 0x2CC7ED2)] + [
            ["0x2cc7ee9", "call", "%#x" % SUB_DROP]]
        and c["output pointer"]["writers"] == [["0x2cc1157", "mov", "qword ptr [rsp + 0x98], rdi"]]
        and [r[0] for r in c["output pointer"]["loads"]] == ["0x2cc292f", "0x2cc73ed", "0x2cc9321"]
        and [r[0] for r in c["output pointer"]["rdi_from_entry"]] == ["0x2cc1157"])
    e = facts["parent"]
    yield "parent census", (e["output pointer"]["writers"] == [["0x2cbbc24", "mov", "qword ptr [rsp + 0x98], rdi"]]
                            and [r[0] for r in e["output pointer"]["loads"]] == ["0x2cbc4c8", "0x2cbc551", "0x2cbdaff"]
                            and [r[0] for r in e["output pointer"]["rdi_from_entry"]] == ["0x2cbbc24"]
                            and e["0x2cbee73 reaches"] == []
                            and [r[1:] for r in e["pending stores"]] == [["mov", "qword ptr [rax], 2"]] * 2
                            and e["rbx at the walk start"] == dict(defs=[["0x2cbbc21", "mov", "rbx, rsi"]], entry=False)
                            and e["seed r14"] == seed_expected("r14", "rbx", ("0x2cbbc79", "0x2cbbcf3"), "0x2cbbc21")
                            and e["ready state store"] == [["0x2cbc563", "mov", "al, 1"], ["0x2cbc565", "jmp", "0x2cbdb10"],
                                                           ["0x2cbdb10", "mov", "byte ptr [rbx + 0x21], al"]])
    w = facts["pollers"]
    yield "pollers", (w["0x2cb6500 rbp at 0x2cb7a09"] == dict(
        defs=[["0x2cb77a4", "mov", "rbp, qword ptr [rsp + 0xab0]"]], entry=False,
        parent_call=["0x2cb7771", "call", "0x2cbbbe0"],
        parent_rdi=dict(defs=[["0x2cb7761", "lea", "rdi, [rsp + 0x730]"]], entry=False))
        and w["0x2aeaef0 rbp at 0x2aec3e9"] == dict(
            defs=[["0x2aec184", "mov", "rbp, qword ptr [rsp + 0x760]"]], entry=False,
            parent_call=["0x2aec151", "call", "0x2af0660"],
            parent_rdi=dict(defs=[["0x2aec141", "lea", "rdi, [rsp + 0x3e0]"]], entry=False)))
    # the off-walk audit (review of 32178c036d, finding 1), present when analyse ran it
    if "off-walk" in h:
        o = h["off-walk"]
        arms = {"0x2cc1d19", "0x2cc29d1", "0x2cc2be3"}               # other arms of the loader, not explored
        traps = {"0x2cc16b9", "0x2cc22e1", "0x2cc236a", "0x2cc23dc", "0x2cc2570", "0x2cc27f9", "0x2cbc53e"}
        explored = {k: v for k, v in o.items() if k not in arms}
        interior = [[va, callee, "rdi", "*" + BOX, off] for va, callee, off in (
            ("0x2cc1ca7", "0x2754c70", "0xd88"), ("0x2cc1caf", "*0x64e4f08", "0xd88"),
            ("0x2cc1cc7", "0x2754e50", "0xed8"), ("0x2cc1cd3", "*0x64e4f10", "0x40c0"))]
        panic = [["0x2cbeeeb", "0x2b7b7a0", "rdi"], ["0x2cbef3f", "*0x64df6b8", "rsi"]]
        yield "off-walk", (
            sorted(o) == sorted("%#x" % va for name in PATHS for va in audited(name)) and len(o) == 24
            and all(o[k]["instructions"] > AUDIT_LIMIT and o[k]["drop_calls"] == [["0x2cc39a1", "call", "%#x" % BOX_DROP]]
                    and o[k]["join definitions"] == ["0x2cc35d6", "0x2cc376f", "0x2cc3958", "0x2cc3985", "0x2cc3999",
                                                     "0x2cc3beb"] and "0x2cc1295" in o[k]["meets"] for k in arms)
            and all("paths" in v and not v["drop_calls"] and not v["moved"] and v["holders"] for v in explored.values())
            and {k for k, v in explored.items() if all(e.startswith("ud2 ") for e in v["ends"])} == traps
            and {k: v["receives"] for k, v in explored.items() if v["receives"]} == {
                "0x2cc1aad": interior, "0x2cbc53e": [row + ["rsp", "0x6a0"] for row in panic]}
            and {k: v["by_reference"] for k, v in explored.items() if v["by_reference"]} == {
                "0x2cbc53e": [row + ["rsp+0x6a0+0x380", "at:rsp+0xa20"] for row in panic],
                "0x2cb7953": [["0x2cb9c70", "*0x64df9f0", "rdx", "rsp+0x730+0x380", "at:rsp+0xab0"]]}
            and o["0x2cb777e"]["ends"] == ["ret 0x2cbb7e8"] and o["0x2cbc4c1"]["ends"] == ["meets 0x2cbdb10"])
    # the other arms' box drop 0x2cc39a1 (review of da2751c442, finding 1): it frees [self+0xe0]; every path through it
    # reaches the join with the tag [self+0xf8] (or 0x2cc9321), and under the stated bound on that vector length the
    # compare goes to the join and the dispatch selects index 2 (0x2cc1489), not the walk's fresh arm 0x2cc1649
    if "arm drop" in h:
        a = h["arm drop"]
        one = lambda va, m, ops: dict(defs=[[va, m, ops]], entry=False)          # noqa: E731
        stale = [{"0x2cc39f8": "taken"}, "0x2cc1295", 2, {"0x2cc1483": "fall"}, "0x2cc1489"]
        yield "arm drop", (
            a["rdi"] == one("0x2cc399e", "mov", "rdi, r14")
            and a["r14"] == one("0x2cc37a2", "mov", "r14, qword ptr [rdx + 0xe0]")
            and a["rdx"] == one("0x2cc3797", "mov", "rdx, qword ptr [rsp]")
            and a["rbp"] == one("0x2cc3958", "mov", "rbp, qword ptr [rax + 0xf8]")
            and a["rax"] == one("0x2cc3954", "mov", "rax, qword ptr [rsp]")
            and a["r12"] == one("0x2cc3847", "lea", "r12, [rax + 0xe8]")
            and a["rsp0"] == {"%#x" % va: one("0x2cc1171", "mov", "qword ptr [rsp], rsi") for va in SELF_READS}
            and a["self_e0_writers_reaching"] == ["0x2cc19f4"]
            and a["after"] == dict(instructions=21, exits=["0x2cc1295", "0x2cc9321"], rbp_writers=[])
            and a["join"] == [["0x2cc129c", "mov", "qword ptr [r15 + 0x18], rbp"],
                              ["0x2cc12a0", "mov", "qword ptr [r15 + 0x20], rbx"]]
            and not a["tag_store_before_dispatch"] and a["dispatch_after_join"]
            and a["tags"] == {"%#x" % t: stale for t in ARM_TAGS}
            and [r[1:] for r in a["rows"]] == [
                ["mov", "rdx, qword ptr [rsp]"], ["mov", "r14, qword ptr [rdx + 0xe0]"], ["mov", "rax, qword ptr [rsp]"],
                ["lea", "r12, [rax + 0xe8]"], ["mov", "rax, qword ptr [rsp]"], ["mov", "rbp, qword ptr [rax + 0xf8]"],
                ["test", "rbp, rbp"], ["je", "0x2cc3999"], ["mov", "r13, qword ptr [rax + 0xf0]"],
                ["lea", "r15, [rbp*4]"], ["mov", "rdi, r15"], ["call", "qword ptr [rip + 0x381bb04]"],
                ["mov", "rbx, rax"], ["call", "qword ptr [rip + 0x381bb71]"], ["mov", "ebx, 1"], ["mov", "rdi, r14"],
                ["call", "%#x" % BOX_DROP], ["mov", "rsi, qword ptr [r12]"], ["mov", "rdi, qword ptr [rax + 0xf0]"],
                ["shl", "rsi, 2"], ["call", "qword ptr [rip + 0x381bacf]"],
                ["movabs", "rax, 0x8000000000000000"], ["add", "rax, 4"], ["cmp", "rbp, rax"], ["jne", "0x2cc1295"],
                ["jmp", "0x2cc9321"]])


def main():
    image = x.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
    names = slots(image)
    require(names == {"%#x" % MEMCPY_SLOT: "memcpy", "%#x" % MATERIALIZE_SLOT: "0x3c13610",
                      "%#x" % SELECTOR_SLOT: "0x5a6bfb0", "%#x" % DEALLOC_SLOT: "0x635de30"},
            "slot relocations %s" % names)
    facts = analyse(image, audit=True)
    failed = [name for name, ok in expectations(facts) if not ok]
    require(not failed, "expectations not met: %s" % failed)
    wide = wide_window(rl.Code(image))
    require(all({row[0] for row in facts["hops"][name]["by_reference"]} <= set(wide[name]) for name in PATHS),
            "wide window misses a by-reference call")
    controls = []
    for va, before, after, what, *must in PATCHES:
        patches, expected, label = patch(va, before, after)
        at = image.offset(va)
        require(image.blob[at:at + len(expected)] == expected, "patch site %#x (%s)" % (va, what))
        try:
            broken = [name for name, ok in expectations(analyse(image, patches, audit=bool({"off-walk", "arm drop"} & set(must))))
                      if not ok]
        except (SystemExit, x.EvidenceError, KeyError) as err:
            broken = ["halt: %s" % err]
        require(broken and all(name in broken for name in must), "patch control not detected: " + what)
        control = dict(va="%#x" % va, bytes=label, what=what, broken=broken)
        if must:
            control["must_break"] = must
        controls.append(control)
    result = dict(target=TARGET, engine_sha256=ENGINE_SHA256, slots=names, facts=facts, patch_controls=controls,
                  wide_window=wide)
    out = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(out, encoding="utf-8")
    require((HERE / "facts.json").read_text(encoding="utf-8") == out, "facts.json differs from the derived facts")
    hops = facts["hops"]
    print("verified: %d paths (%d stated branches: %d derived from tracked bytes, %d by executing decoded bytes, "
          "%d audited off the walk) and %d drop walks (%d branches, all derived), the fresh-arm tag selects variant "
          "%d (%s) and skips the enum drop, box reaches the selector rdi through 0x2cbbbe0 and 0x2cb6500; the other "
          "arms' box drop 0x2cc39a1 reaches the join with the length tag [self+0xf8], which selects index %d for "
          "%d tags up to 2^63-1 (assumed bound: length <= isize::MAX/4), %d patch controls detected"
          % (len(PATHS), sum(len(p[2]) for p in PATHS.values()), sum(len(hops[name]["derived"]) for name in PATHS),
             len(EXECUTED), len(hops["off-walk"]), len(DROPS), sum(hops[name]["branches"] for name in DROPS),
             facts["dispatch"]["outcomes"][facts["dispatch"]["stored"]][0], facts["dispatch"]["names"][1],
             hops["arm drop"]["tags"]["0x0"][2], len(hops["arm drop"]["tags"]), len(controls)))


if __name__ == "__main__":
    main()
