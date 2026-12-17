#!/usr/bin/env python3
"""RE-010 #3925: #115 target vectors for the vault amount extra term (0x44a9430 -> 0x3694920).

Re-derives every claim of README.md from the pinned ELF: digest, FDE extents, relocations, the only direct caller,
raw-byte witnesses, and two case families run on the real bytes in the shared offline interpreter tools/x86_115.py.
The binary is never executed. Without --write the run must reproduce records.json and the Rust vector file exactly;
with --write both are regenerated. Standard library only.

    python3 research/work-items/RE-010-node115-vault-extra-term-vectors/verify.py [--write]
"""

import argparse
import hashlib
import json
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, HEAP_SIZE, MARK_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

VECTORS = ROOT / "src" / "node115-vault-weight-update" / "tests" / "extra_term_vectors.tsv"
RECORDS = HERE / "records.json"

TOP = (1 << 64) - 1
NICHE = 1 << 63
E14 = 10 ** 14
I64_MAX = (1 << 63) - 1

AMOUNT = 0x44A9430       # vault equity helper, the only direct caller
BOLE = 0x3694920         # subject: one side of one user's token amount
USERS = 0x369A210        # user-row lookup with lazy default (run whole in RE-004-bole-user-reply-115)
RES_SEARCH = 0x4556410   # sorted-ring search, u64 key, 0xb8-byte entries (reserve store)
TOK_SEARCH = 0x455B7B0   # sorted-ring search, u64 key, 0x28-byte entries (user token map)
KEY_SEARCH = 0x4555250   # sorted-ring search, 20-byte key, 0x50-byte entries (user rows)
HELD_SEARCH = 0x45584B0  # sorted-ring search, u64 key, 0x20-byte entries (store 1 of 0x44a9430)
UDIVTI3 = 0x63EFEC0      # u128 / u128 behind slot 0x64dfaf8
MAP1, MAP2 = 0x4716BE0, 0x4716CC0
SLOT_DIV, SLOT_USERS, SLOT_MEMCMP, SLOT_ONCE = 0x64DFAF8, 0x64E6498, 0x64DFB50, 0x64DF9F0
SLOT_EVENT, SLOT_BASE, SLOT_MOVE = 0x64E4EA8, 0x64E6D20, 0x64E7BB0
LAZY, LAZY_STATE, ONCE_VTABLE, ONCE_LOCATION = 0x64FB8B0, 0x64FB8E8, 0x6468CE8, 0x6468D10
AMOUNT_LAZY_STATES = (0x64FDAF8, 0x64FD9A8)
DEFAULT_CELL = 0x64FDA80
LOC_SUM, LOC_TOTAL = 0x6487460, 0x648BA50
# 0x3714110 writes these into the lazy user row (observed by running it in RE-004-bole-user-reply-115).
DEFAULT_WRITES = ((0x00, 0), (0x08, 8), (0x10, 0), (0x18, 0), (0x20, 0), (0x28, 0xF6401A), (0x30, 0))

FDES = {AMOUNT: 0x44A97AF, BOLE: 0x3694BA9, USERS: 0x369A3C2, RES_SEARCH: 0x4556544, TOK_SEARCH: 0x455B8CC,
        KEY_SEARCH: 0x455544D, HELD_SEARCH: 0x45585D1, UDIVTI3: 0x63EFF7E}
RELATIVE = {SLOT_USERS: USERS, SLOT_DIV: UDIVTI3, SLOT_ONCE: 0x5C87D50, SLOT_EVENT: 0x4524E40,
            SLOT_BASE: 0x3BEB980, SLOT_MOVE: 0x44AE810}

# Raw-byte witnesses (VA, bytes, reading). verify() compares each with the ELF.
WITNESSES = (
    (0x369492B, "4d89c4", "mov r12,r8: r8 = reserve store header"),
    (0x369493D, "4d8b28", "mov r13,[r8]: store word 0"),
    (0x3694943, "48f7d8", "neg rax: overflow only for 0x8000000000000000 (tree form)"),
    (0x3694946, "0f8187000000", "jno 0x36949d3: any other word 0 is a ring capacity"),
    (0x36949D9, "e8321aec00", "call 0x4556410: ring search of the reserve store"),
    (0x3694A0F, "66c7030109", "mov word [rbx],0x901: out = Err(9), reserve missing"),
    (0x3694A2C, "89ea", "mov edx,ebp: side byte"),
    (0x3694A2E, "80f201", "xor dl,1"),
    (0x3694A38, "c1e205", "shl edx,5"),
    (0x3694A3B, "4c8b541058", "mov r10,[rax+rdx+0x58]: index word +0x58 (side 1) or +0x78 (side 0)"),
    (0x3694ACB, "e8e06cec00", "call 0x455b7b0: ring search of the user token map"),
    (0x3694AFF, "48c7430800000000", "mov qword [rbx+8],0: user token missing -> Ok(0)"),
    (0x3694B13, "41c1e404", "shl r12d,4"),
    (0x3694B17, "4e8b742008", "mov r14,[rax+r12+8]: shares word +0x08 (side 1) or +0x18 (side 0)"),
    (0x3694B1F, "49f7e2", "mul r10: 128-bit shares * index"),
    (0x3694B28, "49bd00407a10f35a0000", "movabs r13,0x5af3107a4000 (1e14)"),
    (0x3694B3D, "ff15b5afe402", "call [0x64dfaf8]: u128 division"),
    (0x3694B49, "4084ed", "test bpl,bpl: side byte nonzero -> round up"),
    (0x3694B70, "4885f6", "test rsi,rsi: quotient high word"),
    (0x3694B75, "c6430103", "mov byte [rbx+1],3: Err(3), quotient above u64"),
    (0x3694B7D, "4d85f6", "test r14,r14: shares"),
    (0x3694B87, "c6430102", "mov byte [rbx+1],2: Err(2), zero shares with a nonzero quotient"),
    (0x3694B8F, "48894b08", "mov [rbx+8],rcx: Ok(quotient)"),
    (0x44A95BF, "4d8b7610", "mov r14,[r14+0x10]: third context word"),
    (0x44A95DA, "ff15b8ce0302", "call [0x64e6498] -> 0x369a210(ctx[2], key)"),
    (0x44A9653, "488d35eefcfafb", "lea rsi,0x459348: key 0 for the ring presence test"),
    (0x44A9671, "4983c658", "add r14,0x58: reserve store = ctx[2] + 0x58"),
    (0x44A9680, "31d2", "xor edx,edx: token 0"),
    (0x44A9682, "31c9", "xor ecx,ecx: side 0 (supply, round down)"),
    (0x44A9687, "e894b21eff", "call 0x3694920"),
    (0x44A968C, "f644242001", "test byte [rsp+0x20],1: error -> term 0"),
    (0x44A9693, "4c8b7c2428", "mov r15,[rsp+0x28]: Ok word"),
    (0x2C3FF7A, "498d8c2480000000", "lea rcx,[r12+0x80]: deposit ctx[1]"),
    (0x2C3FF82, "498d942470060000", "lea rdx,[r12+0x670]: deposit ctx[2]"),
    (0x2C3FF9A, "48899424b0030000", "mov [rsp+0x3b0],rdx: third word of the context passed to 0x44ae810"),
    (0x2C40022, "ff15887b8a03", "call [0x64e7bb0] -> 0x44ae810 (vault move core)"),
)

# Named byte edits of the real code; each must change at least one case result (or the run must stop).
PATCHES = (
    ("side_xor_0", {0x3694A30: 0x00}),
    ("index_disp_0x50", {0x3694A3F: 0x50}),
    ("shares_disp_0", {0x3694B1B: 0x00}),
    ("scale_byte", {0x3694B2B: 0x41}),
    ("always_floor", {0x3694B4C: 0xEB}),
    ("overflow_code_4", {0x3694B78: 0x04}),
    ("missing_code_8", {0x3694A13: 0x08}),
    ("amount_store_0x50", {0x44A9674: 0x50}),
    ("amount_side_1", {0x44A9682: 0xB1, 0x44A9683: 0x01}),
    ("amount_ignore_error", {0x44A9690: 0x02}),
)


class Stream:
    """SHA-256 counter-mode byte stream; deterministic across Python versions."""

    def __init__(self, seed):
        self.seed, self.counter, self.buffer = seed, 0, b""

    def take(self, count):
        while len(self.buffer) < count:
            self.buffer += hashlib.sha256(self.seed + self.counter.to_bytes(8, "little")).digest()
            self.counter += 1
        out, self.buffer = self.buffer[:count], self.buffer[count:]
        return out

    def u64(self):
        return int.from_bytes(self.take(8), "little")

    def below(self, bound):
        return self.u64() % bound if bound else 0

    def pick(self, items):
        return items[self.below(len(items))]


# ----- the independent rule list (shares no code with the interpreter) -----

def spec_bole(reserves, tokens, token, side):
    """side 1: borrow (index +0x58, shares +0x08, round up); side 0: supply (index +0x78, shares +0x18, round down)."""
    if token not in reserves:
        return ("err", 9)
    index = reserves[token][0 if side else 1]
    if token not in tokens:
        return ("ok", 0)
    shares = tokens[token][1 if side else 3]
    quotient, remainder = divmod(shares * index, E14)
    if side and remainder:
        quotient += 1
    if quotient >> 64:
        return ("err", 3)
    if shares == 0 and quotient:
        return ("err", 2)
    return ("ok", quotient)


def spec_amount(case, variant=None):
    events = ["map1", "base", "map2"]
    if case["once"]:
        events.append("once")
    tokens = case["users"].get(case["key"], {})
    extra = 0
    if 0 in tokens or variant == "no_presence_test":
        kind, value = variant_bole(case["reserves"], tokens, 0, 0, variant)
        if kind == "ok" or variant == "error_word_used":
            extra = value if kind == "ok" else 0xDEAD
    total = case["held"] + extra
    if total > TOP:
        events.append(("event", LOC_SUM))
        total = TOP
    result = case["base"] + total // 100
    if result > I64_MAX:
        events.append(("event", LOC_TOTAL))
        result = I64_MAX
    return result & TOP, events


def variant_bole(reserves, tokens, token, side, variant):
    """Wrong readings of 0x3694920; each must be refused by at least one case."""
    if variant is None or variant in ("no_presence_test", "error_word_used"):
        return spec_bole(reserves, tokens, token, side)
    if variant == "user_first" and token not in tokens:
        return ("ok", 0)
    if token not in reserves:
        return ("ok", 0) if variant == "missing_reserve_zero" else ("err", 9)
    borrow = bool(side) != (variant == "side_swapped")
    index = reserves[token][(1 if borrow else 0) if variant == "index_swapped" else (0 if borrow else 1)]
    if token not in tokens:
        return ("err", 9) if variant == "missing_user_refused" else ("ok", 0)
    word = (3 if borrow else 1) if variant == "shares_swapped" else (1 if borrow else 3)
    if variant == "pass_through_word":
        word -= 1
    shares = tokens[token][word]
    scale = 10 ** 12 if variant == "scale_1e12" else E14
    quotient, remainder = divmod(shares * index, scale)
    round_up = borrow if variant not in ("always_floor", "always_ceil") else variant == "always_ceil"
    if round_up and remainder:
        quotient += 1
    if quotient >> 64:
        if variant == "wrap":
            return ("ok", quotient & TOP)
        if variant == "saturate":
            return ("ok", TOP)
        return ("err", 3)
    return ("ok", quotient)


BOLE_VARIANTS = ("side_swapped", "index_swapped", "shares_swapped", "pass_through_word", "scale_1e12", "always_floor",
                 "always_ceil", "wrap", "saturate", "missing_reserve_zero", "missing_user_refused", "user_first")
# Under 0x44a9430 these must each be refused by at least one case ...
AMOUNT_VARIANTS = ("side_swapped", "index_swapped", "shares_swapped", "pass_through_word", "scale_1e12", "always_ceil",
                   "wrap", "saturate", "error_word_used")
# ... and these must be refused by none: the caller passes side 0 (already rounds down), calls only after its own
# token-0 presence test (so the user-row order and the missing-user reading never show) and maps every Err to 0.
AMOUNT_EQUIVALENT = ("always_floor", "missing_reserve_zero", "missing_user_refused", "user_first", "no_presence_test")


# ----- fixtures in the interpreter heap -----

class Layout:
    def __init__(self, key_size, value_size, values_at, keys_at, len_at, edges_at):
        self.key_size, self.value_size = key_size, value_size
        self.values_at, self.keys_at, self.len_at, self.edges_at = values_at, keys_at, len_at, edges_at


RES_TREE = Layout(8, 0xB0, 0x0, 0x798, 0x7F2, 0x7F8)      # read at 0x369495f..0x36949c9
TOK_TREE = Layout(8, 0x20, 0x0, 0x168, 0x1C2, 0x1C8)      # read at 0x3694a5d..0x3694ab8 and 0x44a95f7..0x44a9649
USR_TREE = Layout(20, 0x38, 0x8, 0x270, 0x34E, 0x350)     # read at 0x369a259..0x369a2ec
RES_RING, TOK_RING, USR_RING = (8, 0xB0), (8, 0x20), (0x18, 0x38)  # key slot size, value size


class Heap:
    def __init__(self, machine, stream, start):
        self.memory, self.stream, self.top = machine.memory, stream, start

    def alloc(self, size, junk=True):
        self.top = (self.top + 15) & ~15
        at = self.top
        self.top += size
        if self.top > HEAP_BASE + HEAP_SIZE:
            raise Halt("fixture larger than the heap")
        if junk:
            self.memory.put_bytes(at, self.stream.take(size))
        return at

    def word(self, at, value, size=8):
        self.memory.write(at, size, value)

    def key_bytes(self, key, size):
        return key if isinstance(key, bytes) else key.to_bytes(size, "little")

    def header(self, form, items, layout, ring, stream):
        """32-byte collection header: (NICHE, root, height, len) or (capacity, buffer, head, len)."""
        at = self.alloc(32)
        self.fill_header(at, form, items, layout, ring, stream)
        return at

    def fill_header(self, at, form, items, layout, ring, stream):
        if form[0] == "tree":
            height = form[1]
            if height is None:
                root, height = 0, stream.below(4)
            else:
                root = self.tree(layout, items, height, stream)
            for index, value in enumerate((NICHE, root, height, stream.u64())):
                self.word(at + 8 * index, value)
        else:
            spare, head_draw = form[1], form[2]
            cap = len(items) + spare
            head = head_draw % cap if cap else 0
            key_slot, value_size = ring
            stride = key_slot + value_size
            buffer = self.alloc(cap * stride) if cap else 8
            for index, (key, value) in enumerate(items):
                slot = buffer + ((head + index) % cap) * stride
                self.memory.put_bytes(slot, self.key_bytes(key, len(key) if isinstance(key, bytes) else 8))
                self.memory.put_bytes(slot + key_slot, value)
            for index, value in enumerate((cap, buffer, head, len(items))):
                self.word(at + 8 * index, value)

    def tree(self, layout, items, height, stream):
        size = layout.edges_at + (8 * 12 if height else 0)
        node = self.alloc(size)
        if height == 0:
            keys, children = items, []
        else:
            capacity, minimum = tree_capacity(height - 1), tree_min(height - 1)
            count = len(items)
            low = max(1, -(-(count - capacity) // (capacity + 1)))
            high = min(11, (count - minimum) // (minimum + 1))
            if high < low:
                raise Halt("tree builder cannot place %d keys at height %d" % (count, height))
            separators = low + stream.below(high - low + 1)
            sizes = split_sizes(count - separators, separators + 1, capacity, minimum, stream)
            keys, children, pos = [], [], 0
            for child, part in enumerate(sizes):
                children.append(items[pos:pos + part])
                pos += part
                if child < separators:
                    keys.append(items[pos])
                    pos += 1
        if len(keys) > 11:
            raise Halt("tree builder overfilled a node")
        self.word(node + layout.len_at, len(keys), 2)
        for index, (key, value) in enumerate(keys):
            self.memory.put_bytes(node + layout.keys_at + layout.key_size * index, self.key_bytes(key, layout.key_size))
            self.memory.put_bytes(node + layout.values_at + layout.value_size * index, value)
        for index, part in enumerate(children):
            self.word(node + layout.edges_at + 8 * index, self.tree(layout, part, height - 1, stream))
        return node


def tree_capacity(height):
    return 11 if height == 0 else 11 + 12 * tree_capacity(height - 1)


def tree_min(height):
    """Fewest keys of a tree of this height whose every node holds at least one key."""
    return 1 if height == 0 else 1 + 2 * tree_min(height - 1)


def split_sizes(total, parts, capacity, minimum, stream):
    sizes = [minimum] * parts
    rest = total - parts * minimum
    while rest:
        index = stream.below(parts)
        if sizes[index] < capacity:
            sizes[index] += 1
            rest -= 1
    return sizes


def draw_form(stream, count):
    """('tree', height or None for a null root) or ('ring', spare capacity, head draw)."""
    if stream.below(2):
        heights = [h for h in (0, 1, 2) if count <= tree_capacity(h) and (h == 0 or count >= tree_min(h))]
        if not count and stream.below(2):
            return ("tree", None)
        return ("tree", stream.pick(heights))
    return ("ring", stream.below(3) if count else stream.below(2), stream.u64())


def draw_shares(stream):
    kind = stream.below(8)
    if kind == 0:
        return 0
    if kind == 1:
        return stream.below(1000)
    if kind == 2:
        return TOP - stream.below(1000)
    return stream.u64() >> stream.below(64)


def draw_index(stream):
    kind = stream.below(7)
    if kind == 0:
        return E14
    if kind == 1:
        return E14 + stream.below(E14)
    if kind == 2:
        return stream.below(4) * E14 + stream.below(3)
    if kind == 3:
        return 0
    return stream.u64() >> stream.below(64)


def reserve_value(stream, borrow_index, supply_index):
    raw = bytearray(stream.take(0xB0))
    raw[0x58:0x60] = borrow_index.to_bytes(8, "little")
    raw[0x78:0x80] = supply_index.to_bytes(8, "little")
    return bytes(raw)


def token_value(words):
    return b"".join(word.to_bytes(8, "little") for word in words)


def draw_reserves(stream, wanted):
    tokens = sorted(set(stream.below(12) for _ in range(stream.below(14))) | ({0} if wanted else set()))
    if not wanted and 0 in tokens and stream.below(2):
        tokens.remove(0)
    return {token: (draw_index(stream), draw_index(stream)) for token in tokens}


def draw_tokens(stream, wanted):
    tokens = sorted(set(stream.below(12) for _ in range(stream.below(14))) | ({0} if wanted else set()))
    return {token: (stream.u64(), draw_shares(stream), stream.u64(), draw_shares(stream)) for token in tokens}


def boundary_cases():
    """Named cases at the u64 and rounding boundaries (side, shares, index)."""
    named = [("exact_u64_max", 0, TOP, E14), ("one_over_u64", 0, TOP, E14 + 1), ("unit_index", 1, 12345, E14),
             ("zero_shares", 1, 0, TOP), ("zero_index", 1, TOP, 0), ("tiny_up", 1, 1, 1), ("tiny_down", 0, 1, 1),
             ("max_product", 0, TOP, TOP), ("max_product_up", 1, TOP, TOP)]
    index = E14 + 1
    shares = (TOP * E14) // index
    while (shares * index) // E14 < TOP:
        shares += 1
    while (shares * index) // E14 > TOP:
        shares -= 1
    if (shares * index) % E14:
        named.append(("floor_fits_ceil_overflows_down", 0, shares, index))
        named.append(("floor_fits_ceil_overflows_up", 1, shares, index))
    return named


# ----- the bytes -----

class Harness:
    def __init__(self, image, patches=None):
        machine = Machine(image, patches)
        self.machine = machine
        machine.real = frozenset((AMOUNT, BOLE, USERS, RES_SEARCH, TOK_SEARCH, KEY_SEARCH, HELD_SEARCH, UDIVTI3))
        for slot, hook in ((SLOT_MEMCMP, self.on_memcmp), (SLOT_ONCE, self.on_once), (SLOT_EVENT, self.on_event),
                           (SLOT_BASE, self.on_base)):
            machine.slots[MARK_BASE + slot] = hook
        machine.calls.update({MAP1: self.on_map1, MAP2: self.on_map2})
        self.used = HEAP_SIZE
        self.case = None
        self.events = []

    def expect(self, condition, text):
        if not condition:
            raise Halt("stub check failed: " + text)

    def prepare(self, once):
        memory = self.machine.memory
        memory.reset(self.used)
        statics = memory.statics
        statics.clear()
        for slot in (SLOT_MEMCMP, SLOT_ONCE, SLOT_EVENT, SLOT_BASE):
            statics[slot] = MARK_BASE + slot
        statics[SLOT_USERS] = USERS
        statics[SLOT_DIV] = UDIVTI3
        for state in AMOUNT_LAZY_STATES:
            statics[state] = 0
        statics[LAZY_STATE] = 3 if once else 0
        if not once:
            self.install_default()
        self.events = []

    def install_default(self):
        statics = self.machine.memory.statics
        for offset, value in DEFAULT_WRITES:
            statics[LAZY + offset] = value

    def on_memcmp(self, machine):
        regs = machine.regs
        self.expect(regs[RDX] == 20, "memcmp length")
        left, right = machine.memory.bytes_at(regs[RDI], 20), machine.memory.bytes_at(regs[RSI], 20)
        diff = next((i for i in range(20) if left[i] != right[i]), None)
        regs[RAX] = 0 if diff is None else (left[diff] - right[diff]) & TOP

    def on_once(self, machine):
        regs, memory = machine.regs, machine.memory
        self.expect(regs[RDI] == LAZY_STATE and regs[RSI] & 0xFFFFFFFF == 1 and regs[RCX] == ONCE_VTABLE
                    and regs[R8] == ONCE_LOCATION, "once arguments")
        self.expect(memory.read(memory.read(regs[RDX], 8), 8) == LAZY, "once closure names the lazy row")
        self.events.append("once")
        self.install_default()
        memory.statics[LAZY_STATE] = 0

    def on_event(self, machine):
        self.expect(machine.regs[RDI] == 0, "event first argument")
        self.events.append(("event", machine.regs[RSI]))

    def on_base(self, machine):
        regs, memory = machine.regs, machine.memory
        case = self.case
        self.expect(regs[RDX] & 0xFF == 1 and regs[RCX] & 0xFF == 1, "base conversion flag and mode")
        self.expect(regs[R9] == case["obj0"] + 0x148, "base conversion metadata")
        self.expect(memory.read(regs[RSP], 8) == case["obj0"], "base conversion first stack argument")
        self.expect(regs[RSI] == (case["cell"] or DEFAULT_CELL), "base conversion cell")
        self.events.append("base")
        memory.write(regs[RDI], 8, case["base"] & TOP)

    def on_map1(self, machine):
        regs, memory = machine.regs, machine.memory
        self.expect(regs[RDI] == self.case["obj0"] + 0x60, "first map")
        self.expect(memory.bytes_at(regs[RSI], 20) == self.case["key"], "first map key")
        self.events.append("map1")
        regs[RAX] = self.case["cell"]

    def on_map2(self, machine):
        regs, memory = machine.regs, machine.memory
        self.expect(regs[RDI] == self.case["obj1"] + 0x370, "second map")
        self.expect(memory.bytes_at(regs[RSI], 20) == self.case["key"], "second map key")
        self.events.append("map2")
        regs[RAX] = self.case["store1"]

    def snapshot(self, heap):
        self.used = max(self.used if self.used != HEAP_SIZE else 0, heap.top - HEAP_BASE, 0x10000)
        return bytes(self.machine.memory.heap[:self.used])

    def run_bole(self, case, stream):
        """0x3694920(out, user token map, token, side word, reserve store)."""
        self.prepare(False)
        machine, memory = self.machine, self.machine.memory
        heap = Heap(machine, stream, HEAP_BASE + 0x100)
        out = heap.alloc(16)
        res = heap.header(case["res_form"], [(t, reserve_value(stream, *v)) for t, v in sorted(case["reserves"].items())],
                          RES_TREE, RES_RING, stream)
        user = heap.header(case["tok_form"], [(t, token_value(v)) for t, v in sorted(case["tokens"].items())],
                           TOK_TREE, TOK_RING, stream)
        before = self.snapshot(heap)
        result = machine.run(BOLE, {RDI: out, RSI: user, RDX: case["token"], RCX: case["side_word"], R8: res})
        after = bytes(memory.heap[:self.used])
        self.expect(result == out, "returns the out pointer")
        lo, hi = out - HEAP_BASE, out - HEAP_BASE + 16
        self.expect(before[:lo] == after[:lo] and before[hi:] == after[hi:], "only the 16 out bytes change")
        raw, old = after[lo:hi], before[lo:hi]
        if raw[0] == 0:
            self.expect(raw[1:8] == old[1:8], "Ok leaves bytes 1..7")
            return ("ok", int.from_bytes(raw[8:], "little"))
        self.expect(raw[0] == 1 and raw[2:] == old[2:], "Err writes bytes 0 and 1 only")
        return ("err", raw[1])

    def run_amount(self, case, stream):
        """0x44a9430(ctx, key) with the third context word on real bytes."""
        self.prepare(case["once"])
        machine, memory = self.machine, self.machine.memory
        heap = Heap(machine, stream, HEAP_BASE + 0x100)
        ctx = heap.alloc(24)
        obj0, obj1, obj3 = heap.alloc(0x200), heap.alloc(0x400), heap.alloc(0xC0)
        key_at = heap.alloc(20)
        memory.put_bytes(key_at, case["key"])
        for index, value in enumerate((obj0, obj1, obj3)):
            heap.word(ctx + 8 * index, value)
        case["obj0"], case["obj1"] = obj0, obj1
        case["cell"] = heap.alloc(0x98) if case["cell_present"] else 0
        held = [(0, struct.pack("<Q", case["held"]) + stream.take(16))] if case["held_present"] else []
        held += [(k, stream.take(24)) for k in sorted(case["held_others"])]
        case["store1"] = heap.header(("ring", stream.below(3), stream.u64()), sorted(held, key=lambda kv: kv[0]),
                                     None, (8, 0x18), stream)
        heap.fill_header(obj3 + 0x58, case["res_form"],
                         [(t, reserve_value(stream, *v)) for t, v in sorted(case["reserves"].items())],
                         RES_TREE, RES_RING, stream)
        rows = []
        for key in sorted(case["users"]):
            record = heap.alloc(0x38)
            heap.fill_header(record, case["tok_forms"][key],
                             [(t, token_value(v)) for t, v in sorted(case["users"][key].items())], TOK_TREE, TOK_RING, stream)
            rows.append((key, memory.bytes_at(record, 0x38)))
        heap.fill_header(obj3 + 0x88, case["usr_form"], rows, USR_TREE, USR_RING, stream)
        self.case = case
        before = self.snapshot(heap)
        result = machine.run(AMOUNT, {RDI: ctx, RSI: key_at})
        self.expect(bytes(memory.heap[:self.used]) == before, "0x44a9430 leaves the heap unchanged")
        return result, list(self.events)


def draw_key(stream, base):
    key = bytearray(base)
    lane = stream.below(20)
    key[lane] = stream.below(256)
    return bytes(key)


def bole_cases(count):
    stream = Stream(b"RE-001 vault equity bole term: 0x3694920")
    cases = []
    for name, side, shares, index in boundary_cases():
        reserves = {0: (index, index)}
        tokens = {0: (stream.u64(), shares, stream.u64(), shares)}
        cases.append({"name": name, "reserves": reserves, "tokens": tokens, "token": 0, "side": side,
                      "side_word": side | (stream.u64() & ~0xFF), "res_form": ("ring", 1, 0), "tok_form": ("tree", 0)})
    for n in range(count):
        token = stream.below(12)
        reserves = draw_reserves(stream, stream.below(5) != 0)
        if stream.below(4) and reserves:
            token = stream.pick(sorted(reserves))
        tokens = draw_tokens(stream, stream.below(4) != 0)
        if stream.below(3) and token not in tokens:
            tokens[token] = (stream.u64(), draw_shares(stream), stream.u64(), draw_shares(stream))
        side = stream.below(2)
        cases.append({"name": "r%d" % n, "reserves": reserves, "tokens": tokens, "token": token, "side": side,
                      "side_word": side | (stream.u64() & ~0xFF),
                      "res_form": draw_form(stream, len(reserves)), "tok_form": draw_form(stream, len(tokens))})
    return cases


def amount_cases(count):
    stream = Stream(b"RE-001 vault equity bole term: 0x44a9430")
    cases = []
    base_key = stream.take(20)
    for n in range(count):
        key = draw_key(stream, base_key)
        others = {draw_key(stream, base_key) for _ in range(stream.below(16))} - {key}
        users = {k: draw_tokens(stream, stream.below(3) != 0) for k in sorted(others)}
        if stream.below(5):
            users[key] = draw_tokens(stream, stream.below(5) != 0)
        reserves = draw_reserves(stream, stream.below(6) != 0)
        kind = stream.below(6)
        held = (TOP - stream.below(1 << 40)) if kind == 0 else stream.u64() >> stream.below(64)
        base = stream.u64() - (1 << 63)
        if stream.below(6) == 0:
            base = I64_MAX - stream.below(1 << 50)
        cases.append({"name": "a%d" % n, "key": key, "users": users, "reserves": reserves, "held": held,
                      "held_present": stream.below(5) != 0, "held_others": {stream.below(9) + 1 for _ in range(stream.below(4))},
                      "base": base, "cell_present": stream.below(2) == 1, "once": stream.below(4) == 0,
                      "res_form": draw_form(stream, len(reserves)), "usr_form": draw_form(stream, len(users)),
                      "tok_forms": {k: draw_form(stream, len(v)) for k, v in users.items()}})
    return cases


def held_of(case):
    return case["held"] if case["held_present"] else 0


def spec_amount_case(case, variant=None):
    view = dict(case)
    view["held"] = held_of(case)
    return spec_amount(view, variant)


def fmt_result(result):
    return "%s:%d" % result


def fmt_reserves(reserves):
    return ",".join("%d:%d:%d" % (t, b, s) for t, (b, s) in sorted(reserves.items())) or "-"


def fmt_tokens(tokens):
    if tokens is None:
        return "absent"
    return ",".join("%d:%d:%d:%d:%d" % ((t,) + w) for t, w in sorted(tokens.items())) or "-"


def run_all(image, bole_count, amount_count):
    harness = Harness(image)
    bole = bole_cases(bole_count)
    amount = amount_cases(amount_count)
    rows, outcomes, mismatches = [], {}, []
    stream = Stream(b"RE-001 vault equity bole term: fixtures")
    bole_results = []
    for case in bole:
        expected = spec_bole(case["reserves"], case["tokens"], case["token"], case["side"])
        got = harness.run_bole(case, stream)
        bole_results.append(got)
        if got != expected:
            mismatches.append((case["name"], fmt_result(expected), fmt_result(got)))
        label = "bole " + ("ok" if got[0] == "ok" and got[1] else "ok-zero" if got[0] == "ok" else "err-%d" % got[1])
        outcomes[label] = outcomes.get(label, 0) + 1
        rows.append("\t".join(("bole", case["name"], fmt_reserves(case["reserves"]), fmt_tokens(case["tokens"]),
                               str(case["token"]), str(case["side"]), fmt_result(got))))
    amount_results = []
    for case in amount:
        expected = spec_amount_case(case)
        got = harness.run_amount(case, stream)
        amount_results.append(got)
        if got != expected:
            mismatches.append((case["name"], repr(expected), repr(got)))
        tokens = case["users"].get(case["key"])
        term = "absent" if tokens is None else "no-token0" if 0 not in tokens else \
            "token0-" + spec_bole(case["reserves"], tokens, 0, 0)[0] + ("-0" if spec_bole(case["reserves"], tokens, 0, 0) == ("ok", 0) else "")
        label = "amount %s%s" % (term, " +events" if any(e != "once" and isinstance(e, tuple) for e in got[1]) else "")
        outcomes[label] = outcomes.get(label, 0) + 1
        signed = got[0] - (1 << 64) if got[0] >> 63 else got[0]
        events = ",".join("%x" % e[1] for e in got[1] if isinstance(e, tuple)) or "-"
        rows.append("\t".join(("amount", case["name"], fmt_reserves(case["reserves"]), fmt_tokens(tokens),
                               "%d:%d" % (case["base"], held_of(case)),
                               "1" if case["once"] else "0", "%d|%s" % (signed, events))))
    return harness, bole, amount, bole_results, amount_results, rows, outcomes, mismatches


def variant_detection(bole, amount, bole_results, amount_results):
    detected = {}
    for variant in BOLE_VARIANTS:
        detected["bole " + variant] = sum(
            1 for case, got in zip(bole, bole_results)
            if variant_bole(case["reserves"], case["tokens"], case["token"], case["side"], variant) != got)
    for variant in AMOUNT_VARIANTS + AMOUNT_EQUIVALENT:
        detected["amount " + variant] = sum(1 for case, got in zip(amount, amount_results)
                                            if spec_amount_case(case, variant) != got)
    return detected


def patch_detection(image, bole, amount, bole_results, amount_results, limit=400):
    found = {}
    for name, patch in PATCHES:
        harness = Harness(image, patch)
        stream = Stream(b"RE-001 vault equity bole term: fixtures")
        changed = 0
        for case, got in zip(bole[:limit], bole_results[:limit]):
            try:
                changed += harness.run_bole(case, stream) != got
            except Halt:
                changed += 1
        for case, got in zip(amount[:limit], amount_results[:limit]):
            try:
                changed += harness.run_amount(case, stream) != got
            except Halt:
                changed += 1
        found[name] = changed
    return found


def reached(image, seen):
    """Per body: decoded instructions, how many the cases reached, and the unreached addresses of 0x3694920."""
    out = {}
    for start, end in sorted(FDES.items()):
        vas = [row.va for row in decode_range(image, start, end)]
        hit = [va for va in vas if va in seen]
        out["%#x" % start] = {"instructions": len(vas), "reached": len(hit)}
        if start == BOLE:
            out["%#x" % start]["unreached"] = ["%#x" % va for va in vas if va not in seen]
    return out


def static_checks(image):
    facts = []
    digest = hashlib.sha256(image.blob).hexdigest()
    assert digest == SHA256, digest
    facts.append(("sha256", digest))
    for start, end in FDES.items():
        got = image.exact_fde(start)
        if got != (start, end):
            raise SystemExit("FDE mismatch at %#x: %s" % (start, got))
        facts.append(("fde %#x" % start, "%#x..%#x (%d bytes)" % (start, end, end - start)))
    relative = image.relative()
    for slot, target in RELATIVE.items():
        if relative.get(slot) != target:
            raise SystemExit("relocation mismatch at %#x" % slot)
        facts.append(("R_X86_64_RELATIVE %#x" % slot, "%#x" % target))
    glob = [r for r in image.relocations() if r[0] == SLOT_MEMCMP]
    if len(glob) != 1 or glob[0][1] != 6:
        raise SystemExit("memcmp slot is not one GLOB_DAT")
    facts.append(("R_X86_64_GLOB_DAT %#x" % SLOT_MEMCMP, "symbol index %d" % glob[0][3]))
    for va, raw, _ in WITNESSES:
        offset = image.offset(va)
        got = image.blob[offset:offset + len(raw) // 2].hex()
        if got != raw:
            raise SystemExit("witness mismatch at %#x: %s != %s" % (va, got, raw))
    facts.append(("witnesses", len(WITNESSES)))
    base, text = image.text_bytes()
    callers = []
    for match in re.finditer(b"[\xe8\xe9]", text):
        pos = match.start()
        if base + pos + 5 + int.from_bytes(text[pos + 1:pos + 5], "little", signed=True) == BOLE:
            callers.append(base + pos)
    # The scan is byte-wise, so an operand byte may alias an opcode; every hit must be the decoded call at 0x44a9687.
    if callers != [0x44A9687]:
        raise SystemExit("direct callers of 0x3694920: %s" % [hex(c) for c in callers])
    facts.append(("direct rel32 callers of 0x3694920", "0x44a9687"))
    slot_calls = []
    for match in re.finditer(b"\xff[\x15\x25]", text):
        pos = match.start()
        if base + pos + 6 + int.from_bytes(text[pos + 2:pos + 6], "little", signed=True) == SLOT_MOVE:
            slot_calls.append(base + pos)
    facts.append(("call sites through 0x64e7bb0 (0x44ae810)", ",".join("%#x" % c for c in slot_calls)))
    return facts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate records.json and the Rust vectors")
    parser.add_argument("--bole-cases", type=int, default=3000)
    parser.add_argument("--amount-cases", type=int, default=1200)
    args = parser.parse_args(argv)
    image = load_image()
    facts = static_checks(image)
    harness, bole, amount, bole_results, amount_results, rows, outcomes, mismatches = run_all(
        image, args.bole_cases, args.amount_cases)
    if mismatches:
        for row in mismatches[:20]:
            print("MISMATCH", *row)
        raise SystemExit("%d mismatches between the bytes and the rule list" % len(mismatches))
    variants = variant_detection(bole, amount, bole_results, amount_results)
    patches = patch_detection(image, bole, amount, bole_results, amount_results)
    equivalent = ["amount " + v for v in AMOUNT_EQUIVALENT]
    undetected = sorted(k for k, v in variants.items() if not v and k not in equivalent)
    refused_equivalent = sorted(k for k in equivalent if variants[k])
    if undetected or refused_equivalent or not all(patches.values()):
        raise SystemExit("controls: undetected %s, refused equivalents %s, patches %s"
                         % (undetected, refused_equivalent, patches))
    # The Rust vectors keep every named case, every 4th random 0x3694920 case and every 3rd 0x44a9430 case.
    kept = [row for row in rows if row.split("\t")[1][0] not in "ra" or int(row.split("\t")[1][1:]) %
            (4 if row.startswith("bole") else 3) == 0]
    vectors = "# family\tcase\treserves\ttokens\ttoken|base:held\tside|once\tresult\n" + "\n".join(kept) + "\n"
    record = {
        "target_sha256": SHA256,
        "static_facts": [list(f) for f in facts],
        "cases": {"bole": len(bole), "amount": len(amount)},
        "outcomes": dict(sorted(outcomes.items())),
        "mismatches": 0,
        "model_variants_refusing_cases": variants,
        "equivalent_variants": equivalent,
        "named_cases": {case["name"]: fmt_result(got) for case, got in zip(bole, bole_results)
                        if not case["name"].startswith("r")},
        "reached_instructions": reached(image, harness.machine.seen),
        "byte_patches_changed_cases": patches,
        "executed_instructions": len(harness.machine.seen),
        "vectors_sha256": hashlib.sha256(vectors.encode()).hexdigest(),
        "vectors_rows": len(kept),
    }
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text)
        VECTORS.write_text(vectors)
    else:
        if RECORDS.read_text() != text:
            raise SystemExit("records.json differs from the regenerated record")
        if VECTORS.read_text() != vectors:
            raise SystemExit("Rust vectors differ from the regenerated vectors")
    print("ok: %d witnesses, %d bole cases, %d amount cases, 0 mismatches, %d variants and %d byte patches refused, "
          "%d equivalent readings" % (len(WITNESSES), len(bole), len(amount), len(variants) - len(equivalent),
                                      len(patches), len(equivalent)))
    for key, value in sorted(outcomes.items()):
        print("  %-40s %d" % (key, value))


if __name__ == "__main__":
    main()
