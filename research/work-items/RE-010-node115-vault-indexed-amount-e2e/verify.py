#!/usr/bin/env python3
"""RE-010 #3925: #115 end-to-end vectors for IndexedAmounts::amount (the vault amount helper 0x44a9430).

Runs the whole amount helper 0x44a9430 on the pinned #115 bytes in the shared offline interpreter tools/x86_115.py:
both address-map lookups (0x4716be0, 0x4716cc0) with the SipHash-1-3 hasher (0x4717440, 0x45927a0) and the raw
table probes (0x3ee6740, 0x3ee69c0); the base conversion loop 0x3beb980 with the B-tree iterator 0x37c5ba0 and the
per-row callee 0x448b800; the held-store search 0x45584b0; the third address lookup 0x369a210 with 0x4555250; the
extra term 0x3694920 with 0x4556410, 0x455b7b0 and 0x63efec0; the three lazy-default closures (0x44db370,
0x3c4c590, 0x36ccbc0) and the constructors they call (0x44e9f40, 0x3d25c00, 0x3714110). Only these are hooked:
libc memcmp, the synchronisation of std Once::call (the hook runs the real closure through the vtable slot), the
overflow reporter 0x4524e40 (call site and location recorded) and the panic entries. Inputs are controlled memory
images built from a seeded SHA-256 stream; tables are filled with hashes computed by the real hasher bytes.

Without --write the run must reproduce records.json and the Rust vector file byte for byte; with --write both are
regenerated. The binary is never executed. Standard library only.

    python3 research/work-items/RE-010-node115-vault-indexed-amount-e2e/verify.py [--write] [--cases N]
"""

import argparse
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    CALLEE_SAVED, HEAP_BASE, HEAP_SIZE, MARK_BASE, POISON, RAX, RCX, RDI, RDX, RSI, RSP, R8, SHA256, Halt, Machine, Memory,
    decode, decode_range, load_image,
)

VECTORS = ROOT / "src" / "node115-vault-weight-update" / "tests" / "indexed_amount_vectors.tsv"
RECORDS = HERE / "records.json"

TOP = (1 << 64) - 1
NICHE = 1 << 63
I64_MAX = (1 << 63) - 1
EMPTY, DELETED = 0xFF, 0x80
E14 = 10 ** 14

AMOUNT = 0x44A9430
CONVERTED = 0x44A94A3       # first instruction after the base conversion returns (observation point only):
                            # the loop's four words (0x3bebd0d..0x3bebd1d) are at [rsp+0x20]; 0x44a9430 reads word 0
MAP1, MAP2 = 0x4716BE0, 0x4716CC0
HASHER, SIPWRITE = 0x4717440, 0x45927A0
PROBE1, PROBE2 = 0x3EE6740, 0x3EE69C0
LOOP, RANGE, CALLEE = 0x3BEB980, 0x37C5BA0, 0x448B800
HELD_SEARCH, USERS, KEY_SEARCH = 0x45584B0, 0x369A210, 0x4555250
EXTRA, RES_SEARCH, TOK_SEARCH, UDIVTI3 = 0x3694920, 0x4556410, 0x455B7B0, 0x63EFEC0

# Every body that runs from its bytes, with its FDE end (checked against .eh_frame).
BODIES = {
    AMOUNT: 0x44A97AF, MAP1: 0x4716CB6, MAP2: 0x4716D8D, HASHER: 0x47175AB, SIPWRITE: 0x4592977,
    PROBE1: 0x3EE687C, PROBE2: 0x3EE6AEC, LOOP: 0x3BEBD62, RANGE: 0x37C5DC4, CALLEE: 0x448B967,
    HELD_SEARCH: 0x45585D1, USERS: 0x369A3C2, KEY_SEARCH: 0x455544D, EXTRA: 0x3694BA9, RES_SEARCH: 0x4556544,
    TOK_SEARCH: 0x455B8CC, UDIVTI3: 0x63EFF7E,
    0x44DB370: 0x44DB3FA, 0x3C4C590: 0x3C4C5F6, 0x36CCBC0: 0x36CCC20,   # lazy closures (vtable slot +0x20)
    0x44E9F40: 0x44E9F8D, 0x3D25C00: 0x3D25C32, 0x3714110: 0x3714141,   # default constructors
}

# (name, value, size, once state, closure vtable, location, constructor, closure)
LAZIES = (
    ("first", 0x64FDA80, 0x78, 0x64FDAF8, 0x648C498, 0x648C4C0, 0x44E9F40, 0x44DB370),
    ("second", 0x64FD958, 0x50, 0x64FD9A8, 0x6476B20, 0x6476B48, 0x3D25C00, 0x3C4C590),
    ("third", 0x64FB8B0, 0x38, 0x64FB8E8, 0x6468CE8, 0x6468D10, 0x3714110, 0x36CCBC0),
)
INCOMPLETE = 3

# Indirect slots resolved to real bytes (R_X86_64_RELATIVE targets, checked).
REAL_SLOTS = {0x64E6D20: LOOP, 0x64E95D8: CALLEE, 0x64E6498: USERS, 0x64DFAF8: UDIVTI3}
# Hooked slots: relocation target (None: GLOB_DAT) and role.
HOOK_SLOTS = {
    0x64DF9F0: (0x5C87D50, "once"), 0x64E4EA8: (0x4524E40, "event"), 0x64DFB50: (None, "memcmp"),
    0x64DF620: (0x1680CBF, "bounds"), 0x64DF830: (0x1680C10, "panic"), 0x64DF520: (0x1681DA0, "panic"),
    0x64DFFD0: (0x5C9D1A0, "panic"),
}
# Reporter call sites -> (location, letter). Conversion letters: O row offset, S signed, U unsigned.
# Settlement letters: U unsigned sum, T signed total.
SITES = {
    0x448B959: (0x648BA50, "O"), 0x3BEBC68: (0x64765B8, "S"), 0x3BEBCF9: (0x64765B8, "S"),
    0x3BEBC7F: (0x64765D0, "U"), 0x3BEBCAB: (0x64765D0, "U"),
    0x44A9796: (0x6487460, "U"), 0x44A9771: (0x648BA50, "T"),
}
# Bounds panic locations -> role.
BOUNDS = {0x647A850: "probe", 0x6493B30: "map", 0x6476558: "loop"}

# Raw-byte witnesses (VA, bytes, reading); verify() compares each with the ELF.
WITNESSES = (
    (0x44A9456, "498d7f60", "lea rdi,[r15+0x60]: first map = ctx[0]+0x60"),
    (0x44A945F, "e87cd72600", "call 0x4716be0"),
    (0x44A9484, "4981c748010000", "add r15,0x148: parameter header = ctx[0]+0x148 (r9)"),
    (0x44A9490, "ba01000000", "mov edx,1: include every tag"),
    (0x44A9495, "b901000000", "mov ecx,1: mode 1 (direct divisor)"),
    (0x44A949D, "ff157dd80302", "call [0x64e6d20] -> 0x3beb980"),
    (0x44A94AD, "bf70030000", "mov edi,0x370: second map = ctx[1]+0x370"),
    (0x44A94CA, "e8f1d72600", "call 0x4716cc0"),
    (0x4716BF8, "4883fb01", "cmp rbx,1: single-row shortcut"),
    (0x4716C52, "e8e9070000", "call 0x4717440: hash of the 20 key bytes"),
    (0x4716C76, "e8c5fa7cff", "call 0x3ee6740"),
    (0x4716C89, "4869c098000000", "imul rax,rax,0x98: first map row stride"),
    (0x4716D63, "486bc070", "imul rax,rax,0x70: second map row stride"),
    (0x3EE6747, "48c1e839", "shr rax,57: control tag"),
    (0x3EE67BB, "4839c7", "cmp rdi,rax: row index against row count"),
    (0x3EE6822, "4983c210", "add r10,0x10: triangular group stride"),
    (0x3BEBB56, "48b94b598638d6c56d34", "movabs rcx,0x346dc5d63886594b: key / 10000"),
    (0x3BEBB67, "4869c210270000", "imul rax,rdx,0x2710: key % 10000"),
    (0x3BEBB89, "488b540120", "mov rdx,[rcx+rax+0x20]: parameter word 4 of a 96-byte row"),
    (0x3BEBA23, "488b7648", "mov rsi,[rsi+0x48]: start"),
    (0x448B81C, "4c0faf7610", "imul r14,[rsi+0x10]: value * multiplier"),
    (0x448B847, "418b4c2404", "mov ecx,[r12+4]: divisor dword"),
    (0x448B85C, "41833c2401", "cmp dword [r12],1: tag dword"),
)

# Named byte edits of the real code (VA, original byte, edited byte); each must change at least one case outcome.
PATCHES = (
    ("modulus_10001", ((0x3BEBB6A, 0x10, 0x11),)),                     # imul rax,rdx,0x2711
    ("param_word_3", ((0x3BEBB8D, 0x20, 0x18),)),                      # mov rdx,[rcx+rax+0x18]
    ("start_offset_0x50", ((0x3BEBA26, 0x48, 0x50),)),                 # mov rsi,[rsi+0x50]
    ("probe_stride_32", ((0x3EE6825, 0x10, 0x20),)),                   # add r10,0x20 in the first probe
    ("hash_seed_swap", ((0x4716C3E, 0x38, 0x40), (0x4716C42, 0x40, 0x38))),   # k0 and k1 exchanged (first map)
    ("single_row_tail_offset", ((0x4716C18, 0x10, 0x0F),)),            # movd xmm0,[rsi+0xf]
    ("held_word_2", ((0x44A95AD, 0x08, 0x10),)),                       # add rax,0x10 after the ring search
    ("tag_dword_2", ((0x448B860, 0x01, 0x02),)),                       # cmp dword [r12],2
)


class Stop(Exception):
    pass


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

    def chance(self, num, den):
        return self.below(den) < num


def rotl(value, count):
    return (value << count | value >> (64 - count)) & TOP


def siphash13(k0, k1, data):
    """SipHash-1-3 from the published round function; cross-checked against the hasher bytes."""
    v = [k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573]

    def rounds(count):
        for _ in range(count):
            v[0] = (v[0] + v[1]) & TOP
            v[1] = rotl(v[1], 13) ^ v[0]
            v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & TOP
            v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & TOP
            v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & TOP
            v[1] = rotl(v[1], 17) ^ v[2]
            v[2] = rotl(v[2], 32)

    whole = len(data) // 8 * 8
    for at in range(0, whole, 8):
        word = int.from_bytes(data[at:at + 8], "little")
        v[3] ^= word
        rounds(1)
        v[0] ^= word
    last = int.from_bytes(data[whole:], "little") | (len(data) & 0xFF) << 56
    v[3] ^= last
    rounds(1)
    v[0] ^= last
    v[2] ^= 0xFF
    rounds(3)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def signed(value):
    return value - (1 << 64) if value >> 63 else value


# ----- the evaluator -----

class LazyMemory(Memory):
    """tools/x86_115 memory plus writable windows over the three lazy statics (value and once state)."""

    def __init__(self, image):
        super().__init__(image)
        self.windows = [(value, state + 4, bytearray(state + 4 - value)) for _, value, _, state, *_ in LAZIES]

    def locate(self, addr, count):
        for low, high, buffer in self.windows:
            if low <= addr and addr + count <= high:
                return buffer, addr - low
            if low < addr + count and addr < high:
                raise Halt("access straddles a lazy window: %#x" % addr)
        return super().locate(addr, count)


NESTED_SENTINEL = 0xDEAD1000


class Engine(Machine):
    """x86_115 Machine with an observation table and nested real-byte calls (used for the lazy closures)."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory = LazyMemory(image)
        self.watch = {}
        self.last_va = None

    def step(self, row):
        self.last_va = row.va
        mark = self.watch.get(row.va)
        if mark is not None:
            mark()
        return Machine.step(self, row)

    def nested(self, entry, args):
        saved = (list(self.regs), list(self.xmm), self.cf, self.zf, self.sf, self.of, self.pf, set(self.unsupported_flags),
                 self.last_va)
        self.regs[RSP] = (self.regs[RSP] - 0x1000) & ~0xF
        for reg, value in args.items():
            self.regs[reg] = value
        callee = {reg: self.regs[reg] for reg in CALLEE_SAVED}
        self.push(NESTED_SENTINEL)
        top = self.regs[RSP]
        pc, limit = entry, 20000
        while pc != NESTED_SENTINEL:
            limit -= 1
            if limit < 0:
                raise Halt("nested step limit")
            row = self.cache.get(pc)
            if row is None:
                row = decode(self.read_code, pc)
                self.cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
        if self.regs[RSP] != top + 8 or any(self.regs[reg] != value for reg, value in callee.items()):
            raise Halt("nested call broke the calling convention")
        self.regs, self.xmm = saved[0], saved[1]
        self.cf, self.zf, self.sf, self.of, self.pf = saved[2:7]
        self.unsupported_flags, self.last_va = saved[7], saved[8]


class Layout:
    def __init__(self, key_size, value_size, values_at, keys_at, len_at, edges_at, parent_at=None, parent_index_at=None):
        self.key_size, self.value_size, self.values_at, self.keys_at = key_size, value_size, values_at, keys_at
        self.len_at, self.edges_at, self.parent_at, self.parent_index_at = len_at, edges_at, parent_at, parent_index_at


# B-tree node layouts (read at the cited instructions) and ring entry shapes (key slot, value size).
BASE_TREE = Layout(8, 0x40, 0x0, 0x2C8, 0x322, 0x328, 0x2C0, 0x320)   # 0x37c5ba0 walk, 0x3bebd71 key/value
HELD_TREE = Layout(8, 0x18, 0x60, 0x8, 0x16A, 0x170)                  # 0x44a9514..0x44a95b3
USR_TREE = Layout(20, 0x38, 0x8, 0x270, 0x34E, 0x350)                 # 0x369a259..0x369a2ec
TOK_TREE = Layout(8, 0x20, 0x0, 0x168, 0x1C2, 0x1C8)                  # 0x44a95f7..0x44a9649, 0x3694a5d..0x3694ab8
RES_TREE = Layout(8, 0xB0, 0x0, 0x798, 0x7F2, 0x7F8)                  # 0x369495f..0x36949c9
BASE_RING, HELD_RING, USR_RING, TOK_RING, RES_RING = (8, 0x40), (8, 0x18), (0x18, 0x38), (8, 0x20), (8, 0xB0)


def tree_capacity(height):
    return 11 if height == 0 else 11 + 12 * tree_capacity(height - 1)


def tree_min(height):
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


class Heap:
    """Bump allocator in the interpreter heap; every allocation starts as stream junk."""

    def __init__(self, memory, stream, start):
        self.memory, self.stream, self.top = memory, stream, start

    def alloc(self, size):
        self.top = (self.top + 15) & ~15
        at = self.top
        self.top += size
        if self.top > HEAP_BASE + HEAP_SIZE:
            raise Halt("fixture larger than the heap")
        self.memory.put_bytes(at, self.stream.take(size))
        return at

    def word(self, at, value, size=8):
        self.memory.write(at, size, value & ((1 << (8 * size)) - 1))

    def put_key(self, at, key, size):
        self.memory.put_bytes(at, key if isinstance(key, bytes) else key.to_bytes(size, "little"))

    def store(self, at, store, layout, ring, put_value):
        """32-byte collection header at `at`: (NICHE, root, height, len) or (capacity, buffer, head, len)."""
        form, items = store["form"], store["entries"]
        if form[0] == "tree":
            height = form[1]
            if height is None:
                root, height = 0, self.stream.below(4)
            else:
                root = self.tree(layout, items, height, put_value, 0, 0)
            words = (NICHE, root, height, len(items))
        else:
            cap = len(items) + form[1]
            head = form[2] % cap if cap else 0
            key_slot, value_size = ring
            stride = key_slot + value_size
            buffer = self.alloc(cap * stride) if cap else 8
            for index, (key, value) in enumerate(items):
                slot = buffer + ((head + index) % cap) * stride
                self.put_key(slot, key, len(key) if isinstance(key, bytes) else 8)
                put_value(self, slot + key_slot, value)
            words = (cap, buffer, head, len(items))
        for index, value in enumerate(words):
            self.word(at + 8 * index, value)

    def tree(self, layout, items, height, put_value, parent, parent_index):
        node = self.alloc(layout.edges_at + (8 * 12 if height else 0))
        if height == 0:
            keys, children = items, []
        else:
            capacity, minimum = tree_capacity(height - 1), tree_min(height - 1)
            count = len(items)
            low = max(1, -(-(count - capacity) // (capacity + 1)))
            high = min(11, (count - minimum) // (minimum + 1))
            if high < low:
                raise Halt("tree builder cannot place %d keys at height %d" % (count, height))
            separators = low + self.stream.below(high - low + 1)
            sizes = split_sizes(count - separators, separators + 1, capacity, minimum, self.stream)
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
        if layout.parent_at is not None:
            self.word(node + layout.parent_at, parent)
            self.word(node + layout.parent_index_at, parent_index, 2)
        for index, (key, value) in enumerate(keys):
            self.put_key(node + layout.keys_at + layout.key_size * index, key, layout.key_size)
            put_value(self, node + layout.values_at + layout.value_size * index, value)
        for index, part in enumerate(children):
            self.word(node + layout.edges_at + 8 * index, self.tree(layout, part, height - 1, put_value, node, index))
        return node


def put_words(offsets):
    def put(heap, at, words):
        for offset, value in zip(offsets, words, strict=True):
            heap.word(at + offset, value)
    return put


PUT_BASE_ROW = put_words((0x0, 0x8, 0x10))   # tag|divisor<<32, offset, multiplier of a 64-byte row
PUT_HELD = put_words((0x0,))                 # first word of a 24-byte balance value
PUT_TOKEN = put_words((0x0, 0x8, 0x10, 0x18))
PUT_FACTOR = put_words((0x58, 0x78))         # words 11 and 15 of a 176-byte factor value


def put_user(heap, at, tokens):
    heap.store(at, tokens, TOK_TREE, TOK_RING, PUT_TOKEN)


def full_controls(ctrl):
    count = len(ctrl)
    if count >= 16:
        return ctrl + ctrl[:16]
    return ctrl + [EMPTY] * (16 - count) + ctrl


class Harness:
    def __init__(self, image, patches=None):
        self.image = image
        self.relative = image.relative()
        machine = Engine(image, patches)
        self.machine = machine
        machine.real = frozenset(BODIES)
        for slot, (_, role) in HOOK_SLOTS.items():
            machine.slots[MARK_BASE + slot] = getattr(self, "on_" + role)
        machine.watch[CONVERTED] = lambda: self.log.append(
            ("converted",) + tuple(machine.memory.read(machine.regs[RSP] + 0x20 + 8 * i, 8) for i in range(4)))
        self.log = []
        self.used = 0x10000

    def expect(self, condition, text):
        if not condition:
            raise Halt("stub check failed: " + text)

    # hooks
    def on_memcmp(self, m):
        regs = m.regs
        self.expect(regs[RDX] == 20, "memcmp length")
        left, right = m.memory.bytes_at(regs[RDI], 20), m.memory.bytes_at(regs[RSI], 20)
        diff = next((i for i in range(20) if left[i] != right[i]), None)
        regs[RAX] = 0 if diff is None else (left[diff] - right[diff]) & TOP

    def on_once(self, m):
        regs, memory = m.regs, m.memory
        lazy = next((row for row in LAZIES if row[3] == regs[RDI]), None)
        self.expect(lazy is not None, "once state address")
        _, value, _, state, vtable, location, _, closure = lazy
        self.expect(regs[RSI] & 0xFF == 1 and regs[RCX] == vtable and regs[R8] == location, "once arguments")
        self.expect(memory.read(state, 4) == INCOMPLETE, "once entered while complete")
        self.expect(memory.read(memory.read(regs[RDX], 8), 8) == value, "closure captures the lazy")
        self.expect(self.relative[vtable + 0x20] == closure, "vtable call_mut slot")
        m.nested(closure, {RDI: regs[RDX], RSI: self.once_state})
        memory.write(state, 4, 0)
        self.log.append(("init", state))

    def on_event(self, m):
        site = m.last_va
        self.expect(site in SITES and m.regs[RDI] == 0 and m.regs[RSI] == SITES[site][0], "reporter call %#x" % site)
        self.log.append(("event", site))

    def on_bounds(self, m):
        regs = m.regs
        role = BOUNDS.get(regs[RDX])
        self.expect(role is not None, "bounds location %#x" % regs[RDX])
        partial = tuple(m.memory.read(regs[RAX] + 8 * i, 8) for i in range(4)) if role == "loop" else ()
        raise Stop(("bounds", role, regs[RDI], regs[RSI], partial, m.last_va))

    def on_panic(self, m):
        raise Stop(("panic", m.regs[RDI], m.last_va))

    # fixtures
    def reset(self):
        machine = self.machine
        memory = machine.memory
        memory.reset(self.used)
        machine.xmm = [POISON | POISON << 64] * 16
        memory.statics.clear()
        for slot, target in REAL_SLOTS.items():
            memory.statics[slot] = target
        for slot in HOOK_SLOTS:
            memory.statics[slot] = MARK_BASE + slot
        for (low, high, buffer), lazy in zip(memory.windows, LAZIES):
            offset = self.image.offset(low)
            buffer[:] = self.image.blob[offset:offset + high - low]
            # The loader applies the R_X86_64_RELATIVE word: the constructor pointer of the lazy.
            buffer[:8] = struct.pack("<Q", self.relative[low])
        self.log = []

    def force(self, heap, lazy):
        """Complete one lazy the way Once::call would, by the real closure and constructor."""
        _, value, _, state, *_ = lazy
        slot, data = heap.alloc(8), heap.alloc(8)
        heap.word(slot, value)
        heap.word(data, slot)
        self.machine.run(lazy[7], {RDI: data, RSI: self.once_state})
        self.machine.memory.write(state, 4, 0)

    def hash(self, seeds, key):
        memory = self.machine.memory
        memory.put_bytes(self.scratch, key)
        return self.machine.run(HASHER, {RDI: seeds[0], RSI: seeds[1], RDX: self.scratch})

    def put_map(self, heap, at, spec, stride, key_offset, put_cell):
        rows, table = spec["rows"], spec["table"]
        entries = heap.alloc(stride * max(1, len(rows)))
        for index, row in enumerate(rows):
            put_cell(heap, entries + stride * index, row)
            heap.put_key(entries + stride * index + key_offset, row["key"], 20)
        heap.word(at, len(rows) + spec["spare"])
        heap.word(at + 8, entries)
        heap.word(at + 0x10, len(rows))
        if table is not None:
            count = len(table["ctrl"])
            block = heap.alloc(8 * count + count + 16)
            ctrl = block + 8 * count
            self.machine.memory.put_bytes(ctrl, bytes(full_controls(table["ctrl"])))
            for bucket, row in enumerate(table["index"]):
                heap.word(ctrl - 8 * (bucket + 1), row)
            heap.word(at + 0x18, ctrl)
            heap.word(at + 0x20, count - 1)
        heap.word(at + 0x38, spec["seeds"][0])
        heap.word(at + 0x40, spec["seeds"][1])

    def build(self, case):
        self.reset()
        memory = self.machine.memory
        junk = Stream(b"RE-010 indexed amount fixture " + case["name"].encode())
        heap = Heap(memory, junk, HEAP_BASE + 0x100)
        self.once_state = heap.alloc(8)
        heap.word(self.once_state, 0)
        ctx = heap.alloc(24)
        obj0, obj1, obj3 = heap.alloc(0x200), heap.alloc(0x400), heap.alloc(0x100)
        key_at = heap.alloc(32)
        memory.put_bytes(key_at, case["key"])
        for index, value in enumerate((obj0, obj1, obj3)):
            heap.word(ctx + 8 * index, value)

        def put_base_cell(heap, at, row):
            heap.store(at, row["store"], BASE_TREE, BASE_RING, PUT_BASE_ROW)
            heap.word(at + 0x48, row["start"])

        def put_held_cell(heap, at, row):
            heap.store(at, row["store"], HELD_TREE, HELD_RING, PUT_HELD)

        self.put_map(heap, obj0 + 0x60, case["base"], 0x98, 0x80, put_base_cell)
        params = case["params"]
        values = heap.alloc(96 * max(1, len(params)))
        for index, value in enumerate(params):
            heap.word(values + 96 * index + 0x20, value)
        heap.word(obj0 + 0x150, values)
        heap.word(obj0 + 0x158, len(params))
        self.put_map(heap, obj1 + 0x370, case["held"], 0x70, 0x58, put_held_cell)
        heap.store(obj3 + 0x58, case["factors"], RES_TREE, RES_RING, PUT_FACTOR)
        heap.store(obj3 + 0x88, case["users"], USR_TREE, USR_RING, put_user)
        for ready, lazy in zip(case["ready"], LAZIES):
            if ready:
                self.force(heap, lazy)
        self.used = max(self.used, heap.top - HEAP_BASE + 16)
        return ctx, key_at

    def run(self, case):
        ctx, key_at = self.build(case)
        memory = self.machine.memory
        self.log = []
        before = bytes(memory.heap[:self.used])
        try:
            outcome = ("ret", self.machine.run(AMOUNT, {RDI: ctx, RSI: key_at}))
        except Stop as stop:
            outcome = stop.args[0]
        except Halt as halt:
            if not str(halt).startswith("division by zero at 0x448b8"):
                raise
            outcome = ("zero", self.machine.last_va)
        self.expect(bytes(memory.heap[:self.used]) == before, "0x44a9430 leaves the heap unchanged")
        after = "".join("1" if memory.read(state, 4) == 0 else "0" for _, _, _, state, *_ in LAZIES)
        return outcome, list(self.log), after

    def prepare_tables(self, case):
        """Hashes for the table builder come from the hasher bytes; the published rule must agree."""
        for name in ("base", "held"):
            spec = case[name]
            spec["hashes"] = {}
            for key in [row["key"] for row in spec["rows"]] + [case["key"]]:
                got = self.hash(spec["seeds"], key)
                if got != siphash13(*spec["seeds"], key):
                    raise SystemExit("hasher bytes disagree with SipHash-1-3 for %s" % key.hex())
                spec["hashes"][key] = got


# ----- cases -----

EDGE_I64 = (0, 1, -1, 7, -7, 100, -100, I64_MAX, I64_MAX - 1, -I64_MAX - 1, -I64_MAX, 10 ** 18, -10 ** 18,
            1 << 62, -(1 << 62))
EDGE_U64 = (0, 1, 99, 100, 101, 199, TOP, TOP - 99, TOP - 100, 1 << 63, I64_MAX, E14, 10 ** 18, 1 << 62)


def draw_i64(s):
    kind = s.below(6)
    if kind == 0:
        return s.pick(EDGE_I64)
    if kind == 1:
        return signed(s.u64())
    if kind == 2:
        return I64_MAX - s.below(1 << 40)
    return s.below(2000001) - 1000000


def draw_u64(s):
    kind = s.below(5)
    if kind == 0:
        return s.pick(EDGE_U64)
    if kind == 1:
        return TOP - s.below(1 << 40)
    return s.u64() >> s.below(64)


def draw_form(s, count, layout_cap=11):
    if s.below(2):
        heights = [h for h in (0, 1, 2) if count <= tree_capacity(h) and (h == 0 or count >= tree_min(h))]
        if not count and s.below(2):
            return ("tree", None)
        return ("tree", s.pick(heights))
    return ("ring", s.below(3) if count else s.below(2), s.u64())


FAULTS = (None,) * 18 + ("bounds", "bounds", "value", "multiplier", "zero")


def fits(value):
    return -(1 << 63) <= value <= I64_MAX


def draw_param(s, big):
    if big:
        return s.pick((I64_MAX, 1 << 62, (1 << 62) + 1, (1 << 62) - 1, 1 << 61, 3 << 61, I64_MAX - s.below(1 << 30)))
    return s.below(1 << 40) if s.chance(1, 5) else s.below(10 ** 6)


def draw_multiplier(s, value, big):
    """A multiplier whose product with the parameter word fits i64 (the conversion would stop otherwise)."""
    if big:
        choices = (0, 1, -1, 1, -1, 2, -2)
    elif s.chance(1, 6):
        choices = (0, 10 ** 6, -(10 ** 6), 1 << 20, 1 << 31)
    else:
        choices = (s.below(2001) - 1000,)
    multiplier = s.pick(choices)
    return multiplier if fits(value * multiplier) else 1


def draw_row(s, value, big, fault):
    tag = s.pick((0, 0, 0, 1, 1, 1, 1, 2, 0x101, 0xFFFFFFFF, 0x10000))
    divisor = 0 if fault == "zero" else s.pick((1, 2, 3, 7, 10, 100, 1000, 10 ** 6, 0xFFFFFFFF, 1 + s.below(0xFFFFFFFF)))
    if fault == "multiplier":
        multiplier = s.pick((I64_MAX, -I64_MAX - 1, (1 << 62) + 1, -(1 << 62) - 1))
    else:
        multiplier = draw_multiplier(s, value, big)
    return (tag | divisor << 32, draw_i64(s) & TOP, multiplier & TOP)


def draw_base_store(s, params, rich, big, fault):
    """Rows keyed so that key % 10000 indexes the parameter words. A fault replaces one row in the middle."""
    count = s.pick((0, 1, 1, 2, 3, 4, 5, 6, 9, 14)) if rich else s.below(2)
    if fault is not None:
        count = max(count, 1)
    usable = len(params) - (1 if fault in ("value", "multiplier") else 0)
    if usable <= 0 and fault is None:
        count = 0
    keys = set()
    while len(keys) < count:
        high = s.below(1 << 40) if s.below(4) else s.below(3)
        keys.add(high * 10000 + s.below(max(usable, 1)))
    keys = sorted(keys)
    bad = s.below(len(keys)) if fault is not None and keys else None
    entries = []
    for position, key in enumerate(keys):
        row_fault = fault if position == bad else None
        if row_fault == "bounds":
            # Past the parameter count; half of them only modulo 10000 (key % 1000 would be in range).
            low = len(params) + s.below(4) if s.below(2) else 1000 * (1 + s.below(9)) + s.below(max(len(params), 1))
            key = key - key % 10000 + low
        elif row_fault in ("value", "multiplier"):
            key = key - key % 10000 + len(params) - 1
        index = key % 10000
        value = params[index] if index < len(params) else 0
        entries.append((key, draw_row(s, value, big, row_fault)))
    entries.sort()
    if len({key for key, _ in entries}) != len(entries):
        entries = [entries[0]] + [e for i, e in enumerate(entries[1:], 1) if e[0] != entries[i - 1][0]]
    return {"form": draw_form(s, len(entries)), "entries": entries}


def draw_held_store(s, rich):
    keys = set()
    if s.chance(3, 4):
        keys.add(0)
    for _ in range(s.below(5) if rich else 0):
        keys.add(s.u64() >> s.below(64))
    entries = [(key, (draw_u64(s),)) for key in sorted(keys)]
    return {"form": draw_form(s, len(entries)), "entries": entries}


def draw_tokens(s, rich):
    """Token rows: words 1 and 3 are the borrow and supply shares; words 0 and 2 are never read here.
    Other users keep an empty map: only their keys are compared."""
    keys = set()
    if rich and s.chance(2, 3):
        keys.add(0)
    for _ in range(s.below(5) if rich else 0):
        keys.add(s.below(12))
    entries = [(key, (s.below(1000), draw_u64(s), s.below(1000), draw_u64(s))) for key in sorted(keys)]
    return {"form": draw_form(s, len(entries)), "entries": entries}


def draw_factors(s):
    keys = {0} if s.chance(5, 6) else set()
    for _ in range(s.below(6)):
        keys.add(s.below(12))
    entries = []
    for key in sorted(keys):
        index = s.pick((E14, E14, E14 + s.below(E14), 0, s.u64() >> s.below(64), TOP))
        entries.append((key, (draw_u64(s), index)))
    return {"form": draw_form(s, len(entries)), "entries": entries}


def near(s, key):
    other = bytearray(key)
    lane = s.below(20)
    other[lane] ^= 1 << s.below(8)
    return bytes(other)


def draw_map_rows(s, key, make_row):
    """Distinct row keys; decoys differ from the query key in one bit of one byte. Only the row of the
    query key gets a rich store: the others are never read past their key."""
    count = s.pick((0, 1, 1, 2, 2, 3, 3, 4, 5, 7, 11))
    keys = []
    hit = count > 0 and s.chance(4, 5)
    while len(keys) < count:
        candidate = near(s, key) if s.below(2) else s.take(20)
        if candidate != key and candidate not in keys:
            keys.append(candidate)
    if hit:
        keys[s.below(count)] = key
    return [dict(make_row(s, k == key), key=k) for k in keys]


def draw_case(s, index):
    key = s.take(20)
    big = s.chance(2, 5)
    fault = s.pick(FAULTS)
    params = [draw_param(s, big) for _ in range(s.pick((0, 1, 2, 3, 5, 8)))]
    if fault == "value":
        params.append((1 << 63) + s.below(1 << 62))      # not an i64: the conversion stops at this row
    elif fault == "multiplier":
        params.append(2 + s.below(1000))
    base_rows = draw_map_rows(s, key, lambda s, rich: {
        "start": draw_i64(s) if rich else s.below(100),
        "store": draw_base_store(s, params, rich, big, fault if rich else None)})
    held_rows = draw_map_rows(s, key, lambda s, rich: {"store": draw_held_store(s, rich)})
    users = []
    user_keys = {s.take(20) if s.below(2) else near(s, key) for _ in range(s.below(8))} - {key}
    if s.chance(3, 4):
        user_keys.add(key)
    for user in sorted(user_keys):
        users.append((user, draw_tokens(s, user == key)))
    case = {
        "name": "c%d" % index, "key": key, "ready": tuple(s.chance(1, 2) for _ in range(3)),
        "base": {"rows": base_rows, "seeds": (s.u64(), s.u64()), "spare": s.below(3), "mode": None},
        "params": params,
        "held": {"rows": held_rows, "seeds": (s.u64(), s.u64()), "spare": s.below(3), "mode": None},
        "users": {"form": draw_form(s, len(users)), "entries": users},
        "factors": draw_factors(s),
        "table_stream": s.take(16),
    }
    for name in ("base", "held"):
        case[name]["mode"] = s.pick(("plain",) * 6 + ("decoy",) * 4 + ("deep",) * 2 + ("deeper",) * 2 + ("bounds", "late"))
    return case


def probe_lanes(count, start):
    """(group, array index, bucket, real lane) along the native sequence from `start` (16-byte loads, triangular
    stride). Lanes of a small table that fall on its empty padding are not real buckets."""
    mask, stride, pos = count - 1, 0, start
    for group in range(max(1, count // 16)):
        for lane in range(16):
            at = pos + lane
            real = (at < count or at >= 16) if count < 16 else True
            yield group, at, (pos + lane) & mask, real
        stride += 16
        pos = (pos + stride) & mask


def make_table(case, name):
    """hashbrown-shaped control bytes and bucket rows for one address map, with adversarial variants."""
    spec = case[name]
    rows = spec["rows"]
    if len(rows) < 2:
        spec["table"] = None
        return
    s = Stream(b"table " + name.encode() + case["table_stream"])
    mode = spec["mode"]
    count = 4
    while count * 7 // 8 < len(rows) + 6:
        count *= 2
    if mode in ("deep", "deeper"):
        count = max(2 * count, 64)
    elif s.below(3) == 0:
        count *= 2
    mask = count - 1
    ctrl = [EMPTY] * count
    index = [s.below(100) for _ in range(count)]
    for _ in range(s.below(count // 4 + 1)):
        ctrl[s.below(count)] = DELETED
    hashes = spec["hashes"]
    query = case["key"]
    target = next((i for i, row in enumerate(rows) if row["key"] == query), None)
    qhash = hashes[query]
    tag = qhash >> 57

    def free_slot(h):
        full = full_controls(ctrl)
        for _, at, bucket, real in probe_lanes(count, h & mask):
            if real and full[at] in (EMPTY, DELETED):
                return bucket
        raise Halt("table full")

    def put(bucket, control, row):
        ctrl[bucket] = control
        index[bucket] = row

    if mode in ("deep", "deeper"):
        # The query's first group (deep) or first two groups (deeper: [h, h+32)) hold no empty byte: foreign tags
        # and tombstones only.
        start = qhash & mask
        for lane in range(16 if mode == "deep" else 32):
            bucket = (start + lane) & mask
            put(bucket, DELETED if s.below(3) == 0 else (tag + 1 + s.below(100)) % 128, s.below(len(rows)))
    for i, row in enumerate(rows):
        if i != target:
            h = hashes[row["key"]]
            put(free_slot(h), h >> 57, i)
    if mode in ("decoy", "bounds", "late"):
        others = [i for i in range(len(rows)) if i != target]
        for _ in range(1 + s.below(3)):
            put(free_slot(qhash), tag, s.pick(others))
    if mode == "bounds":
        put(free_slot(qhash), tag, len(rows) + s.below(5))
    if target is not None:
        if mode == "deep":
            lanes = [b for group, _, b, real in probe_lanes(count, qhash & mask) if real and group and ctrl[b] == EMPTY]
            bucket = lanes[0] if lanes else free_slot(qhash)
            put(bucket, tag, target)
        elif mode == "deeper":
            # Third triangular group [h+48, h+64); a linear probe would read [h+32, h+48) third instead.
            lanes = [b for group, _, b, real in probe_lanes(count, qhash & mask) if real and group == 2
                     and ctrl[b] in (EMPTY, DELETED)]
            put(lanes[s.below(len(lanes))], tag, target)
        else:
            put(free_slot(qhash), tag, target)
    if mode == "late":
        put(free_slot(qhash), tag, len(rows) + s.below(5))
    if mode == "deeper":
        put((qhash + 32 + s.below(16)) & mask, EMPTY, s.below(100))
    if EMPTY not in ctrl:
        put(next(b for b in range(count) if ctrl[b] == DELETED), EMPTY, index[0])
    spec["table"] = {"ctrl": ctrl, "index": index}


# ----- encoding -----

def fmt_store(store, width):
    letter = "T" if store["form"][0] == "tree" else "R"
    parts = [letter, str(len(store["entries"]))]
    for key, words in store["entries"]:
        assert len(words) == width
        parts.append(str(key))
        parts.extend(str(w) for w in words)
    return " ".join(parts)


def fmt_table(table):
    if table is None:
        return "X 0"
    ctrl = full_controls(table["ctrl"])
    return " ".join(["X", str(len(table["ctrl"])), bytes(ctrl).hex()] + [str(i) for i in table["index"]])


def fmt_case(case):
    parts = [case["name"], case["key"].hex(), "".join("1" if r else "0" for r in case["ready"])]
    base = case["base"]
    parts += ["B", str(base["seeds"][0]), str(base["seeds"][1]), str(len(base["rows"]))]
    for row in base["rows"]:
        parts += [row["key"].hex(), str(signed(row["start"] & TOP)), fmt_store(row["store"], 3)]
    parts.append(fmt_table(base["table"]))
    parts += ["P", str(len(case["params"]))] + [str(v) for v in case["params"]]
    held = case["held"]
    parts += ["H", str(held["seeds"][0]), str(held["seeds"][1]), str(len(held["rows"]))]
    for row in held["rows"]:
        parts += [row["key"].hex(), fmt_store(row["store"], 1)]
    parts.append(fmt_table(held["table"]))
    users = case["users"]
    parts += ["U", "T" if users["form"][0] == "tree" else "R", str(len(users["entries"]))]
    for user, tokens in users["entries"]:
        parts += [user.hex(), fmt_store(tokens, 4)]
    parts += ["F", fmt_store(case["factors"], 2)]
    return " ".join(parts)


def classify(outcome, log, after):
    conv, settle, inits, converted = [], [], [], None
    for event in log:
        if event[0] == "converted":
            converted = event[1:]
        elif event[0] == "event":
            (settle if converted is not None else conv).append(SITES[event[1]][1])
        else:
            inits.append(event[1])
    conv_text, settle_text = "".join(conv) or "-", "".join(settle) or "-"
    if outcome[0] == "ret":
        total, reserve, magnitude, adjusted = converted
        return ("ret %d %d %d %d %d %s %s %s" % (signed(outcome[1]), signed(total), reserve, magnitude, signed(adjusted),
                                                 conv_text, settle_text, after), "ret")
    assert not settle
    if outcome[0] == "bounds":
        _, role, index, length, partial, site = outcome
        if role == "loop":
            total, reserve, magnitude, adjusted = partial
            return ("bounds %d %d %d %d %d %d %s %s" % (index, length, signed(total), reserve, magnitude,
                                                        signed(adjusted), conv_text, after), "loop-bounds")
        which = "1" if site in (0x3EE6869, 0x4716CB0) else "2"
        assert site in (0x3EE6869, 0x4716CB0, 0x3EE6AD9, 0x4716D87), hex(site)
        return "map%s %d %d %s %s" % (which, index, length, conv_text, after), "map%s-bounds" % which
    if outcome[0] == "panic":
        _, message, site = outcome
        assert (message, site) == (0x648BE00, 0x448B92F), (hex(message), hex(site))
        return "product %s %s" % (conv_text, after), "invalid-product"
    assert outcome[0] == "zero" and outcome[1] in (0x448B85A, 0x448B884), outcome
    return "zero %s %s" % (conv_text, after), "zero-divisor"


def run_cases(harness, cases):
    lines, kinds, raw = [], {}, []
    for case in cases:
        outcome, log, after = harness.run(case)
        text, kind = classify(outcome, log, after)
        raw.append(text)
        kinds[kind] = kinds.get(kind, 0) + 1
        lines.append(fmt_case(case) + " = " + text)
    return lines, kinds, raw


def make_cases(harness, count):
    stream = Stream(b"RE-010 #3925 #115 IndexedAmounts::amount end to end")
    cases = []
    for index in range(count):
        case = draw_case(stream, index)
        harness.reset()
        harness.scratch = HEAP_BASE + 0x80
        harness.prepare_tables(case)
        for name in ("base", "held"):
            make_table(case, name)
        cases.append(case)
    return cases


def features(cases, raw):
    """Counts of the physical and logical shapes exercised, for records.json."""
    out = {}

    def add(name):
        out[name] = out.get(name, 0) + 1

    for case, text in zip(cases, raw):
        for name in ("base", "held"):
            spec = case[name]
            rows = len(spec["rows"])
            add("%s rows %s" % (name, "0" if not rows else "1" if rows == 1 else "2+"))
            if spec["table"] is not None:
                add("%s table %d buckets, %s" % (name, len(spec["table"]["ctrl"]), spec["mode"]))
        hit = next((r for r in case["base"]["rows"] if r["key"] == case["key"]), None)
        if hit is not None:
            store = hit["store"]
            add("selected base store %s, %s" % (store["form"][0], "empty" if not store["entries"] else "nonempty"))
        add("ready %s" % "".join("1" if r else "0" for r in case["ready"]))
        if text.startswith("ret"):
            fields = text.split()
            if fields[2] != "-":
                add("conversion reports " + fields[2])
            if fields[3] != "-":
                add("settlement reports " + fields[3])
    return dict(sorted(out.items()))


def reached(image, seen):
    """Reached/decoded instructions per body; unreached addresses listed for the helper, the loop and the probes."""
    out = {}
    for start, end in sorted(BODIES.items()):
        vas = [row.va for row in decode_range(image, start, end)]
        hit = sum(va in seen for va in vas)
        out["%#x" % start] = "%d/%d" % (hit, len(vas))
        if start in (AMOUNT, LOOP, PROBE1, PROBE2, MAP1, MAP2):
            out["%#x" % start] += " unreached " + ",".join("%x" % va for va in vas if va not in seen)
    return out


def patch_controls(image, cases, raw, limit):
    found = {}
    for name, edits in PATCHES:
        for va, old, _ in edits:
            if image.blob[image.offset(va)] != old:
                raise SystemExit("patch %s: byte at %#x is not %#x" % (name, va, old))
        harness = Harness(image, {va: new for va, _, new in edits})
        changed = 0
        for case, want in zip(cases[:limit], raw[:limit]):
            try:
                outcome, log, after = harness.run(case)
                changed += classify(outcome, log, after)[0] != want
            except (Halt, AssertionError, KeyError):
                changed += 1
        found[name] = changed
    return found


def static_checks(image):
    facts = []
    digest = hashlib.sha256(image.blob).hexdigest()
    if digest != SHA256:
        raise SystemExit("digest mismatch")
    facts.append(["sha256", digest])
    for start, end in sorted(BODIES.items()):
        if image.exact_fde(start) != (start, end):
            raise SystemExit("FDE mismatch at %#x: %s" % (start, image.exact_fde(start)))
    facts.append(["FDE extents checked", len(BODIES)])
    relative = image.relative()
    for slot, target in sorted(REAL_SLOTS.items()):
        if relative.get(slot) != target:
            raise SystemExit("relocation mismatch at %#x" % slot)
        facts.append(["R_X86_64_RELATIVE %#x" % slot, "%#x (run from bytes)" % target])
    for slot, (target, role) in sorted(HOOK_SLOTS.items()):
        if target is None:
            rows = [r for r in image.relocations() if r[0] == slot]
            if len(rows) != 1 or rows[0][1] != 6:
                raise SystemExit("memcmp slot is not one GLOB_DAT")
            facts.append(["R_X86_64_GLOB_DAT %#x" % slot, "symbol %d (hooked: %s)" % (rows[0][3], role)])
        else:
            if relative.get(slot) != target:
                raise SystemExit("relocation mismatch at %#x" % slot)
            facts.append(["R_X86_64_RELATIVE %#x" % slot, "%#x (hooked: %s)" % (target, role)])
    for name, value, size, state, vtable, location, constructor, closure in LAZIES:
        if relative.get(value) != constructor or relative.get(vtable + 0x20) != closure:
            raise SystemExit("lazy relocation mismatch for %s" % name)
        offset = image.offset(state)
        if int.from_bytes(image.blob[offset:offset + 4], "little") != INCOMPLETE:
            raise SystemExit("lazy state of %s is not incomplete in the file" % name)
        facts.append(["lazy %s" % name, "value %#x (%d bytes), state %#x = 3 in the file, constructor %#x, "
                      "closure %#x via vtable %#x+0x20" % (value, size, state, constructor, closure, vtable)])
    for va, raw, _ in WITNESSES:
        offset = image.offset(va)
        got = image.blob[offset:offset + len(raw) // 2].hex()
        if got != raw:
            raise SystemExit("witness mismatch at %#x: %s != %s" % (va, got, raw))
    facts.append(["witnesses", len(WITNESSES)])
    return facts


HEADER = """# indexed_amount_vectors.tsv: node #115 0x44a9430 run end to end on its bytes (see the packet
# research/work-items/RE-010-node115-vault-indexed-amount-e2e). One case per line, whitespace-separated tokens:
# name key ready | B k0 k1 n {rowkey start store(3)}* table | P m {word4}* | H k0 k1 n {rowkey store(1)}* table
# | U form n {userkey store(4)}* | F store(2) | = outcome.
# store(w) = form(R ring|T tree) n {key w words}*; table = X buckets [controls-hex {row}*buckets] (X 0: none).
# ready/after: first, second, third lazy default complete (1) or incomplete (0).
# outcome: ret value total reserve magnitude adjusted conv settle after (the four words the base loop returned)
# | map1|map2 index len conv after | bounds index len total reserve
# magnitude adjusted conv after | product conv after | zero conv after. Letters: O row offset, S signed,
# U unsigned (conversion); U unsigned sum, T signed total (settlement); '-' none.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate records.json and the Rust vectors")
    parser.add_argument("--cases", type=int, default=700)
    parser.add_argument("--patch-cases", type=int, default=250)
    args = parser.parse_args(argv)
    image = load_image()
    facts = static_checks(image)
    harness = Harness(image)
    cases = make_cases(harness, args.cases)
    harness.machine.seen.clear()
    lines, kinds, raw = run_cases(harness, cases)
    seen = set(harness.machine.seen)
    patches = patch_controls(image, cases, raw, args.patch_cases)
    if not all(patches.values()):
        raise SystemExit("byte patches without effect: %s" % patches)
    vectors = HEADER + "\n".join(lines) + "\n"
    record = {
        "target_sha256": SHA256,
        "static_facts": facts,
        "cases": len(cases),
        "outcomes": dict(sorted(kinds.items())),
        "features": features(cases, raw),
        "reached_instructions": reached(image, seen),
        "byte_patches_changed_cases": patches,
        "patch_cases": args.patch_cases,
        "vectors_sha256": hashlib.sha256(vectors.encode()).hexdigest(),
        "vectors_bytes": len(vectors.encode()),
    }
    text = json.dumps(record, indent=1, sort_keys=True) + "\n"
    if args.write:
        RECORDS.write_text(text, encoding="utf-8")
        VECTORS.write_text(vectors, encoding="utf-8")
    else:
        if RECORDS.read_text(encoding="utf-8") != text:
            raise SystemExit("records.json differs from the regenerated record")
        if VECTORS.read_text(encoding="utf-8") != vectors:
            raise SystemExit("Rust vectors differ from the regenerated vectors")
    print("ok: %d cases, outcomes %s, patches %s" % (len(cases), dict(sorted(kinds.items())), patches))


if __name__ == "__main__":
    main()
