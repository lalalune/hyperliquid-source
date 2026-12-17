#!/usr/bin/env python3
"""RE-010 #3925: #115 end-to-end vectors for the mode-4 capacity probe 0x446bdd0 (BaseLedger::capacity).

Runs 0x446bdd0 from its entry on the pinned #115 bytes in the shared offline interpreter tools/x86_115.py: the base
address lookup 0x4716be0 (SipHash-1-3 hasher 0x4717440/0x45927a0, probe 0x3ee6740), the shared lazy base default
(closure 0x44db370, constructor 0x44e9f40, through the Once hook), the mode-4 base loop 0x3beb980 called through slot
0x64e6d20 with the arguments 0x446be39 passes (every one checked at the call), its B-tree iterator 0x37c5ba0 and the
per-row callee 0x448b800, the exemption predicate 0x421a520 (slot 0x64e5ae8), the reserve lookup 0x47171f0 at owner
+0xa8 with its probe 0x3ee6af0, and the final clamp. Hooked: memcmp, the Once driver 0x5c87d50 (runs the real closure),
the overflow reporter 0x4524e40 (call site recorded), the bounds, panic and unwrap services. Controlled memory images
come from a seeded SHA-256 stream; every table is filled with hashes computed by the real hasher bytes.

The emulator classes, store builders and table probes are reused from the sibling packet
RE-010-node115-vault-indexed-amount-e2e (its verify.py is pinned by SHA-256 below). Without --write the run must
reproduce records.json and the Rust vector file byte for byte. The binary is never executed. Standard library only.

    python3 research/work-items/RE-010-node115-vault-capacity-e2e/verify.py [--write] [--cases N]
"""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SIBLING = HERE.parent / "RE-010-node115-vault-indexed-amount-e2e" / "verify.py"
SIBLING_SHA256 = "7fc96d8b0cc4eadae1b3c4742b08bf0121aec562b66d8be35d326827e84d4202"


def load_sibling():
    data = SIBLING.read_bytes()
    if hashlib.sha256(data).hexdigest() != SIBLING_SHA256:
        raise SystemExit("sibling harness %s changed: re-pin it after review" % SIBLING)
    spec = importlib.util.spec_from_file_location("re010_indexed_amount_e2e", SIBLING)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


e2e = load_sibling()
from x86_115 import (  # noqa: E402  (tools/ is on sys.path through the sibling)
    HEAP_BASE, MARK_BASE, RAX, RCX, RDI, RDX, RSI, RSP, R8, R9, SHA256, STEP_LIMIT, Halt, decode_range, load_image,
)

Stream, Stop, Heap, signed = e2e.Stream, e2e.Stop, e2e.Heap, e2e.signed
TOP, I64_MAX, EMPTY, DELETED = e2e.TOP, e2e.I64_MAX, e2e.EMPTY, e2e.DELETED

VECTORS = ROOT / "src" / "node115-vault-weight-update" / "tests" / "capacity_vectors.tsv"
RECORDS = HERE / "records.json"

CAPACITY = 0x446BDD0
CALL_LOOP, AFTER_LOOP = 0x446BE39, 0x446BE3F      # call [0x64e6d20] and the instruction after it
EXEMPT_CALL, EXEMPT_DONE = 0x446BE5D, 0x446BE63   # call [0x64e5ae8] (0x446bf04 is the same call after a report)
EXEMPT_CALL2, EXEMPT_DONE2 = 0x446BF04, 0x446BF0A
RESERVE_CALL, RESERVE_DONE = 0x446BE78, 0x446BE7D
ROW_VISIT = 0x3BEBB13                              # every entry the loop obtains, skipped or not
NEG_CHECK, OVF_CHECK = 0x448B810, 0x448B821        # js / jo into the shared product panic 0x448b928
EXEMPT, RESERVE_MAP, RESERVE_PROBE = 0x421A520, 0x47171F0, 0x3EE6AF0
BASE_DEFAULT = 0x64FDA80
OWNER_CAP, OWNER_BASE, OWNER_RESERVE, OWNER_PARAMS = 0x509, 0x60, 0xA8, 0x148

BODIES = {
    CAPACITY: 0x446BF59, e2e.MAP1: 0x4716CB6, e2e.HASHER: 0x47175AB, e2e.SIPWRITE: 0x4592977,
    e2e.PROBE1: 0x3EE687C, e2e.LOOP: 0x3BEBD62, e2e.RANGE: 0x37C5DC4, e2e.CALLEE: 0x448B967,
    EXEMPT: 0x421A67B, RESERVE_MAP: 0x47172BD, RESERVE_PROBE: 0x3EE6C1C,
    0x44DB370: 0x44DB3FA, 0x44E9F40: 0x44E9F8D,       # base lazy closure (vtable slot +0x20) and constructor
}
REAL_SLOTS = {0x64E6D20: e2e.LOOP, 0x64E95D8: e2e.CALLEE, 0x64E5AE8: EXEMPT}
HOOK_SLOTS = {
    0x64DF9F0: (0x5C87D50, "once"), 0x64E4EA8: (0x4524E40, "event"), 0x64DFB50: (None, "memcmp"),
    0x64DF620: (0x1680CBF, "bounds"), 0x64DF830: (0x1680C10, "panic"), 0x64DF520: (0x1681DA0, "panic"),
    0x64DF6A0: (0x1680C30, "unwrap"),
}
UNWRAP_ARGS = {RDI: 0x7BC44D, RSI: 0x2B, RCX: 0x6478138, R8: 0x6476588}
UNWRAP_TEXT = b"called `Result::unwrap()` on an `Err` value"
# Reporter call sites -> (location, letter). S signed total, A adjusted start (dead: only tag-0 rows reach the
# callee), R requirement sum, M magnitude sum, O row offset (dead for the same reason), D difference in 0x446bdd0.
SITES = {
    0x3BEBC68: (0x64765B8, "S"), 0x3BEBCF9: (0x64765B8, "A"), 0x3BEBC7F: (0x64765D0, "R"),
    0x3BEBCAB: (0x64765D0, "M"), 0x448B959: (0x648BA50, "O"), 0x446BEF8: (0x64765A0, "D"),
}
# Source locations behind the reporter and unwrap location words (file, line, column), checked from the image.
LOCATIONS = {
    0x6476588: ("l1/src/qtys/mod.rs", 847, 1), 0x64765A0: ("l1/src/qtys/impl_ntl.rs", 70, 1),
    0x64765B8: ("l1/src/qtys/mod.rs", 834, 1), 0x64765D0: ("l1/src/qtys/mod.rs", 833, 1),
}
MAP1_SITES, MAP3_SITES = (0x3EE6869, 0x4716CB0), (0x3EE6C09, 0x47172B7)

WITNESSES = (
    (0x446BDE2, "0fb6af09050000", "movzx ebp,byte [rdi+0x509]: cap byte"),
    (0x446BDF8, "4883c760", "add rdi,0x60: base map = owner+0x60"),
    (0x446BE01, "e8daad2a00", "call 0x4716be0"),
    (0x446BE06, "8b0dec1c0902", "mov ecx,[0x64fdaf8]: Once state of the base default"),
    (0x446BE13, "488d35661c0902", "lea rsi,[0x64fda80]: base default on a miss"),
    (0x446BE1E, "4d8d8e48010000", "lea r9,[r14+0x148]: parameter header"),
    (0x446BE25, "4c893424", "mov [rsp],r14: stack argument = owner"),
    (0x446BE29, "440fb6c5", "movzx r8d,bpl: cap"),
    (0x446BE32, "31d2", "xor edx,edx: flag 0 (skip nonzero tag dwords)"),
    (0x446BE34, "b904000000", "mov ecx,4: mode 4"),
    (0x446BE39, "ff15e1ae0702", "call [0x64e6d20] -> 0x3beb980"),
    (0x446BE3F, "488b442428", "mov rax,[rsp+0x28]: requirement word"),
    (0x446BE47, "0f88e7000000", "js 0x446bf34: requirement >= 2^63 unwraps an Err"),
    (0x446BE55, "4929c7", "sub r15,rax: total - requirement"),
    (0x446BE5D, "ff15859c0702", "call [0x64e5ae8] -> 0x421a520"),
    (0x446BE6B, "4981c6a8000000", "add r14,0xa8: reserve map"),
    (0x446BE86, "488b4048", "mov rax,[rax+0x48]: withheld word"),
    (0x446BF16, "4d85ff", "test r15,r15"),
    (0x446BF19, "4c0f4ef9", "cmovle r15,rcx: clamp at zero"),
    (0x446BF1D, "4929c7", "sub r15,rax: minus the withheld word"),
    (0x446BF20, "4c0f42f9", "cmovb r15,rcx: saturate at zero"),
    (0x3BEBB18, "833a00", "cmp dword [rdx],0: tag-dword skip under flag 0"),
    (0x448B868, "418b4c2404", "mov ecx,[r12+4]: divisor dword (mode 4 arm)"),
    (0x448B86D, "410fb6c0", "movzx eax,r8b: cap"),
    (0x448B873, "0f42c8", "cmovb ecx,eax: min(divisor, cap)"),
    (0x4717293, "486bc070", "imul rax,rax,0x70: reserve row stride"),
    (0x3EE6B84, "f30f6f643a58", "movdqu xmm4,[rdx+rdi+0x58]: reserve key"),
)

# Named byte edits of the real code (VA, original byte, edited byte); each must change at least one outcome.
PATCHES = (
    ("cap_offset_0x508", ((0x446BDE5, 0x09, 0x08),)),             # movzx ebp,[rdi+0x508]
    ("mode_1", ((0x446BE35, 0x04, 0x01),)),                       # mov ecx,1: uncapped divisor
    ("flag_1", ((0x446BE32, 0x31, 0xB2), (0x446BE33, 0xD2, 0x01))),   # mov dl,1: include every tag
    ("reserve_map_0xb0", ((0x446BE6E, 0xA8, 0xB0),)),             # add r14,0xb0
    ("withheld_0x40", ((0x446BE89, 0x48, 0x40),)),                # mov rax,[rax+0x40]
    ("cap_cmovae", ((0x448B874, 0x42, 0x43),)),                   # cmovae ecx,eax: max(divisor, cap)
    ("requirement_word_2", ((0x446BE43, 0x28, 0x30),)),           # mov rax,[rsp+0x30]: magnitude
    ("no_zero_clamp", ((0x446BF19, 0x4C, 0x0F), (0x446BF1A, 0x0F, 0x1F), (0x446BF1B, 0x4E, 0x40),
                       (0x446BF1C, 0xF9, 0x00))),                  # nop dword [rax] instead of cmovle
)

# Placement modes of a table; "full" is the probe-exhaustion observation only.
TABLE_MODES = ("plain",) * 6 + ("decoy",) * 4 + ("deep",) * 2 + ("deeper",) * 2 + ("bounds", "late")
BUCKETS_DEEP = (64, 128, 256)


# ----- harness -----

class Harness(e2e.Harness):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.strict = patches is None       # byte-patched runs record arguments without asserting them
        machine = self.machine
        machine.real = frozenset(BODIES)
        for slot, (_, role) in HOOK_SLOTS.items():
            machine.slots[MARK_BASE + slot] = getattr(self, "on_" + role)
        machine.watch = {
            CALL_LOOP: self.at_call, AFTER_LOOP: self.at_return, ROW_VISIT: self.at_row,
            NEG_CHECK: lambda: machine.sf and self.log.append(("cause", "N")),
            OVF_CHECK: lambda: machine.of and self.log.append(("cause", "V")),
            EXEMPT_CALL: self.at_exempt, EXEMPT_CALL2: self.at_exempt,
            EXEMPT_DONE: self.at_exempt_done, EXEMPT_DONE2: self.at_exempt_done,
            RESERVE_CALL: lambda: self.log.append(("reserve-call",)), RESERVE_DONE: self.at_reserve_done,
        }

    def reset(self):
        super().reset()
        statics = self.machine.memory.statics
        statics.clear()
        for slot, target in REAL_SLOTS.items():
            statics[slot] = target
        for slot in HOOK_SLOTS:
            statics[slot] = MARK_BASE + slot
        self.row = -1

    # watches
    def at_call(self):
        m = self.machine
        regs, memory = m.regs, m.memory
        rsp = regs[RSP]
        got = (regs[RDI], regs[RSI], regs[RDX], regs[RCX], regs[R8], regs[R9], memory.read(rsp, 8))
        want = (rsp + 0x20, self.expected_cell, 0, 4, self.cap, self.owner + OWNER_PARAMS, self.owner)
        if self.strict:
            self.expect(got == want, "0x446be39 arguments %s != %s" % ([hex(v) for v in got], [hex(v) for v in want]))
        self.log.append(("call", regs[RSI]))

    def at_return(self):
        m = self.machine
        self.log.append(("words",) + tuple(m.memory.read(m.regs[RSP] + 0x20 + 8 * i, 8) for i in range(4)))

    def at_row(self):
        self.row += 1

    def at_exempt(self):
        if self.strict:
            self.expect(self.machine.regs[RDI] == self.key_at, "exemption argument is the queried key")
        self.log.append(("exempt-call",))

    def at_exempt_done(self):
        self.log.append(("exempt", self.machine.regs[RAX] & 0xFF))

    def at_reserve_done(self):
        m = self.machine
        row = m.regs[RAX]
        self.log.append(("reserve", None if row == 0 else m.memory.read(row + 0x48, 8)))

    # hooks
    def on_event(self, m):
        site = m.last_va
        self.expect(site in SITES and m.regs[RDI] == 0 and m.regs[RSI] == SITES[site][0], "reporter call %#x" % site)
        letter = SITES[site][1]
        self.log.append(("event", letter, None if letter == "D" else self.row))

    def on_unwrap(self, m):
        for reg, value in UNWRAP_ARGS.items():
            self.expect(m.regs[reg] == value, "unwrap argument %d" % reg)
        raise Stop(("unwrap",))

    # fixtures
    def build(self, case):
        self.reset()
        memory = self.machine.memory
        junk = Stream(b"RE-010 capacity fixture " + case["name"].encode())
        heap = Heap(memory, junk, HEAP_BASE + 0x100)
        self.once_state = heap.alloc(8)
        heap.word(self.once_state, 0)
        owner = heap.alloc(0x600)
        key_at = heap.alloc(32)
        memory.put_bytes(key_at, case["key"])
        memory.write(owner + OWNER_CAP, 1, case["cap"])

        def put_base_cell(heap, at, row):
            heap.store(at, row["store"], e2e.BASE_TREE, e2e.BASE_RING, e2e.PUT_BASE_ROW)
            heap.word(at + 0x48, row["start"])

        def put_reserve(heap, at, row):
            heap.word(at + 0x48, row["withheld"])

        self.put_map(heap, owner + OWNER_BASE, case["base"], 0x98, 0x80, put_base_cell)
        self.put_map(heap, owner + OWNER_RESERVE, case["reserve"], 0x70, 0x58, put_reserve)
        params = case["params"]
        values = heap.alloc(96 * max(1, len(params)))
        for index, value in enumerate(params):
            heap.word(values + 96 * index + 0x20, value)
        heap.word(owner + OWNER_PARAMS + 8, values)
        heap.word(owner + OWNER_PARAMS + 0x10, len(params))
        if case["ready"]:
            self.force(heap, e2e.LAZIES[0])
        rows = case["base"]["rows"]
        hit = next((i for i, row in enumerate(rows) if row["key"] == case["key"]), None)
        entries = memory.read(owner + OWNER_BASE + 8, 8)
        self.expected_cell = BASE_DEFAULT if hit is None else entries + 0x98 * hit
        self.owner, self.key_at, self.cap = owner, key_at, case["cap"]
        self.used = max(self.used, heap.top - HEAP_BASE + 16)
        return owner, key_at

    def run(self, case, limit=None):
        owner, key_at = self.build(case)
        memory = self.machine.memory
        self.log = []
        before = bytes(memory.heap[:self.used])
        if limit is not None:
            self.machine.step_limit = limit
        try:
            outcome = ("ret", self.machine.run(CAPACITY, {RDI: owner, RSI: key_at}))
        except Stop as stop:
            outcome = stop.args[0]
        except Halt as halt:
            if not str(halt).startswith("division by zero at 0x448b8"):
                raise
            outcome = ("zero", self.machine.last_va)
        finally:
            self.machine.step_limit = STEP_LIMIT
        self.expect(bytes(memory.heap[:self.used]) == before, "0x446bdd0 leaves the heap unchanged")
        after = "1" if memory.read(e2e.LAZIES[0][3], 4) == 0 else "0"
        return outcome, list(self.log), after

    def prepare_tables(self, case):
        for name in ("base", "reserve"):
            spec = case[name]
            spec["hashes"] = {}
            for key in [row["key"] for row in spec["rows"]] + [case["key"]]:
                got = self.hash(spec["seeds"], key)
                if got != e2e.siphash13(*spec["seeds"], key):
                    raise SystemExit("hasher bytes disagree with SipHash-1-3 for %s" % key.hex())
                spec["hashes"][key] = got


# ----- cases -----

def draw_form(s, count):
    """Ring or B-tree; trees reach height 3 (at least 15 entries)."""
    if s.below(2):
        heights = [h for h in (0, 1, 2, 3) if count <= e2e.tree_capacity(h) and (h == 0 or count >= e2e.tree_min(h))]
        if not count and s.below(2):
            return ("tree", None)
        return ("tree", heights[-1] if count >= 15 and s.below(2) else s.pick(heights))
    return ("ring", s.below(3) if count else s.below(2), s.u64())


SKIP_TAGS = (1, 1, 2, 0x100, 0x10000, 0xFFFFFFFF)
DIVISORS = (1, 2, 3, 7, 10, 100, 255, 256, 1000, 10 ** 6, 0xFFFFFFFF)
FAULTS = (None,) * 16 + ("bounds", "bounds", "value", "multiplier", "zero", "requirement", "difference")


def draw_row(s, value, big, fault):
    """(tag | divisor << 32, offset, multiplier). Tag-0 rows are converted; others are skipped before any read."""
    if fault is None and s.chance(1, 4):
        # Skipped rows may hold anything: zero divisors and overflowing multipliers must not matter.
        return (s.pick(SKIP_TAGS) | s.pick((0,) + DIVISORS) << 32, e2e.draw_i64(s) & TOP, s.u64())
    divisor = 0 if fault == "zero" else s.pick(DIVISORS + (1 + s.below(0xFFFFFFFF),))
    if fault == "multiplier":
        multiplier = s.pick((I64_MAX, -I64_MAX - 1, (1 << 62) + 1, -(1 << 62) - 1))
    elif fault == "requirement":
        multiplier, divisor = -2, 1
    else:
        multiplier = e2e.draw_multiplier(s, value, big)
    return (divisor << 32, e2e.draw_i64(s) & TOP, multiplier & TOP)


def draw_base_store(s, params, big, fault):
    count = s.pick((0, 1, 1, 2, 3, 4, 5, 6, 9, 14, 15, 18, 24, 33))
    if fault is not None:
        count = max(count, 1)
    usable = len(params) - (1 if fault in ("value", "multiplier", "requirement") else 0)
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
        row_fault = fault if position == bad and fault != "difference" else None
        if row_fault == "bounds":
            low = len(params) + s.below(4) if s.below(2) else 1000 * (1 + s.below(9)) + s.below(max(len(params), 1))
            key = key - key % 10000 + low
        elif row_fault in ("value", "multiplier", "requirement"):
            key = key - key % 10000 + len(params) - 1
        index = key % 10000
        value = params[index] if index < len(params) else 0
        entries.append((key, draw_row(s, value, big, row_fault)))
    entries.sort()
    entries = [e for i, e in enumerate(entries) if i == 0 or e[0] != entries[i - 1][0]]
    return {"form": draw_form(s, len(entries)), "entries": entries}


def draw_map_rows(s, key, make_row, counts):
    count = s.pick(counts)
    keys = []
    hit = count > 0 and s.chance(4, 5)
    while len(keys) < count:
        candidate = e2e.near(s, key) if s.below(2) else s.take(20)
        if candidate != key and candidate not in keys:
            keys.append(candidate)
    if hit:
        keys[s.below(count)] = key
    return [dict(make_row(s, k == key), key=k) for k in keys]


def draw_case(s, index, special):
    pick = s.below(10)
    if pick == 0:
        key = s.pick(special)
    elif pick == 1:
        key = e2e.near(s, s.pick(special))
    else:
        key = s.take(20)
    big = s.chance(2, 5)
    fault = s.pick(FAULTS)
    params = [e2e.draw_param(s, big) for _ in range(s.pick((1, 2, 3, 5, 8)))]
    if fault == "value":
        params.append((1 << 63) + s.below(1 << 62))
    elif fault == "multiplier":
        params.append(2 + s.below(1000))
    elif fault == "requirement":
        params.append(1 << 62)
    cap = s.pick((1, 2, 3, 7, 10, 100, 255, 255, 4, 16)) if s.below(20) else 0
    if s.chance(1, 4):
        cap = 1 + s.below(255)

    def base_row(s, rich):
        start = e2e.draw_i64(s) if rich else s.below(100)
        if rich and fault == "difference":
            start = s.pick((-I64_MAX - 1, -I64_MAX, -I64_MAX + s.below(1 << 20)))
        return {"start": start, "store": draw_base_store(s, params, big, fault) if rich else
                {"form": ("ring", 0, 0), "entries": []}}

    base_rows = draw_map_rows(s, key, base_row, (0, 1, 1, 2, 2, 3, 3, 4, 5, 7, 11, 20))
    reserve_rows = draw_map_rows(s, key, lambda s, rich: {"withheld": e2e.draw_u64(s)},
                                 (0, 1, 1, 2, 2, 3, 3, 4, 5, 7, 11, 20, 40))
    case = {
        "name": "k%d" % index, "key": key, "ready": s.chance(1, 2), "cap": cap,
        "base": {"rows": base_rows, "seeds": (s.u64(), s.u64()), "spare": s.below(3), "mode": None},
        "params": params,
        "reserve": {"rows": reserve_rows, "seeds": (s.u64(), s.u64()), "spare": s.below(3), "mode": None},
        "table_stream": s.take(16),
    }
    for name in ("base", "reserve"):
        case[name]["mode"] = s.pick(TABLE_MODES)
    return case


def make_table(case, name, exhaust=False):
    """hashbrown-shaped controls and bucket rows; e2e.make_table with 128/256-bucket tables, or (exhaust) a table
    with no EMPTY byte that does not hold the query."""
    spec = case[name]
    rows = spec["rows"]
    if len(rows) < 2:
        spec["table"] = None
        return
    s = Stream(b"capacity table " + name.encode() + case["table_stream"])
    mode = spec["mode"]
    count = 4
    while count * 7 // 8 < len(rows) + 6:
        count *= 2
    if mode in ("deep", "deeper"):
        count = max(2 * count, s.pick(BUCKETS_DEEP))
    elif s.below(4) == 0:
        count = max(count, s.pick((128, 256)))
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
        full = e2e.full_controls(ctrl)
        for _, at, bucket, real in e2e.probe_lanes(count, h & mask):
            if real and full[at] in (EMPTY, DELETED):
                return bucket
        raise Halt("table full")

    def put(bucket, control, row):
        ctrl[bucket] = control
        index[bucket] = row

    if exhaust:
        for i, row in enumerate(rows):
            h = hashes[row["key"]]
            put(free_slot(h), h >> 57, i)
        for bucket in range(count):
            if ctrl[bucket] in (EMPTY, DELETED):
                put(bucket, DELETED if bucket % 3 else (tag + 1) % 128, index[bucket])
        spec["table"] = {"ctrl": ctrl, "index": index}
        return

    if mode in ("deep", "deeper"):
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
            lanes = [b for group, _, b, real in e2e.probe_lanes(count, qhash & mask)
                     if real and group and ctrl[b] == EMPTY]
            put(lanes[0] if lanes else free_slot(qhash), tag, target)
        elif mode == "deeper":
            lanes = [b for group, _, b, real in e2e.probe_lanes(count, qhash & mask)
                     if real and group == 2 and ctrl[b] in (EMPTY, DELETED)]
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

def fmt_table(table):
    if table is None:
        return "X 0"
    ctrl = e2e.full_controls(table["ctrl"])
    return " ".join(["X", str(len(table["ctrl"])), bytes(ctrl).hex()] + [str(i) for i in table["index"]])


def fmt_case(case):
    parts = [case["name"], case["key"].hex(), "1" if case["ready"] else "0", str(case["cap"])]
    base = case["base"]
    parts += ["B", str(base["seeds"][0]), str(base["seeds"][1]), str(len(base["rows"]))]
    for row in base["rows"]:
        parts += [row["key"].hex(), str(signed(row["start"] & TOP)), e2e.fmt_store(row["store"], 3)]
    parts.append(fmt_table(base["table"]))
    parts += ["P", str(len(case["params"]))] + [str(v) for v in case["params"]]
    reserve = case["reserve"]
    parts += ["V", str(reserve["seeds"][0]), str(reserve["seeds"][1]), str(len(reserve["rows"]))]
    for row in reserve["rows"]:
        parts += [row["key"].hex(), str(row["withheld"])]
    parts.append(fmt_table(reserve["table"]))
    return " ".join(parts)


def words_text(words):
    total, requirement, magnitude, adjusted = words
    return "%d %d %d %d" % (signed(total), requirement, magnitude, signed(adjusted))


def classify(outcome, log, after, row):
    """Outcome text for the vector file and its kind. Every log entry must be consumed in the expected order."""
    events, words, exempt, reserve, cause, calls = [], None, None, None, None, []
    for entry in log:
        kind = entry[0]
        if kind == "init":
            continue
        if kind == "call":
            calls.append(entry[1])
        elif kind == "words":
            words = entry[1:]
        elif kind == "event":
            events.append(entry[1] + ("" if entry[2] is None else str(entry[2])))
        elif kind == "cause":
            cause = entry[1]
        elif kind == "exempt-call":
            assert words is not None and exempt is None
        elif kind == "exempt":
            exempt = entry[1]
            assert exempt in (0, 1)
        elif kind == "reserve-call":
            assert exempt == 0
            reserve = "pending"
        elif kind == "reserve":
            reserve = "n" if entry[1] is None else str(entry[1])
        else:
            raise AssertionError(entry)
    diag = ",".join(events) or "-"
    if outcome[0] == "ret":
        assert words is not None and exempt is not None
        reserve = reserve or "-"
        return ("ret %d %s %d %s %s %s" % (outcome[1], words_text(words), exempt, reserve, diag, after), "ret")
    if outcome[0] == "unwrap":
        assert words is not None and exempt is None
        return "unwrap %s %s %s" % (words_text(words), diag, after), "requirement"
    if outcome[0] == "bounds":
        _, role, index, length, partial, site = outcome
        if role == "loop":
            assert words is None
            return ("bounds %d %d %d %s %s %s" % (row, index, length, words_text(partial), diag, after),
                    "loop-bounds")
        if site in MAP1_SITES:
            assert not calls
            return "map1 %d %d %s %s" % (index, length, diag, after), "map1-bounds"
        assert site in MAP3_SITES and reserve == "pending", hex(site)
        return "map3 %d %d %s %s %s" % (index, length, words_text(words), diag, after), "map3-bounds"
    if outcome[0] == "panic":
        _, message, site = outcome
        assert (message, site) == (0x648BE00, 0x448B92F) and cause in ("N", "V"), (hex(message), hex(site), cause)
        return "product %d %s %s %s" % (row, cause, diag, after), "product-" + cause
    assert outcome[0] == "zero" and outcome[1] in (0x448B85A, 0x448B884), outcome
    return "zero %d %s %s" % (row, diag, after), "zero-divisor"


def run_cases(harness, cases):
    lines, kinds, raw = [], {}, []
    for case in cases:
        outcome, log, after = harness.run(case)
        text, kind = classify(outcome, log, after, harness.row)
        raw.append(text)
        kinds[kind] = kinds.get(kind, 0) + 1
        lines.append(fmt_case(case) + " = " + text)
    return lines, kinds, raw


def make_cases(harness, count, special):
    stream = Stream(b"RE-010 #3925 #115 0x446bdd0 capacity end to end")
    cases = []
    for index in range(count):
        case = draw_case(stream, index, special)
        harness.reset()
        harness.scratch = HEAP_BASE + 0x80
        harness.prepare_tables(case)
        for name in ("base", "reserve"):
            make_table(case, name)
        cases.append(case)
    return cases


GROUP_LOAD = 0x3EE6779      # movdqu xmm2,[rcx+rsi]: one control group per probe step in 0x3ee6740


def exhaustion(harness, special):
    """Base tables with no EMPTY control byte and no row for the query. The Rust model panics after one pass over
    the groups; the native probe keeps cycling (its stride check at 0x3ee6810 trips only after ~2^60 groups)."""
    stream = Stream(b"RE-010 #3925 #115 probe exhaustion")
    out = []
    for rows in (3, 9, 20):
        case = draw_case(stream, 10000 + rows, special)
        case["base"]["rows"] = [dict(start=1, store={"form": ("ring", 0, 0), "entries": []}, key=stream.take(20))
                                for _ in range(rows)]
        case["base"]["mode"] = "plain"
        harness.reset()
        harness.scratch = HEAP_BASE + 0x80
        harness.prepare_tables(case)
        make_table(case, "base", exhaust=True)
        make_table(case, "reserve")
        ctrl = case["base"]["table"]["ctrl"]
        assert EMPTY not in ctrl
        groups = []
        harness.machine.watch[GROUP_LOAD] = lambda: groups.append(harness.machine.regs[RSI])
        try:
            harness.run(case, limit=20000)
            raise SystemExit("exhausted probe returned")
        except Halt as halt:
            if str(halt) != "step limit":
                raise
        finally:
            del harness.machine.watch[GROUP_LOAD]
        last = harness.machine.last_va
        if not e2e.PROBE1 <= last < BODIES[e2e.PROBE1]:
            raise SystemExit("exhaustion run stopped outside the probe: %#x" % last)
        passes = len(groups) * 16 // max(len(ctrl), 16)
        out.append({"buckets": len(ctrl), "rows": rows, "group_loads_in_20000_steps": len(groups),
                    "distinct_group_starts": len(set(groups)), "full_passes_over_the_table": passes,
                    "rust_model": "panics after %d group(s)" % max(1, len(ctrl) // 16)})
        if passes < 2:
            raise SystemExit("exhaustion run too short to show a second pass")
    return out


def features(cases, raw):
    out = {}

    def add(name):
        out[name] = out.get(name, 0) + 1

    for case, text in zip(cases, raw):
        for name in ("base", "reserve"):
            spec = case[name]
            rows = len(spec["rows"])
            add("%s rows %s" % (name, "0" if not rows else "1" if rows == 1 else "2+"))
            if spec["table"] is not None:
                add("%s table %d buckets, %s" % (name, len(spec["table"]["ctrl"]), spec["mode"]))
        hit = next((r for r in case["base"]["rows"] if r["key"] == case["key"]), None)
        if hit is not None:
            store = hit["store"]
            form = store["form"]
            add("selected base store %s%s, %s" % (form[0], " height %s" % form[1] if form[0] == "tree" else "",
                                                  "empty" if not store["entries"] else "nonempty"))
            skipped = sum(1 for _, words in store["entries"] if words[0] & 0xFFFFFFFF)
            if skipped:
                add("selected store with skipped (nonzero tag) rows")
        add("ready %d" % case["ready"])
        add("cap %s" % ("0" if case["cap"] == 0 else "255" if case["cap"] == 255 else "1-254"))
        fields = text.split()
        if fields[0] == "ret":
            add("exempt %s" % fields[6])
            add("reserve %s" % ("skipped" if fields[7] == "-" else "miss" if fields[7] == "n" else "hit"))
            if fields[8] != "-":
                add("diagnostics " + "".join(c for c in fields[8] if c.isalpha()))
    return dict(sorted(out.items()))


def reached(image, seen):
    out = {}
    for start, end in sorted(BODIES.items()):
        vas = [row.va for row in decode_range(image, start, end)]
        hit = sum(va in seen for va in vas)
        out["%#x" % start] = "%d/%d" % (hit, len(vas))
        if start in (CAPACITY, e2e.LOOP, e2e.CALLEE, RESERVE_MAP, RESERVE_PROBE, EXEMPT):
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
                changed += classify(outcome, log, after, harness.row)[0] != want
            except (Halt, AssertionError, KeyError, SystemExit):
                changed += 1
        found[name] = changed
    return found


def special_addresses(image):
    """The eight 20-byte constants 0x421a520 compares against (16-byte and 4-byte rodata operands)."""
    rows = [row for row in decode_range(image, EXEMPT, BODIES[EXEMPT]) if row.op == "pcmpeqb"]
    assert len(rows) == 16
    out = []
    for low, high in zip(rows[0::2], rows[1::2]):
        assert low.a == ("x", 1) and high.a == ("x", 0)
        tail, head = image.offset(low.b[4]), image.offset(high.b[4])
        if image.blob[tail + 4:tail + 16] != bytes(12):
            raise SystemExit("exemption constant tail is not zero-padded")
        out.append(bytes(image.blob[head:head + 16] + image.blob[tail:tail + 4]))
    return out


def static_checks(image, special):
    facts = []
    digest = hashlib.sha256(image.blob).hexdigest()
    if digest != SHA256:
        raise SystemExit("digest mismatch")
    facts.append(["sha256", digest])
    facts.append(["sibling harness sha256", SIBLING_SHA256])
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
    offset = image.offset(UNWRAP_ARGS[RDI])
    if image.blob[offset:offset + UNWRAP_ARGS[RSI]] != UNWRAP_TEXT:
        raise SystemExit("unwrap message differs")
    facts.append(["unwrap message %#x" % UNWRAP_ARGS[RDI], UNWRAP_TEXT.decode()])
    for location, (name, line, column) in sorted(LOCATIONS.items()):
        at = image.offset(location)
        words = [int.from_bytes(image.blob[at + 8 * i:at + 8 * i + 8], "little") for i in range(3)]
        text = image.blob[image.offset(relative[location]):image.offset(relative[location]) + words[1]]
        if (text.decode(), words[2] & 0xFFFFFFFF, words[2] >> 32) != (name, line, column):
            raise SystemExit("location %#x differs" % location)
        facts.append(["location %#x" % location, "%s:%d:%d" % (name, line, column)])
    for va, raw, _ in WITNESSES:
        offset = image.offset(va)
        got = image.blob[offset:offset + len(raw) // 2].hex()
        if got != raw:
            raise SystemExit("witness mismatch at %#x: %s != %s" % (va, got, raw))
    facts.append(["witnesses", len(WITNESSES)])
    facts.append(["0x421a520 constants", [key.hex() for key in special]])
    return facts


def exemption_checks(harness, special):
    """0x421a520 alone: true on each constant, false on every single-bit neighbour of each constant."""
    memory = harness.machine.memory
    trues = falses = 0
    for key in special:
        for lane in range(-1, 20):
            for bit in range(8 if lane >= 0 else 1):
                probe = bytearray(key)
                if lane >= 0:
                    probe[lane] ^= 1 << bit
                harness.reset()
                memory.put_bytes(HEAP_BASE + 0x80, bytes(probe))
                got = harness.machine.run(EXEMPT, {RDI: HEAP_BASE + 0x80}) & 0xFF
                if got != (lane < 0):
                    raise SystemExit("0x421a520 on %s returned %d" % (bytes(probe).hex(), got))
                trues += lane < 0
                falses += lane >= 0
    return {"true on constants": trues, "false on single-bit neighbours": falses}


HEADER = """# capacity_vectors.tsv: node #115 0x446bdd0 run end to end on its bytes (see the packet
# research/work-items/RE-010-node115-vault-capacity-e2e). One case per line, whitespace-separated tokens:
# name key ready cap | B k0 k1 n {rowkey start store(3)}* table | P m {word4}* | V k0 k1 n {rowkey withheld}* table
# | = outcome. store(3) = form(R ring|T tree) n {key word0 word1 word2}*; table = X buckets [controls-hex {row}*]
# (X 0: none). ready/after: the shared base default at 0x64fda80 complete (1) or incomplete (0).
# outcome: ret value total requirement magnitude adjusted exempt reserve diag after (the four words 0x3beb980
# returned; reserve '-' not looked up, 'n' miss, else the withheld word)
# | unwrap total requirement magnitude adjusted diag after (requirement >= 2^63)
# | bounds row index len total requirement magnitude adjusted diag after
# | map1 index len diag after | map3 index len total requirement magnitude adjusted diag after
# | product row N|V diag after (N negative parameter word, V multiplication overflow) | zero row diag after.
# row: zero-based visitation index in the selected store (skipped rows count). diag: '-' or comma-separated
# reports in order: S signed total, R requirement sum, M magnitude sum (each followed by its row), D difference.
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate records.json and the Rust vectors")
    parser.add_argument("--cases", type=int, default=640)
    parser.add_argument("--patch-cases", type=int, default=240)
    args = parser.parse_args(argv)
    image = load_image()
    special = special_addresses(image)
    facts = static_checks(image, special)
    harness = Harness(image)
    exemption = exemption_checks(harness, special)
    cases = make_cases(harness, args.cases, special)
    harness.machine.seen.clear()
    lines, kinds, raw = run_cases(harness, cases)
    seen = set(harness.machine.seen)
    exhausted = exhaustion(harness, special)
    patches = patch_controls(image, cases, raw, args.patch_cases)
    if not all(patches.values()):
        raise SystemExit("byte patches without effect: %s" % patches)
    vectors = HEADER + "\n".join(lines) + "\n"
    record = {
        "target_sha256": SHA256,
        "static_facts": facts,
        "exemption_predicate": exemption,
        "cases": len(cases),
        "outcomes": dict(sorted(kinds.items())),
        "features": features(cases, raw),
        "reached_instructions": reached(image, seen),
        "probe_exhaustion": exhausted,
        "byte_patches_changed_cases": patches,
        "patch_cases": args.patch_cases,
        "vectors_sha256": hashlib.sha256(vectors.encode()).hexdigest(),
        "vectors_bytes": len(vectors.encode()),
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
    print("ok: %d cases, outcomes %s, patches %s" % (len(cases), dict(sorted(kinds.items())), patches))


if __name__ == "__main__":
    main()
