#!/usr/bin/env python3
"""RE-010 #3919: the rows node #115 registration callee 0x3c3d480 writes in its register arm.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never
executed. This re-derives every claim of README.md:

* the exact FDE extent of 0x3c3d480, the targets of the twelve register-arm call sites and the raw bytes of every
  instruction a claim or a corruption control rests on;
* the table in rows.tsv: 0x3c3d480 is interpreted from its real entry with the register variant of the action;
  the +0x10 insert 0x4225b80 (with its hybrid entry 0x3cca750, ring search 0x4557ad0, ring insert 0x454d470 and
  wrap copy 0x4574800), the +0x288 ring search 0x4555050, ring insert 0x454a910, its wrap copy 0x4575f60 and the
  occupied-entry replace 0x3f1a500 run as real code; the profile validation 0x3c3a700, the +0xd0 insert 0x3cdd700,
  the B-tree conversions (0x3dcf5a0, 0x390c0c0, 0x387d5c0, 0x3933480), the B-tree vacant insert 0x3708660 and the
  jail call 0x3c35a10 are recording stubs; memcmp and memmove are served with their C contracts;
* corruption controls: each patched instruction must change the derived table.

Without --write the derived table must equal rows.tsv byte for byte; --write regenerates it.
Standard library only.

    python3 research/work-items/RE-010-node115-validator-registration-rows/verify.py [--write]
"""

import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, decode_range, load_image,
)

ROWS = HERE / "rows.tsv"

REG, REG_END = 0x3C3D480, 0x3C3F412
VALIDATE, ACTIVE_INSERT, PROFILE_INSERT = 0x3C3A700, 0x4225B80, 0x3CDD700
ACTIVE_ENTRY, ACTIVE_SEARCH, ACTIVE_RING_INSERT, ACTIVE_WRAP = 0x3CCA750, 0x4557AD0, 0x454D470, 0x4574800
RUNTIME_SEARCH, RUNTIME_RING_INSERT, RUNTIME_WRAP, REPLACE = 0x4555050, 0x454A910, 0x4575F60, 0x3F1A500
DEMOTE, DYING_NEXT, PROMOTE, TREE_DROP, TREE_INSERT = 0x3DCF5A0, 0x390C0C0, 0x387D5C0, 0x3933480, 0x3708660
ACTIVE_TREE_INSERT, JAIL, PROFILE_DROP = 0x37087B0, 0x3C35A10, 0x3D11330
REAL = frozenset({ACTIVE_INSERT, ACTIVE_ENTRY, ACTIVE_SEARCH, ACTIVE_RING_INSERT, ACTIVE_WRAP,
                  RUNTIME_SEARCH, RUNTIME_RING_INSERT, RUNTIME_WRAP, REPLACE})
WATCH = {ACTIVE_INSERT: "active_insert", RUNTIME_SEARCH: "runtime_search",
         RUNTIME_RING_INSERT: "runtime_ring_insert", REPLACE: "replace", RUNTIME_WRAP: "wrap_copy"}

# Register-arm call sites of 0x3c3d480 (VA -> direct target).
SITES = {
    0x3C3D85F: VALIDATE, 0x3C3D911: ACTIVE_INSERT, 0x3C3D96F: PROFILE_INSERT, 0x3C3EC90: DEMOTE,
    0x3C3ED26: DYING_NEXT, 0x3C3ED7F: RUNTIME_SEARCH, 0x3C3EDDF: PROMOTE, 0x3C3EDF7: TREE_DROP,
    0x3C3EE59: RUNTIME_RING_INSERT, 0x3C3EF96: REPLACE, 0x3C3EFEF: TREE_INSERT, 0x3C3F046: JAIL,
}
WITNESS = {
    0x3C3D5D3: "4881bee8000000e7030000",    # cmpq $0x3e7, 0xe8(%rsi)       +0xd0 length bound (0x96 above it)
    0x3C3D83F: "410fb64660",                # movzbl 0x60(%r14), %eax       action clone +0x60
    0x3C3D844: "88442420",                  # mov %al, 0x20(%rsp)           ... kept for the jail gate
    0x3C3D9AA: "8b4508",                    # mov 0x8(%rbp), %eax           now (rbp = rcx at entry), bytes 8..12
    0x3C3D9B4: "488b4500",                  # mov 0x0(%rbp), %rax           now, bytes 0..8
    0x3C3D9C0: "48c78424dc0100001a40f600",  # movq $0xf6401a, 0x1dc(%rsp)   value +0x0c
    0x3C3D9CC: "c78424e401000000000000",    # movl $0x0, 0x1e4(%rsp)        value +0x14
    0x3C3D9D7: "c68424e801000000",          # movb $0x0, 0x1e8(%rsp)        value +0x18, the runtime flag
    0x3C3D9DF: "4d8bac2488020000",          # mov 0x288(%r12), %r13         container word 0 (niche = tree)
    0x3C3D9E7: "498b8424a0020000",          # mov 0x2a0(%r12), %rax         container length
    0x3C3D9F5: "4883f820",                  # cmp $0x20, %rax               demotion bound
    0x3C3DA1C: "49c784249002000000000000",  # movq $0x0, 0x290(%r12)        tree taken: root
    0x3C3DA28: "49c78424a002000000000000",  # movq $0x0, 0x2a0(%r12)        tree taken: length
    0x3C3ED3B: "4c89a888020000",            # mov %r13, 0x288(%rax)         ring stored: capacity
    0x3C3ED42: "4c89a090020000",            # mov %r12, 0x290(%rax)         ... buffer
    0x3C3ED4C: "48c7809802000000000000",    # movq $0x0, 0x298(%rax)        ... head
    0x3C3ED57: "488998a0020000",            # mov %rbx, 0x2a0(%rax)         ... length
    0x3C3ED8C: "4983bc24a00200003f",        # cmpq $0x3f, 0x2a0(%r12)       promotion bound (missing key only)
    0x3C3EDAC: "49c784248802000000000000",  # movq $0x0, 0x288(%r12)        ring taken: empty ring {0, 4, 0, 0}
    0x3C3EDB8: "49c784249002000004000000",  # movq $0x4, 0x290(%r12)
    0x3C3EE29: "f30f6f8424d0010000",        # movdqu 0x1d0(%rsp), %xmm0     value bytes 0..16
    0x3C3EE32: "0f108c24dc010000",          # movups 0x1dc(%rsp), %xmm1     value bytes 12..28
    0x3C3EE3A: "f30f7f8424f4000000",        # movdqu %xmm0, 0xf4(%rsp)      row +0x14 (after the 20-byte key)
    0x3C3EE43: "0f118c2400010000",          # movups %xmm1, 0x100(%rsp)     row +0x20
    0x3C3F01E: "807c242000",                # cmpb $0x0, 0x20(%rsp)         jail gate
    0x3C3F023: "0f8557f7ffff",              # jne 0x3c3e780                 nonzero skips 0x3c35a10
    0x3C3E788: "6641c70424a201",            # movw $0x1a2, (%r12)           success tag
}
CONTROLS = (
    ("runtime_flag_1", 0x3C3D9DE, 0x01),               # movb $0x0 -> $0x1 (imm8, last byte of 0x3c3d9d7)
    ("clock_low_byte", 0x3C3D9C8, 0x1B),              # 0xf6401a -> 0xf6401b
    ("demotion_bound_0x21", 0x3C3D9F8, 0x21),         # cmp $0x20 -> $0x21
    ("promotion_bound_0x40", 0x3C3ED94, 0x40),        # cmpq $0x3f -> $0x40
    ("jail_gate_inverted", 0x3C3F024, 0x84),          # jne -> je
    ("count_bound_0x3e6", 0x3C3D5DA, 0xE6),           # cmpq $0x3e7 -> $0x3e6
)

MEMCMP_SLOT, MEMMOVE_SLOT, DEALLOC_SLOT, ONCE = 0x64DFB50, 0x64DF568, 0x64DF4A0, 0x64F01D8
MEMCMP_STUB, MEMMOVE_STUB = 0x7700000100, 0x7700000200       # synthetic addresses for the two imports
RELATIVE_SLOTS = (DEALLOC_SLOT, 0x64EAD60, 0x64EAE40, 0x64DF6B8, 0x64DF770, 0x64DF9F0)

STATE = HEAP_BASE + 0x1000
OUT = HEAP_BASE + 0x3000
TIME_AT = HEAP_BASE + 0x3100
USER_AT = HEAP_BASE + 0x3200
CLONE = HEAP_BASE + 0x3300
ACTIVE_BUF = HEAP_BASE + 0x10000
RUNTIME_BUF = HEAP_BASE + 0x20000
NODES = HEAP_BASE + 0x40000
STAGED = HEAP_BASE + 0x80000      # buffers the conversion stubs hand back
SCRATCH = HEAP_BASE + 0x90000
RECORD = 0x70
NICHE = 0x8000000000000000

USER = bytes(range(0x31, 0x45))
SIGNER = bytes([0x99]) * 20
TIME = (0x4D2C).to_bytes(4, "little") + (0x5265).to_bytes(4, "little") + (0x1DCD6500).to_bytes(4, "little")
OLD_VALUE = b"".join(v.to_bytes(4, "little") for v in (0x11, 0x22, 0x33, 0x44, 0x55, 0x66)) + b"\x01\x00\x00\x00"
CHAIN = 3


def key(index, high):
    """Other validators' keys: below USER (first byte 0x01) or above it (first byte 0x90)."""
    return bytes([0x90 if high else 0x01, index]) + bytes(18)


def others(count, split=None):
    """`count` sorted keys other than USER, half below and half above it unless `split` says how many below."""
    below = count // 2 if split is None else split
    return [key(i, False) for i in range(below)] + [key(i, True) for i in range(count - below)]


def value_for(k):
    return bytes((k[0] + k[1] + i) & 0xFF for i in range(24)) + b"\x00\x00\x00\x00"


# Scenario fields: active (+0x10 ring keys), runtime shape, skip (clone +0x60), count ([state+0xe8]), profile tag.
BASE = dict(active="empty", runtime=("ring", 4, 0, 0, False), skip=0, count=5, profile=0x1A2)
SCENARIOS = (
    ("ring_empty", {}),
    ("ring_empty_skip_jail", dict(skip=1)),
    ("ring_between", dict(runtime=("ring", 4, 0, 2, False))),
    ("ring_wrapped", dict(runtime=("ring", 4, 3, 2, False))),
    ("ring_hit_flag_set", dict(runtime=("ring", 4, 0, 2, True))),
    ("ring_hit_wrapped", dict(runtime=("ring", 4, 3, 3, True))),
    ("ring_63_insert", dict(runtime=("ring", 0x48, 0, 0x3F, False))),
    ("ring_64_promote", dict(runtime=("ring", 0x40, 0, 0x40, False))),
    ("ring_64_hit_no_promote", dict(runtime=("ring", 0x40, 0, 0x40, True))),
    ("tree_3_demote_insert", dict(runtime=("tree", 0, 0, 3, False))),
    ("tree_5_demote_hit", dict(runtime=("tree", 0, 0, 5, True))),
    ("tree_31_demote_hit", dict(runtime=("tree", 0, 0, 0x1F, True))),
    ("tree_32_insert", dict(runtime=("tree", 0, 0, 0x20, False))),
    ("tree_32_hit", dict(runtime=("tree", 0, 0, 0x20, True))),
    ("tree_empty_root", dict(runtime=("tree", 0, 0, 0, False))),
    ("active_with_others", dict(active="others")),
    ("active_occupied_0x97", dict(active="user")),
    ("profile_error_0x135", dict(profile=0x135)),
    ("count_999_passes", dict(count=999)),
    ("count_1000_0x96", dict(count=1000)),
)
COLUMNS = ("scenario", "active", "runtime", "skip", "count", "profile", "out_tag", "out_record", "calls",
           "active_after", "runtime_after", "other_state")


class Failure(Exception):
    pass


class Tracing(Machine):
    """Records the entry of watched real functions in execution order."""

    def step(self, row):
        name = WATCH.get(row.va)
        if name is not None:
            self.trace.append(name)
        return super().step(row)


def triple(data):
    return ",".join("%x" % int.from_bytes(data[i:i + 4], "little") for i in range(0, 12, 4))


def show_value(data):
    """28-byte runtime value: now | second time | flag (the three padding bytes are not shown)."""
    return "%s|%s|%d" % (triple(data[0:12]), triple(data[12:24]), data[24])


def error_record(tag):
    body = ((tag * 7 + index) & 0xFF for index in range(2, RECORD))
    return tag.to_bytes(2, "little") + bytes(0x5A if byte == 0xA5 else byte for byte in body)


def profile_bytes():
    """0x58-byte validated profile: both string capacities 0 (no deallocation), signer at +0x3c."""
    data = bytearray(bytes((0x40 + i) & 0xFF for i in range(0x58)))
    for at in (0x00, 0x18):
        data[at:at + 8] = bytes(8)
    data[0x3C:0x50] = SIGNER
    return bytes(data)


PROFILE = profile_bytes()


def build_tree(mem, rows):
    """A B-tree image of the +0x288 map: keys at node +8 (stride 20), values at +0xe4 (stride 28), u16 length at
    +0x21a, edges at +0x220 (layout read from 0x3c3eece..0x3c3ef53 and 0x3f1a508..0x3f1a51a). Height 0 for up to
    11 rows, otherwise height 1 with leaves of ten keys separated by single root keys."""
    def node(address, items, edges=()):
        mem.put_bytes(address, bytes(0x280))
        for index, (k, v) in enumerate(items):
            mem.put_bytes(address + 8 + 20 * index, k)
            mem.put_bytes(address + 0xE4 + 28 * index, v[:28])
        mem.write(address + 0x21A, 2, len(items))
        for index, edge in enumerate(edges):
            mem.write(address + 0x220 + 8 * index, 8, edge)
    if len(rows) <= 11:
        node(NODES, rows)
        return NODES, 0, {k: (NODES, i) for i, (k, _) in enumerate(rows)}
    leaves, separators, at = [], [], 0
    while at < len(rows):
        leaves.append(rows[at:at + 10])
        at += 10
        if at < len(rows) and len(rows) - at > 1:
            separators.append(rows[at])
            at += 1
    place = {}
    addresses = [NODES + 0x300 * (1 + index) for index in range(len(leaves))]
    for address, leaf in zip(addresses, leaves):
        node(address, leaf)
        place.update({k: (address, i) for i, (k, _) in enumerate(leaf)})
    node(NODES, separators, addresses)
    place.update({k: (NODES, i) for i, (k, _) in enumerate(separators)})
    if len(separators) + 1 != len(leaves) or sum(map(len, leaves)) + len(separators) != len(rows):
        raise Failure("tree builder")
    return NODES, 1, place


def ring_rows(mem, header_at, stride):
    cap, ptr, head, length = (mem.read(header_at + 8 * i, 8) for i in range(4))
    return [mem.bytes_at(ptr + ((head + i) % cap) * stride, stride) for i in range(length)]


def run_case(image, case, patches=None):
    m = Tracing(image, patches)
    events = []
    m.trace = events                                 # real-function entries and stub calls share one sequence
    m.memory.reset()
    mem = m.memory
    relative = image.relative()
    m.memory.statics.update({slot: relative[slot] for slot in RELATIVE_SLOTS})
    m.memory.statics.update({MEMCMP_SLOT: MEMCMP_STUB, MEMMOVE_SLOT: MEMMOVE_STUB, ONCE: 0})
    m.real = REAL
    staged = {}

    mem.put_bytes(STATE, bytes(0x300))
    mem.put_bytes(TIME_AT, TIME)
    mem.put_bytes(USER_AT, USER)
    mem.put_bytes(CLONE, bytes(0x68))
    mem.write(CLONE, 8, 0x20)                        # nonnegative word 0: register variant
    mem.put_bytes(CLONE + 0x60, bytes([case["skip"]]))
    mem.write(STATE + 0xE8, 8, case["count"])

    active_keys = {"empty": [], "others": others(2), "user": sorted(others(2) + [USER])}[case["active"]]
    mem.write(STATE + 0x10, 8, 8)
    mem.write(STATE + 0x18, 8, ACTIVE_BUF)
    mem.write(STATE + 0x20, 8, 0)
    mem.write(STATE + 0x28, 8, len(active_keys))
    for index, k in enumerate(active_keys):
        mem.put_bytes(ACTIVE_BUF + 0x28 * index, k + bytes(4) + bytes([index + 1]) * 16)

    shape, cap, head, count, hit = case["runtime"]
    keys = others(count - 1 if hit else count) + ([USER] if hit else [])
    keys.sort()
    rows = [(k, OLD_VALUE if k == USER else value_for(k)) for k in keys]
    place = {}
    tree_root = 0
    if shape == "ring":
        mem.write(STATE + 0x288, 8, cap)
        mem.write(STATE + 0x290, 8, RUNTIME_BUF)
        mem.write(STATE + 0x298, 8, head)
        mem.write(STATE + 0x2A0, 8, len(rows))
        for index, (k, v) in enumerate(rows):
            mem.put_bytes(RUNTIME_BUF + 0x30 * ((head + index) % cap), k + v)
    else:
        mem.write(STATE + 0x288, 8, NICHE)
        if rows:
            root, height, place = build_tree(mem, rows)
        else:
            root, height = 0, 0
        tree_root = root
        mem.write(STATE + 0x290, 8, root)
        mem.write(STATE + 0x298, 8, height)
        mem.write(STATE + 0x2A0, 8, len(rows))
    before_state = mem.bytes_at(STATE, 0x300)
    before_rows = [k + v for k, v in rows]
    before_active = ring_rows(mem, STATE + 0x10, 0x28)

    def validate(mm):
        ok = (mm.regs[RSI] == STATE and mm.regs[RDX] & 0xFF == CHAIN and mem.bytes_at(mm.regs[RCX], 20) == USER
              and mm.regs[R8] == CLONE and mm.regs[R9] == 0)
        events.append("validate" if ok else "validate!args")
        if case["profile"] == 0x1A2:
            mem.write(mm.regs[RDI], 2, 0x1A2)
            mem.put_bytes(mm.regs[RDI] + 8, PROFILE)
        else:
            mem.put_bytes(mm.regs[RDI], error_record(case["profile"]))
        mm.regs[RAX] = mm.regs[RDI]

    def profile_insert(mm):
        ok = (mm.regs[RSI] == STATE + 0xD0 and mem.bytes_at(mm.regs[RDX], 20) == USER
              and mem.bytes_at(mm.regs[RCX], 0x58) == PROFILE)
        events.append("profile_insert" if ok else "profile_insert!args")
        mem.write(mm.regs[RDI], 8, NICHE)            # no previous profile
        mm.regs[RAX] = mm.regs[RDI]

    def demote(mm):
        words = [mem.read(mm.regs[RSI] + 8 * i, 8) for i in range(9)]
        root = "-" if words[0] == 0 else "root" if (words[2], words[6]) == (tree_root, tree_root) else "root!"
        height = "-" if words[0] == 0 else "h=%d" % words[3] if words[3] == words[7] else "h!"
        taken = mem.read(STATE + 0x290, 8) == 0 and mem.read(STATE + 0x2A0, 8) == 0
        events.append("demote:front=%d:back=%d:%s:%s:len=%d:%s" % (
            words[0], words[4], root, height, words[8], "taken" if taken else "kept"))
        # Hand back the rows in key order in a buffer the stub owns, with room for one more row.
        buffer = STAGED
        for index, (k, v) in enumerate(rows):
            mem.put_bytes(buffer + 0x30 * index, k + v)
        mem.write(mm.regs[RDI], 8, len(rows) + 1)
        mem.write(mm.regs[RDI] + 8, 8, buffer)
        mem.write(mm.regs[RDI] + 16, 8, len(rows))
        mm.regs[RAX] = mm.regs[RDI]

    def dying_next(mm):
        length = mem.read(mm.regs[RSI] + 0x40, 8)
        events.append("dying_next:len=%d" % length)
        mem.write(mm.regs[RDI], 8, 0)

    def promote(mm):
        header = [mem.read(mm.regs[RSI] + 8 * i, 8) for i in range(4)]
        empty = [mem.read(STATE + 0x288 + 8 * i, 8) for i in range(4)] == [0, 4, 0, 0]
        events.append("promote:len=%d:%s" % (header[3], "emptied" if empty else "kept"))
        staged_rows = sorted(rows)
        root, height, tree_place = build_tree(mem, staged_rows)
        staged["place"] = tree_place
        mem.write(mm.regs[RDI], 8, root)
        mem.write(mm.regs[RDI] + 8, 8, height)
        mem.write(mm.regs[RDI] + 16, 8, len(staged_rows))
        mm.regs[RAX] = mm.regs[RDI]

    def tree_drop(mm):
        events.append("tree_drop")

    def tree_insert(mm):
        entry = mm.regs[RSI]
        k = mem.bytes_at(entry + 0x20, 20)
        value = mem.bytes_at(mm.regs[RDX], 28)
        map_ok = mem.read(entry, 8) == STATE + 0x290
        staged["tree_value"] = value
        events.append("tree_insert:%s:%s:idx=%d:%s" % ("user" if k == USER else "other", "map" if map_ok else "map!",
                                                      mem.read(entry + 0x18, 8), show_value(value)))
        mem.write(mm.regs[RDI], 8, SCRATCH)
        mm.regs[RAX] = mm.regs[RDI]

    def active_tree_insert(mm):
        events.append("active_tree_insert")
        mem.write(mm.regs[RDI], 8, SCRATCH)

    def jail(mm):
        ok = (mm.regs[RDI] == STATE and mm.regs[RSI] & 0xFFFFFFFF == CHAIN
              and mem.bytes_at(mm.regs[RDX], 20) == SIGNER and mem.read(mm.regs[RCX], 4) == 0)
        events.append("jail" if ok else "jail!args")

    def profile_drop(mm):
        events.append("profile_drop")

    def dealloc(mm):
        events.append("dealloc:%#x" % mm.regs[RSI])

    def memcmp(mm):
        count = mm.regs[RDX]
        left, right = mem.bytes_at(mm.regs[RDI], count), mem.bytes_at(mm.regs[RSI], count)
        mm.regs[RAX] = 0 if left == right else 1 if left > right else 0xFFFFFFFF

    def memmove(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        events.append("memmove:%#x" % mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    m.calls = {VALIDATE: validate, PROFILE_INSERT: profile_insert, DEMOTE: demote, DYING_NEXT: dying_next,
               PROMOTE: promote, TREE_DROP: tree_drop, TREE_INSERT: tree_insert, ACTIVE_TREE_INSERT: active_tree_insert,
               JAIL: jail, PROFILE_DROP: profile_drop}
    m.slots = {relative[DEALLOC_SLOT]: dealloc, MEMCMP_STUB: memcmp, MEMMOVE_STUB: memmove}
    mem.put_bytes(OUT, bytes([0xA5]) * RECORD)
    result = m.run(REG, {RDI: OUT, RSI: STATE, RDX: CHAIN, RCX: TIME_AT, R8: USER_AT, R9: CLONE})
    if result != OUT:
        raise Failure("%s: returned %#x" % (case["scenario"], result))

    out = mem.bytes_at(OUT, RECORD)
    out_record = "-"
    if case["profile"] != 0x1A2 and out == error_record(case["profile"]):
        out_record = "validate"

    after_state = mem.bytes_at(STATE, 0x300)
    changed = sorted({offset for offset in range(0x300) if before_state[offset] != after_state[offset]})
    outside = [o for o in changed if not (0x10 <= o < 0x30 or 0x288 <= o < 0x2A8)]
    other_state = "unchanged" if not outside else "changed@" + ",".join("%#x" % o for o in outside)

    active = ring_rows(mem, STATE + 0x10, 0x28)
    if after_state[0x10:0x30] == before_state[0x10:0x30] and active == before_active:
        active_after = "unchanged"
    else:
        hits = [i for i, row in enumerate(active) if row[:20] == USER]
        rest = [row for row in active if row[:20] != USER]
        user = "user@%d=(%#x,%#x)" % (hits[0], int.from_bytes(active[hits[0]][0x18:0x20], "little"),
                                      int.from_bytes(active[hits[0]][0x20:0x28], "little")) if hits else "user absent"
        active_after = "ring len=%d %s others %s" % (
            len(active), user, "kept" if rest == [r for r in before_active if r[:20] != USER] else "changed")

    header = [mem.read(STATE + 0x288 + 8 * i, 8) for i in range(4)]
    if header[0] == NICHE:
        tree_value = staged.get("tree_value")
        node_value = None
        lookup = staged.get("place", place)
        if USER in lookup:
            address, index = lookup[USER]
            node_value = mem.bytes_at(address + 0xE4 + 28 * index, 28)
        if tree_value is not None:
            user = "inserted:" + show_value(tree_value)
        elif node_value is not None:
            user = "node:" + show_value(node_value)
        else:
            user = "absent"
        runtime_after = "tree len=%d user %s" % (header[3], user)
    else:
        rows_after = ring_rows(mem, STATE + 0x288, 0x30)
        hits = [i for i, row in enumerate(rows_after) if row[:20] == USER]
        rest = [row for row in rows_after if row[:20] != USER]
        sorted_ok = [row[:20] for row in rows_after] == sorted(row[:20] for row in rows_after)
        kept = rest == [row for row in before_rows if row[:20] != USER]
        user = "user@%d=%s" % (hits[0], show_value(rows_after[hits[0]][20:48])) if hits else "user absent"
        runtime_after = "ring cap=%d head=%d len=%d %s others %s%s" % (
            header[0], header[2], header[3], user, "kept" if kept else "changed", "" if sorted_ok else " unsorted")
    calls = ";".join(events) or "-"
    return {
        "out_tag": "%#x" % int.from_bytes(out[:2], "little"),
        "out_record": out_record,
        "calls": calls,
        "active_after": active_after,
        "runtime_after": runtime_after,
        "other_state": other_state,
    }


def derive(image, patches=None):
    rows = []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides, scenario=name)
        try:
            observed = run_case(image, case, patches)
        except Halt as error:
            observed = {"out_tag": "halt", "out_record": "-", "calls": str(error).replace("\t", " "),
                        "active_after": "-", "runtime_after": "-", "other_state": "-"}
        rows.append(dict(case, **observed))
    return rows


def render(rows):
    lines = ["\t".join(COLUMNS)]
    for row in rows:
        values = []
        for column in COLUMNS:
            value = row[column]
            if column == "runtime":
                shape, cap, head, count, hit = value
                value = "%s:cap=%d:head=%d:len=%d:%s" % (shape, cap, head, count, "hit" if hit else "miss")
            elif column == "profile":
                value = "%#x" % value
            values.append(str(value))
        lines.append("\t".join(values))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(REG) != (REG, REG_END):
        raise Failure("FDE %#x does not end at %#x" % (REG, REG_END))
    rows = {row.va: row for row in decode_range(image, REG, REG_END)}
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    for va, target in SITES.items():
        if rows[va].op != "call" or rows[va].target != target:
            raise Failure("call site %#x does not reach %#x" % (va, target))
    for start in sorted(REAL | {VALIDATE, PROFILE_INSERT, DEMOTE, PROMOTE, TREE_INSERT, JAIL}):
        image.exact_fde(start)
    return len(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    count = check_static(image)
    rows = derive(image)
    text = render(rows)
    halted = [row["scenario"] for row in rows if row["out_tag"] == "halt"]
    if halted:
        raise Failure("baseline scenario halted: %s" % halted)
    if args.write:
        ROWS.write_text(text, encoding="utf-8")
    elif ROWS.read_text(encoding="utf-8") != text:
        raise Failure("rows.tsv differs from the derived table")
    for name, va, value in CONTROLS:
        mutated = render(derive(image, {va: value}))
        if mutated == text:
            raise Failure("control %s at %#x left the table unchanged" % (name, va))
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        print("control %-22s %#x -> %#04x: %d rows changed" % (name, va, value, changed))
    print("target %s" % SHA256)
    print("registration %#x..%#x %d instructions" % (REG, REG_END, count))
    print("scenarios %d, controls detected %d/%d" % (len(rows), len(CONTROLS), len(CONTROLS)))
    print("rows.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
