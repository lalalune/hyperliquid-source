"""Bind the hl-node reader of Locus child 1 (cls) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table verifier
and the ftr packet (whose Sink, map and branch helpers the reader shares),
reads every descriptor of the read cls fields (size, visit, create) through
relocations, recovers the 19-child field loop of 0x4504270 and the lanes of
the group visitors from their stack stores, executes the outer and universe
vector visitors, the margin-mode visitor, the leaf writers and the four
ring-or-tree map visitors with tools/x86_115.py, binds the Rust constants and
call sequence to those facts and applies mutation controls. With --cargo it
also runs the hl-node tests. Nothing is executed natively.
"""

import argparse
import csv
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
FTR_PACKET = ITEMS / "RE-009-i11359-compact-locus-ftr"
_spec = importlib.util.spec_from_file_location("ftr_verify", FTR_PACKET / "verify.py")
ftr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ftr)
X, blp, text, rip, interpret, patched = ftr.X, ftr.blp, ftr.text, ftr.rip, ftr.interpret, ftr.patched
read_va, relative_relocations, Image = ftr.read_va, ftr.relative_relocations, ftr.Image
H = ftr.H

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_cls.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)
SHARED = ("RE-009-i11359-compact-locus-ftr",)

CLS, OUTER, LOOP_VA = 0x43CFEB0, 0x3D67690, 0x4504270
QWORD, F64, BYTE, LEAF = ftr.QWORD, ftr.F64, ftr.BYTE, ftr.LEAF
U32, BYTE_B, BYTE_C, DATE, CLOCK = 0x141B470, 0x141B700, 0x1419620, ftr.DATE, ftr.CLOCK
MODE = 0x3D1DC20
UNREAD = {0x44FD0F0: "user_states", 0x3918770: "oracle", 0x450F8A0: "halted_assets", 0x44E7700: "moh"}

# descriptor: (size, visit, create)
DESCRIPTORS = {
    0x64793A8: (0x18, CLS, 0x43CFE60),           # cls (captures row 0.1)
    0x647A010: (0x510, LOOP_VA, 0x43D1030),      # Clearinghouse row
    0x6479F20: (8, QWORD, LEAF),                 # vector lengths
    0x648DEE8: (0x60, 0x3D1C950, 0x3D1C8F0),     # [0] meta
    0x6478288: (0x18, 0x3D6AF40, 0x3D66DE0),     # universe vector
    0x647A588: (0x20, 0x44F5DC0, 0x44E9E30),     # asset
    0x648DC18: (1, BYTE_C, 0x14193F0),
    0x648DC40: (0x18, 0x4303B90, 0x4303B80),
    0x648D628: (4, 0x43D0CB0, 0x43D0CA0),
    0x648DC68: (1, MODE, 0x3BCC9C0),
    0x6473FD0: (8, 0x457D480, 0x457D470),        # pdi
    0x64782B0: (0x20, 0x3C69F80, 0x3B83660),     # margin tables
    0x6477F70: (4, 0x43D0CB0, 0x43D0CA0),
    0x6477F98: (0x40, 0x392B600, 0x392B5A0),
    0x646F290: (0x18, ftr.STRING, 0x141B600),
    0x646F2B8: (0x20, 0x3C62770, 0x3C4D910),     # tiers
    0x646A948: (8, 0x4302E70, 0x4302E60),
    0x64779F8: (8, 0x46F5490, 0x46F5440),
    0x6477A98: (0x20, 0x391B9B0, 0x391B950),
    0x646F210: (1, 0x44FE280, 0x44E7EC0),
    0x646F1E8: (8, 0x46F5490, 0x46F5440),
    0x646F238: (0x10, 0x45140F0, 0x45127D0),
    0x648EB70: (8, 0x46F5490, 0x46F5440),
    0x6474020: (8, 0x4302E70, 0x4302E60),        # collateral token
    0x6477DE0: (0x18, 0x4303B90, 0x4303B80),     # collateral token name
    0x648CDE0: (8, 0x47126A0, 0x46F53F0),        # [3]
    0x648CD90: (8, 0x46F5490, 0x46F5440),        # [4] [6] [18]
    0x648CB10: (8, 0x46F5490, 0x46F53F0),        # [7]
    0x64884F8: (1, BYTE, 0x14193F0),             # [5]
    0x648DF60: (0x20, 0x3C650B0, 0x3B83660),     # [8]
    0x6476F30: (4, 0x150D550, 0x150D540),
    0x6477CA0: (0x10, 0x37BA370, 0x35C3150),
    0x6468F98: (8, 0x459CA80, 0x459C7F0),
    0x646A3F8: (8, 0x4303720, 0x4303710),
    0x648DF88: (0x20, 0x3C60970, 0x3C4D910),     # [10] [15] [16]
    0x6474048: (8, 0x3916050, 0x3916040),
    0x64742B8: (8, F64, LEAF),
    0x6473FF8: (8, QWORD, LEAF),
    0x648DFB0: (1, 0x44FE280, 0x44E7EC0),        # [11]
    0x648C850: (12, CLOCK, 0x3D5E820),           # [12] [13]
    0x648DFD8: (8, 0x46F3230, 0x46F3220),        # [14]
    0x648DF10: (0xE8, 0x44FD0F0, 0x44E7500),     # [1] unread
    0x648DF38: (0x1B0, 0x3918770, 0x39186F0),    # [2] unread
    0x648CC78: (0x18, 0x450F8A0, 0x45070A0),     # [9] unread
    0x648E000: (0x130, 0x44E7700, 0x44E7680),    # [17] unread
}
THUNKS = {0x457D480: 0x64DF538, 0x4302E70: 0x64DF538, 0x3916050: 0x64DF538, 0x459CA80: 0x64DF530,
          0x4303720: 0x64DF530, 0x43D0CB0: 0x64DF5B0, 0x44FE280: 0x64DF5C0, 0x46F3230: 0x64DF4D0,
          0x150D550: 0x64DF5F8, CLS: None}
SLOTS = {0x64DF538: QWORD, 0x64DF530: QWORD, 0x64DF5B0: U32, 0x64DF5C0: BYTE_B, 0x64DF4D0: F64,
         0x64DF5F8: DATE, 0x64DF560: LEAF}
CREATES = {0x43CFE60: 2, 0x43D1030: 0x13, 0x3D1C8F0: 5, 0x3D66DE0: 2, 0x44E9E30: 4, 0x3BCC9C0: 1,
           0x3B83660: 3, 0x392B5A0: 3, 0x3C4D910: 3, 0x391B950: 3, 0x45127D0: 2, 0x46F5440: 2,
           0x46F53F0: 2, 0x35C3150: 2}
# Field loop 0x4504270: (field, descriptor) at [rsp+0x38+0x10*i], 19 children.
LOOP = [(0x0, 0x648DEE8), (0x60, 0x648DF10), (0x148, 0x648DF38), (0x4A8, 0x648CDE0), (0x4B0, 0x648CD90),
        (0x508, 0x64884F8), (0x4B8, 0x648CD90), (0x4C0, 0x648CB10), (0x2F8, 0x648DF60), (0x4C8, 0x648CC78),
        (0x318, 0x648DF88), (0x509, 0x648DFB0), (0x4F0, 0x648C850), (0x4FC, 0x648C850), (0x4E0, 0x648DFD8),
        (0x338, 0x648DF88), (0x358, 0x648DF88), (0x378, 0x648E000), (0x4E8, 0x648CD90)]
LOOP_SITES = {0x4504482: "cmp qword ptr [rsi + 0x10], 0x13", 0x45046EA: "call qword ptr [rbx + 0x18]",
              0x4504702: "cmp qword ptr [r14], r12", 0x450470F: "call qword ptr [rbx + 0x20]",
              0x4504735: "cmp rcx, 0x1c8", 0x4504747: "add rcx, 0x18"}
F = ftr.F
GROUPS = {
    0x3D1C950: (0x41AD070, F((0, 0x6478288), (0x50, 0x6473FD0), (0x30, 0x64782B0), (0x58, 0x6474020),
                             (0x18, 0x6477DE0))),
    0x44F5DC0: (0x41AD9A0, F((0x1D, 0x648DC18), (0, 0x648DC40), (0x18, 0x648D628), (0x1C, 0x648DC68))),
    0x392B600: (0x41ADC70, F((0, 0x646F290), (0x18, 0x646F2B8), (0x38, 0x646A948))),
    0x391B9B0: (0x41ADC70, F((0x18, 0x646F210), (0x10, 0x646F1E8), (0, 0x646F238))),
    0x37BA370: (0x41AE280, F((0, 0x6468F98), (8, 0x646A3F8))),
}
VECTORS = {OUTER: (0x510, 0x647A010), 0x3D6AF40: (0x20, 0x647A588)}
MAPS = {0x3C69F80: (0x6477F70, 0x6477F98, 0x6473FF8, 0x37CD760),
        0x3C62770: (0x64779F8, 0x6477A98, 0x6473FF8, 0x37C9030),
        0x3C650B0: (0x6476F30, 0x6477CA0, 0x6473FF8, 0x37C4C80),
        0x3C60970: (0x6474048, 0x64742B8, 0x6473FF8, 0x37CA280)}
MAP_NAMES = {0x3C69F80: "MARGIN_TABLES", 0x3C62770: "TIERS", 0x3C650B0: "VOLUMES", 0x3C60970: "DISTANCES"}
OPTION = (0x45140F0, "cmp dword ptr [rdi], 1", "add rdi, 8", 0x648EB70)
SITES = {CLS: {CLS: "jmp 0x3d67690"},
         0x4303B90: {0x4303B98: "mov rax, qword ptr [rsi + 8]", 0x4303B9C: "mov rsi, qword ptr [rdi + 8]",
                     0x4303BA0: "mov rdx, qword ptr [rdi + 0x10]", 0x4303BA7: "call 0x141a8c0"},
         ftr.STRING: {0x141B627: "call 0x141a8c0"}}


def expect_all(fails):
    def expect(cond, what):
        if not cond:
            fails.append(what)
    return expect


def binary_facts(image, rel):
    fails = []
    expect = expect_all(fails)
    data = image.data
    for desc, (size, visit, create) in DESCRIPTORS.items():
        expect(int.from_bytes(read_va(data, desc + 8, 8), "little") == size, f"{desc:#x} size")
        expect(rel.get(desc + 0x18) == visit, f"{desc:#x} visit")
        expect(rel.get(desc + 0x20) == create, f"{desc:#x} create")
    for slot, target in SLOTS.items():
        expect(rel.get(slot) == target, f"slot {slot:#x}")
    for thunk, slot in THUNKS.items():
        if slot is None:
            continue
        _, _, body = image.decode(thunk)
        expect(len(body) == 1 and text(body[0]).startswith("jmp qword ptr [rip") and rip(body[0]) == slot,
               f"thunk {thunk:#x}")
    for create, arity in CREATES.items():
        _, _, body = image.decode(create)
        sets = [text(i) for i in body if re.fullmatch(r"mov qword ptr \[rbx \+ 0x10\], \w+", text(i))]
        expect(sets == [f"mov qword ptr [rbx + 0x10], {arity:#x}" if arity > 9 else
                        f"mov qword ptr [rbx + 0x10], {arity}"], f"create {create:#x} {sets}")
    _, _, body = image.decode(LOOP_VA)
    by_va = {i.address: text(i) for i in body}
    for site, want in LOOP_SITES.items():
        expect(by_va.get(site) == want, f"loop site {site:#x}: {by_va.get(site)}")
    stores, _ = interpret(body)
    got = []
    for k in range(len(LOOP) + 1):
        f, d = stores.get(0x38 + 0x10 * k), stores.get(0x40 + 0x10 * k)
        if not (f and d and f[0] == "f" and d[0] == "d"):
            break
        got.append((f[1], d[1]))
    expect(got == LOOP, f"field loop {[(hex(a), hex(b)) for a, b in got]}")
    for va, want in GROUPS.items():
        _, _, body = image.decode(va)
        try:
            got = blp.lanes(*interpret(body))
        except (AssertionError, KeyError, TypeError) as e:
            got = repr(e)
        expect(got == want, f"group {va:#x}: {got}")
    va, test, shift, payload = OPTION
    _, _, body = image.decode(va)
    t = [text(i) for i in body]
    expect(t[2] == test and shift in t and t[3].startswith("jne"), "option tag test, payload offset, arm order")
    leas = [rip(i) for i in body if text(i).startswith("lea rcx, [rip")]
    expect(leas == [payload, 0x648E5D8, 0x648E5E8], f"option descriptors {[hex(x) for x in leas]}")
    expect("call 0x41ae280" in t, "option runner")
    for va, sites in SITES.items():
        _, _, body = image.decode(va)
        by_va = {i.address: text(i) for i in body}
        for site, want in sites.items():
            expect(by_va.get(site) == want, f"{site:#x}: {by_va.get(site)} != {want}")
    for va, (key, value, count, it) in MAPS.items():
        _, _, body = image.decode(va)
        leas = [rip(i) for i in body if re.fullmatch(r"lea \w+, \[rip [+-] 0x[0-9a-f]+\]", text(i))]
        expect(leas == [key, value, count], f"map {va:#x} descriptors {[hex(x) for x in leas]}")
        expect(f"call {it:#x}" in [text(i) for i in body], f"map {va:#x} iterator")
    return fails


def mode_facts(xi, patches=None):
    """0x3d1dc20 on a one-child node: byte 0 -> 0, 1 -> 1, anything else -> 2,
    written by the qword writer into child 0 after creating it (0x64df560);
    a node without children returns 2 and writes nothing."""
    rel = xi.relative()
    out = {}
    for tag in (0, 1, 2, 3, 0x7F, 0xFF):
        for children in (1, 0):
            r = ftr.Run(xi, patches)
            for slot in (0x64DF560, 0x64DF538):
                r.m.memory.statics[slot] = rel[slot]
            node, child, field = H + 0x100, H + 0x1000, H + 0x40
            r.m.memory.write(field, 1, tag)
            r.put(node, 2, child, children)
            r.put(child, ftr.UNCREATED, 0, 0)

            def create(cpu):
                r.events.append("create")
                r.put(cpu.regs[X.RDI], 1 << 63, 0x99, 0)
                cpu.regs[X.RAX] = cpu.regs[X.RDI]

            def write(cpu):
                r.events.append(("qword", r.word(cpu.regs[X.RDI]), cpu.regs[X.RSI]))
                cpu.regs[X.RAX] = 4
            r.m.slots[rel[0x64DF560]], r.m.slots[rel[0x64DF538]] = create, write
            r.m.calls[0x41C70D0] = lambda cpu: r.events.append("drop")
            result = r.m.run(MODE, {X.RDI: field, X.RSI: node}) & 0xFF
            if children:
                code = {0: 0, 1: 1}.get(tag, 2)
                assert result == 4 and r.events == ["create", "drop", ("qword", code, child)], (tag, r.events)
                assert r.word(child) == 1 << 63
                out[tag] = code
            else:
                assert result == 2 and r.events == [], (tag, r.events)
    return out


def leaf_facts(xi):
    value = bytes(range(1, 33))
    assert ftr.leaf_write(xi, U32, value) == value[:4]
    assert ftr.leaf_write(xi, BYTE_B, value) == value[:1]
    assert ftr.leaf_write(xi, BYTE_C, value) == value[:1]
    assert ftr.leaf_write(xi, QWORD, value) == value[:8] and ftr.leaf_write(xi, F64, value) == value[:8]
    assert ftr.leaf_write(xi, BYTE, value) == value[:1]
    packed = 0xFD0645
    day = int.from_bytes(ftr.leaf_write(xi, DATE, packed.to_bytes(4, "little")), "little", signed=True)
    assert day == 738985 == ftr.days_from_ce(packed), day
    return {"u32": 4, "byte_b": 1, "byte_c": 1, "date": (packed, day)}


def with_tables(fn, **tables):
    """Run an ftr executed check with this packet's tables."""
    saved = {k: getattr(ftr, k) for k in tables}
    for k, v in tables.items():
        setattr(ftr, k, v)
    try:
        return fn()
    finally:
        for k, v in saved.items():
            setattr(ftr, k, v)


def implementation_checks(row, facts, source, locus):
    fails = []

    def const(name):
        m = re.search(rf"const {name}: usize = (0x[0-9a-f]+|\d+);", source)
        return int(m[1], 0) if m else None

    def pairs(name):
        m = re.search(rf"const {name}: (?:\[\(u64, usize\); \d+\]|\(u64, usize\)) = (.*?);", source)
        return [(int(a), int(b, 0)) for a, b in re.findall(r"\((\d+), (0x[0-9a-f]+|\d+)\)", m[1])] if m else None

    if row["key"] != "cls" or int(row["visit"], 16) != CLS or int(row["descriptor"], 16) != 0x64793A8:
        fails.append("captures row 0.1")
    if const("CLS") != int(row["compact_offset"], 16) or const("CLS_LEN") != DESCRIPTORS[0x64793A8][0]:
        fails.append("CLS offset or length")
    if const("ROW") != facts["vectors"][OUTER] or const("ASSET") != facts["vectors"][0x3D6AF40]:
        fails.append("vector strides")
    if (const("PTR"), const("LEN")) != (8, 0x10):
        fails.append("vector words")
    for va, name in MAP_NAMES.items():
        f = facts["maps"][va]
        want = (f"const {name}: Map = Map {{ stride: {f['stride']:#x}, key: {f['key']}, offset: {f['offset']}, "
                f"slots: ({', '.join(str(s) if s < 10 else hex(s) for s in f['slots'])}) }};")
        if want not in source:
            fails.append(f"map {name}: {want}")
    # Row children: each loop child is read under exactly one Rust constant,
    # by the writer its descriptor names, or listed as UNREAD.
    visit = {i: DESCRIPTORS[d][1] for i, (_, d) in enumerate(LOOP)}
    off = {i: o for i, (o, _) in enumerate(LOOP)}
    by_writer = {"UNITS": {0x47126A0, 0x46F5490}, "ADL": {BYTE}, "DAILY": {0x3C650B0},
                 "OVERRIDES": {0x3C60970}, "LEVERAGE": {0x44FE280}, "CLOCKS": {CLOCK}, "SCALE": {0x46F3230}}
    seen = {0}
    for name, writers in by_writer.items():
        got = pairs(name)
        want = [(i, off[i]) for i in visit if visit[i] in writers]
        if got != want:
            fails.append(f"{name} {got} != {want}")
        seen |= {i for i, _ in got or []}
    m = re.search(r"pub\(super\) const UNREAD: \[u64; 4\] = \[([\d, ]+)\];", source)
    unread = [int(x) for x in m[1].split(", ")] if m else None
    if unread != [i for i in visit if visit[i] in UNREAD]:
        fails.append(f"UNREAD {unread}")
    if seen | set(unread or []) != set(range(19)) or seen & set(unread or []):
        fails.append("row children not partitioned")
    if const("META") != off[0]:
        fails.append("META")
    # Lane order and offsets inside the group visitors.
    meta = [f for ((_, f, _),) in GROUPS[0x3D1C950][1]]
    asset = [f for ((_, f, _),) in GROUPS[0x44F5DC0][1]]
    table = [f for ((_, f, _),) in GROUPS[0x392B600][1]]
    tier = [f for ((_, f, _),) in GROUPS[0x391B9B0][1]]
    snippets = [
        f"elements(&m[{meta[0]}..0x18], ASSET, allocations)",
        f"sink.qword(&at(path, 1), m, {meta[1]:#x});",
        f"&m[{meta[2]:#x}..0x50], &MARGIN_TABLES",
        f"sink.qword(&at(path, 3), m, {meta[3]:#x});",
        f"sink.string(&at(path, 4), &m[{meta[4]:#x}..0x30], allocations)?;",
        f"sink.put(&at(path, 0), &a[{asset[0]:#x}..{asset[0] + 1:#x}]);",
        f"sink.string(&at(path, 1), &a[{asset[1]}..0x18], allocations)?;",
        f"sink.put(&at(path, 2), &a[{asset[2]:#x}..{asset[2] + facts['leaves']['u32']:#x}]);",
        f"let mode = a[{asset[3]:#x}];",
        "if mode > 2 {",
        "sink.put(&at(&at(path, 3), 0), &u64::from(mode).to_le_bytes());",
        f"sink.string(&at(path, 0), &t[{table[0]}..0x18], allocations)?;",
        f"&t[{table[1]:#x}..0x38], &TIERS",
        f"sink.qword(&at(path, 2), t, {table[2]:#x});",
        f"sink.put(&at(path, 0), &v[{tier[0]:#x}..{tier[0] + 1:#x}]);",
        f"sink.unit(&at(path, 1), v, {tier[1]:#x});",
        f"let tag = u32::from_le_bytes(v[{tier[2]}..4].try_into().unwrap());",
        "sink.tagged(&at(path, 2), tag == 1, |s, q| s.unit(q, v, 8));",
        "s.put(&at(&tables, 0), &k[..4]);",
        "s.unit(&at(&tiers, 0), k, 0);",
        "s.date(&[0, i, 0], k, 0);",
        "s.qword(&[0, i, 1, 0], v, 0);",
        "s.qword(&[0, i, 1, 1], v, 8);",
        "s.qword(&[0, i, 0], k, 0);",
        "s.qword(&[0, i, 1], v, 0);",
        "sink.put(&at(&universe, 1), &m[LEN..LEN + 8]);",
        "sink.put(&[1], &field[LEN..LEN + 8]);",
    ]
    for s in snippets:
        if source.count(s) != 1:
            fails.append(f"source: {s}")
    if facts["mode"] != {0: 0, 1: 1, 2: 2, 3: 2, 0x7F: 2, 0xFF: 2}:
        fails.append("mode codes")
    if "children[1] = locus_cls::subtree(\n        &image[locus_cls::CLS..locus_cls::CLS + locus_cls::CLS_LEN]," \
            not in locus:
        fails.append("locus child 1 wiring")
    return fails


def controls(image, rel, row, facts, texts):
    caught = total = 0
    for desc, target in ((0x648CDE0, 0x46F5490), (0x648DC68, 0x1419D40), (0x6477F98, 0x391B9B0),
                         (0x64782B0, 0x3C60970), (0x648DF88, 0x3C650B0), (0x64DF5B0, 0x141B700)):
        bad = dict(rel)
        bad[desc + 0x18 if desc in DESCRIPTORS else desc] = target
        total += 1
        caught += bool(binary_facts(image, bad))
    for va, owner, old, new in ((0x4504482, LOOP_VA, 0x13, 0x14),):  # 19 children
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel))
    xi = X.load_image()
    stride_site = 0x3D67726  # add r13, 0x510
    raw = read_va(image.data, stride_site, 7)
    assert raw == bytes.fromhex("4981c510050000"), raw.hex()
    for name, run in (
            ("outer stride", lambda: with_tables(lambda: ftr.vector_facts(xi), VECTORS=VECTORS,
                                                 Run=patched_run({stride_site + 3: 0x00}))),
            ("mode tag 1 arm", lambda: mode_facts(xi, {0x3D1DC2C + 2: 0x02}))):
        total += 1
        try:
            run()
        except (AssertionError, X.Halt):
            caught += 1
    for target, old, new in (
            ("rust", "pub(super) const CLS: usize = 0x7c0;", "pub(super) const CLS: usize = 0x7c8;"),
            ("rust", "const ROW: usize = 0x510;", "const ROW: usize = 0x500;"),
            ("rust", "slots: (0x2c0, 0x2c8, 0, 0x40, 0x2f6, 0x2f8)", "slots: (0x2c0, 0x2c8, 0, 0x40, 0x2f6, 0x300)"),
            ("rust", "const VOLUMES: Map = Map { stride: 0x18, key: 4,", "const VOLUMES: Map = Map { stride: 0x18, key: 8,"),
            ("rust", "(6, 0x4b8)", "(6, 0x4c0)"),
            ("rust", "const LEVERAGE: (u64, usize) = (11, 0x509);", "const LEVERAGE: (u64, usize) = (11, 0x508);"),
            ("rust", "const UNREAD: [u64; 4] = [1, 2, 9, 17];", "const UNREAD: [u64; 4] = [1, 2, 9, 16];"),
            ("rust", "sink.qword(&at(path, 1), m, 0x50);", "sink.qword(&at(path, 1), m, 0x58);"),
            ("rust", "let mode = a[0x1c];", "let mode = a[0x1d];"),
            ("rust", "sink.unit(&at(path, 1), v, 0x10);", "sink.qword(&at(path, 1), v, 0x10);"),
            ("rust", "sink.put(&at(&at(path, 3), 0), &u64::from(mode).to_le_bytes());",
             "sink.put(&at(path, 3), &u64::from(mode).to_le_bytes());"),
            ("rust", "s.date(&[0, i, 0], k, 0);", "s.put(&[0, i, 0], &k[..4]);"),
            ("locus", "children[1] = locus_cls::subtree(", "children[2] = locus_cls::subtree(")):
        t = dict(texts)
        assert t[target].count(old) == 1, old
        t[target] = t[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(row, facts, t["rust"], t["locus"]))
    return caught, total


def patched_run(patches):
    original = ftr.Run

    class Patched(original):
        def __init__(self, xi, _=None):
            super().__init__(xi, patches)
    return Patched


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo", action="store_true", help="also run the hl-node tests")
    args = parser.parse_args()
    image = Image()
    image.md.detail = True
    assert hashlib.sha256(image.data).hexdigest() == SHA
    print(f"PASS: authenticated node #115 {SHA} ({len(image.data):,} bytes)")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for item in UPSTREAM + SHARED:
        run = subprocess.run([sys.executable, "-B", str(ITEMS / item / "verify.py")],
                             cwd=ROOT, env=env, capture_output=True, text=True)
        assert run.returncode == 0, f"{item}: {run.stdout}{run.stderr}"
        print(f"PASS: {'upstream' if item in UPSTREAM else 'shared Sink/map reader'} {item}/verify.py")
    with CAPTURES.open(newline="") as f:
        rows = {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}
    rel = relative_relocations(image.data)
    fails = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} slots, {len(THUNKS) - 1} thunks, "
          f"{len(CREATES)} constructors, {len(LOOP_SITES) + sum(map(len, SITES.values()))} instruction sites")
    print("PASS: 0x43cfeb0 = jmp 0x3d67690; field loop 0x4504270: 19 children: "
          + ", ".join(f"+{o:#x}:{d:#x}" for o, d in LOOP))
    print(f"PASS: {len(GROUPS)} group visitors' lanes from stack stores; option 0x45140f0 (dword tag 1, payload "
          f"+8 0x648eb70, tuples 0x648e5d8/0x648e5e8); unread children: "
          + ", ".join(f"[{i}] {UNREAD[DESCRIPTORS[d][1]]}" for i, (_, d) in enumerate(LOOP)
                      if DESCRIPTORS[d][1] in UNREAD))
    xi = X.load_image()
    facts = {}
    facts["vectors"] = with_tables(lambda: ftr.vector_facts(xi), VECTORS=VECTORS)
    print("PASS: executed vector visitors " + ", ".join(f"{v:#x} (stride {s:#x}, element {VECTORS[v][1]:#x})"
                                                         for v, s in facts["vectors"].items())
          + ": elements to lane 0, stored length to lane 1 (0x6479f20); lengths 0, 1, 3")
    facts["mode"] = mode_facts(xi)
    print("PASS: executed margin-mode visitor 0x3d1dc20: byte "
          + ", ".join(f"{t:#x}->{c}" for t, c in facts["mode"].items())
          + " written as a qword into child 0 of a one-child node (created via 0x64df560); no child -> 2, no write")
    facts["leaves"] = leaf_facts(xi)
    print("PASS: executed leaf writers: u32 0x141b470 (4 bytes), bytes 0x141b700 and 0x1419620 (1), qword, "
          "binary64 (8), byte 0x1419d40 (1); date 0x141bdb0 0xfd0645 -> 738985")
    facts["maps"] = with_tables(lambda: ftr.map_facts(xi), MAPS=MAPS)
    for va, f in facts["maps"].items():
        print(f"PASS: map {va:#x}: stride {f['stride']:#x}, key {f['key']}, value +{f['offset']:#x}, iterator "
              f"{MAPS[va][3]:#x} slots {tuple(hex(x) for x in f['slots'])}; {f['rings']} ring layouts, "
              f"{f['runs']} in-order tree runs")
    for va in (CLS, OUTER, LOOP_VA, *GROUPS, OPTION[0], MODE, *MAPS, 0x3D6AF40, U32, BYTE_B, BYTE_C):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    texts = {"rust": RUST.read_text(), "locus": LOCUS.read_text()}
    fails = implementation_checks(rows["0.1"], facts, texts["rust"], texts["locus"])
    assert not fails, fails
    print("PASS: Rust offsets, row-child partition (15 read, 4 UNREAD), lane offsets, map strides/keys/value "
          "offsets/tree slots, vector geometry, margin-mode wiring and child 1 wiring match the binary facts")
    caught, total = controls(image, rel, rows["0.1"], facts, texts)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--lib", "locus_cls"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo lib tests"
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus", "--test", "checkpoint_locus_ftr", "--test", "checkpoint_root"]
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node locus_cls unit tests, checkpoint_locus, checkpoint_locus_ftr and checkpoint_root tests")


if __name__ == "__main__":
    main()
