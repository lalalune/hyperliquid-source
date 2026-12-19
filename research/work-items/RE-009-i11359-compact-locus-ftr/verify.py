"""Bind the hl-node reader of Locus child 3 (ftr) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier and the earlier readers that share ring_maps.rs and trees.rs,
reads every descriptor of the ftr tree (size, visit, create) through
relocations, recovers the (field, descriptor) lanes of the field loop and
of each group visitor from their stack stores, executes the six lane
runners, the three vector visitors, the indexed table, the two one-child
wrappers, the leaf writers and the date writer with tools/x86_115.py, runs
the eight ring-or-tree map visitors (ring order and tree arm with their own
iterators) with the shared traversal emulator, binds the Rust constants,
call sequence and layouts to those facts and applies mutation controls.
With --cargo it also runs the hl-node tests. Nothing is executed natively.
"""

import argparse
import csv
import hashlib
import importlib.util
import os
import random
import re
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
TRAVERSAL = ITEMS / "RE-009-node115-tracker-map-traversal"
BLP = ITEMS / "RE-009-i11359-compact-locus-blp"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
import emulate  # noqa: E402
import reference  # noqa: E402
import verify as traversal  # noqa: E402
import x86_115 as X  # noqa: E402
from freeze_snapshot_115 import read_va, relative_relocations  # noqa: E402

# Shared helpers of the blp packet (stack-store interpreter, lane recovery,
# normalisation and byte patching); its own checks are not re-used here.
_spec = importlib.util.spec_from_file_location("blp_verify", BLP / "verify.py")
blp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(blp)
interpret, rip, patched = blp.interpret, blp.rip, blp.patched
Image, text = traversal.Image, traversal.text

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_ftr.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
TREES = ROOT / "src/hl-node/src/checkpoint_root/ring_maps/trees.rs"
RING_MAPS = ROOT / "src/hl-node/src/checkpoint_root/ring_maps.rs"
TEST = ROOT / "src/hl-node/tests/checkpoint_locus_ftr.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)
# Earlier readers that share ring_maps.rs and trees.rs.
SHARED = ("RE-009-i11359-compact-locus-blp", "RE-009-i11359-compact-locus-vlt",
          "RE-009-i11359-compact-locus-uar", "RE-009-i11359-compact-locus-msc")

FTR = 0x3D24E80
QWORD, F64, BYTE, CLOCK, ADDRESS, STRING, DATE = 0x14199B0, 0x1419900, 0x1419D40, 0x3D5E950, 0x141B9B0, 0x141B610, 0x141BDB0
ZERO = (0x41D6980, 0x430B920)
LEAF = 0x14196D0

# descriptor: (size, visit, create)
DESCRIPTORS = {
    0x64793F8: (0x190, FTR, 0x3D24E00),          # ftr (captures row 0.3)
    0x6478930: (176, 0x37163E0, 0x3716370),      # [0] book
    0x6468F48: (32, 0x37BA2C0, 0x35C2C10),       # four binary64
    0x6478750: (32, 0x37BA2C0, 0x37BA260),
    0x6478728: (32, 0x37BA2C0, 0x35C2C10),
    0x64679D8: (8, F64, LEAF),
    0x64742B8: (8, F64, LEAF),
    0x6478BD8: (8, 0x46F3230, 0x46F3220),
    0x646A228: (8, 0x46F3230, 0x46F3220),
    0x646A250: (8, 0x3714C80, 0x3714C70),
    0x646A098: (48, 0x3714C90, 0x3714510),       # two vectors
    0x64690D0: (24, 0x3D67010, 0x3D66DE0),       # vector, rows 0x30
    0x64690F8: (24, 0x3D68390, 0x3D66DE0),       # vector, rows 0x10
    0x6479F70: (48, 0x3714480, 0x3714420),       # level row
    0x647A150: (16, 0x3714150, 0x35C3150),       # binary64 pair
    0x6479F48: (16, 0x3716710, 0x35C3150),
    0x6479F20: (8, QWORD, LEAF),                 # vector length
    0x646A0C0: (20, 0x41F8050, 0x43025F0),       # Address
    0x6476BC0: (20, 0x41F8050, 0x43025F0),
    0x648E538: (20, 0x41F8050, 0x43025F0),
    0x648F6F8: (20, 0x41F8050, 0x43025F0),
    0x646A0E8: (32, 0x3C62EF0, 0x3C4D910),       # map Address -> binary64
    0x646A110: (24, 0x37B95C0, 0x35C4390),       # one-child wrapper
    0x6465390: (1, BYTE, 0x14193F0),
    0x6474380: (1, BYTE, 0x14193F0),
    0x6475A48: (24, 0x4511E20, 0x450ED50),       # [1] Address set
    0x6478958: (72, 0x46A1AC0, 0x46A0FB0),       # [2] table
    0x6493138: (224, 0x3D223E0, 0x3D22380),      # table record
    0x648F680: (8, QWORD, LEAF),                 # table count
    0x6475B60: (21, 0x4514470, 0x4512A50),       # byte-tag option
    0x6478820: (128, 0x4514070, 0x4512BE0),      # dword-tag option
    0x648EB48: (120, 0x3D25B30, 0x3D25AD0),
    0x6478C00: (72, 0x4513CF0, 0x45128C0),       # date-niche option
    0x648EA58: (72, 0x3D1EAD0, 0x3D1EA70),
    0x6476F30: (4, 0x150D550, 0x150D540),        # date
    0x648EE18: (4, 0x150D550, 0x150D540),
    0x6478870: (4, 0x4514BF0, 0x4512CD0),        # date option
    0x6478848: (32, 0x3C55190, 0x3B83660),       # map Address -> qword
    0x6477228: (8, 0x4303B70, 0x4303710),
    0x6478898: (32, 0x3C66730, 0x3B83660),       # map qword -> 48 bytes
    0x6474020: (8, 0x4302E70, 0x4302E60),
    0x6477D68: (48, 0x3D268B0, 0x3D1CEE0),
    0x6478E30: (8, 0x459CA80, 0x459C7F0),
    0x6476F58: (8, 0x43C6A50, 0x43C6A00),        # qword and unit
    0x6487B08: (8, QWORD, LEAF),
    0x6487B30: (0, 0x430B920, 0x41AD060),
    0x6478980: (32, 0x3C61C30, 0x3B83660),       # [3] map Address -> 80 bytes
    0x6477A70: (80, 0x3D267C0, 0x3B83430),
    0x6474268: (24, STRING, 0x141B600),
    0x6473FF8: (8, QWORD, LEAF),
    0x6477048: (8, QWORD, LEAF),
    0x6478E08: (32, 0x3C4D970, 0x3B83660),       # map Address -> clock wrapper
    0x6476BE8: (12, 0x3D26730, 0x3D266E0),
    0x64789A8: (32, 0x3C58DA0, 0x3B83660),       # [4] map String -> Address
    0x64789D0: (8, 0x47126A0, 0x46F53F0),        # [6]
    0x64789F8: (8, 0x46F5490, 0x46F53F0),        # [7]
    0x6465368: (8, 0x46F5490, 0x46F53F0),
    0x6484D08: (8, QWORD, LEAF),
    0x64828C8: (8, QWORD, LEAF),
    0x6484B28: (0, 0x41D6980, 0x41AD060),
    0x6478A20: (32, 0x3D2B090, 0x3B83660),       # [8] map Address -> map
    0x64759F8: (32, 0x3C6A340, 0x3B83660),
}
# Thunks: one indirect jump through a relocated slot; slot targets.
THUNKS = {0x46F3230: 0x64DF4D0, 0x3714C80: 0x64DF4D0, 0x46F3220: 0x64DF4C8, 0x3714C70: 0x64DF4C8,
          0x41F8050: 0x64DF600, 0x150D550: 0x64DF5F8, 0x4303B70: 0x64DF530, 0x4302E70: 0x64DF538,
          0x459CA80: 0x64DF530, 0x41AD060: 0x64DF4F8}
SLOTS = {0x64DF4D0: F64, 0x64DF4C8: LEAF, 0x64DF600: ADDRESS, 0x64DF5F8: DATE, 0x64DF530: QWORD,
         0x64DF538: QWORD, 0x64DF4F8: 0x141A020, 0x64E7F98: 0x3D5E820, 0x64E7F90: CLOCK}
# Constructors: number of children (one-child wrappers included).
CREATES = {0x3D24E00: 10, 0x3716370: 8, 0x35C2C10: 4, 0x37BA260: 4, 0x3714510: 2, 0x3D66DE0: 2,
           0x3714420: 3, 0x35C3150: 2, 0x3C4D910: 3, 0x35C4390: 1, 0x46A0FB0: 3, 0x3D22380: 5,
           0x4512A50: 2, 0x4512BE0: 2, 0x3D25AD0: 4, 0x45128C0: 2, 0x3D1EA70: 3, 0x4512CD0: 2,
           0x3B83660: 3, 0x3D1CEE0: 6, 0x43C6A00: 2, 0x3B83430: 5, 0x3D266E0: 1, 0x46F53F0: 2}
TAG_TUPLES = {0x648E5D8: (0x459280, 1), 0x648E5E8: (0x459348, 0)}

# Field loop 0x3d24e80: (field, descriptor) at [rsp+0x38+0x10*i].
LOOP = [(0x0, 0x6478930), (0x158, 0x6475A48), (0xB0, 0x6478958), (0xF8, 0x6478980), (0x118, 0x64789A8),
        (0x170, 0x6477048), (0x178, 0x64789D0), (0x180, 0x64789F8), (0x138, 0x6478A20), (0x188, 0x6474380)]
LOOP_SITES = {0x3D24FAA: "cmp qword ptr [rsi + 0x10], 0xa", 0x3D2511A: "call qword ptr [rbx + 0x18]",
              0x3D25132: "cmp qword ptr [r14], r12", 0x3D2513F: "call qword ptr [rbx + 0x20]",
              0x3D25165: "cmp rcx, 0xf0"}
# Group visitors: runner and lanes of ("f", field, desc).
F = lambda *xs: [[("f", f, d)] for f, d in xs]  # noqa: E731
GROUPS = {
    0x37163E0: (0x41AE850, F((0x68, 0x6468F48), (0, 0x646A098), (0x88, 0x64679D8), (0x90, 0x64679D8),
                             (0x98, 0x646A0C0), (0x48, 0x646A0E8), (0x30, 0x646A110), (0xAC, 0x6465390))),
    0x37BA2C0: (0x41AD9A0, F(*[(8 * i, 0x64679D8) for i in range(4)])),
    0x3714C90: (0x41AE280, F((0, 0x64690D0), (0x18, 0x64690F8))),
    0x3714480: (0x41ADC70, F((0x20, 0x6465368), (0, 0x6468F48), (0x28, 0x64679D8))),
    0x3714150: (0x41AE280, F((0, 0x64679D8), (8, 0x64679D8))),
    0x3716710: (0x41AE280, F((0, 0x646A228), (8, 0x646A250))),
    0x3D223E0: (0x41AD070, F((0xC4, 0x6475B60), (0, 0x6478820), (0x80, 0x6478848), (0xC0, 0x6478870),
                             (0xA0, 0x6478898))),
    0x3D25B30: (0x41AD9A0, F((0, 0x6478750), (0x20, 0x6478BD8), (0x28, 0x6478C00), (0x70, 0x64742B8))),
    0x3D1EAD0: (0x41ADC70, F((0, 0x6478728), (0x20, 0x6478750), (0x40, 0x6476F30))),
    0x3D267C0: (0x41AD070, F((0, 0x6474268), (0x38, 0x6473FF8), (0x18, 0x6478E08), (0x40, 0x6477048),
                             (0x48, 0x6473FF8))),
    0x3D268B0: (0x41ADE90, F((0, 0x6478E30), *[(8 * i, 0x6476F58) for i in range(1, 6)])),
    0x43C6A50: (0x41AE280, F((0, 0x6487B08), (8, 0x6487B30))),
    0x47126A0: (0x41AE280, F((0, 0x6484D08), (8, 0x6484B28))),
    0x46F5490: (0x41AE280, F((0, 0x64828C8), (8, 0x6484B28))),
}
RUNNERS = {0x41AE280: 2, 0x41ADC70: 3, 0x41AD9A0: 4, 0x41AD070: 5, 0x41ADE90: 6, 0x41AE850: 8}
blp.RUNNERS.update(RUNNERS)
# Options: tag test, payload offset instruction (or None), payload descriptor.
OPTIONS = {0x4514470: ("cmp byte ptr [rdi], 1", "inc rdi", 0x648E538),
           0x4514070: ("cmp dword ptr [rdi], 1", "add rdi, 8", 0x648EB48),
           0x4514BF0: ("cmp dword ptr [rdi], 0", None, 0x648EE18),
           0x4513CF0: ("cmp dword ptr [rdi + 0x40], 0", None, 0x648EA58)}
# Maps: visitor -> (key, value, count descriptors, tree iterator).
MAPS = {0x3C62EF0: (0x6476BC0, 0x64742B8, 0x6473FF8, 0x37C7260),
        0x3C55190: (0x6476BC0, 0x6477228, 0x6473FF8, 0x37C4430),
        0x3C66730: (0x6474020, 0x6477D68, 0x6473FF8, 0x37C6220),
        0x3C61C30: (0x6476BC0, 0x6477A70, 0x6473FF8, 0x37C4200),
        0x3C4D970: (0x6476BC0, 0x6476BE8, 0x6473FF8, 0x37C6000),
        0x3C58DA0: (0x6474268, 0x6476BC0, 0x6473FF8, 0x37CA8E0),
        0x3C59160: (0x6476BC0, 0x64759F8, 0x6473FF8, 0x37C3DB0),
        0x3C6A340: (0x6474020, 0x6476F58, 0x6473FF8, 0x37C3750)}
# Rust constant name of each map.
MAP_NAMES = {0x3C62EF0: "PRICES", 0x3C55190: "SHARES", 0x3C66730: "EPOCHS", 0x3C61C30: "NAMED_MAP",
             0x3C4D970: "STAMPS", 0x3C58DA0: "ALIAS_MAP", 0x3C59160: "OUTER", 0x3C6A340: "INNER"}
# Vector visitors: (element stride, element descriptor).
VECTORS = {0x3D67010: (0x30, 0x6479F70), 0x3D68390: (0x10, 0x647A150), 0x3D66E80: (0x10, 0x6479F48)}
SITES = {
    0x3D2B090: {0x3D2B090: "jmp 0x3c59160"},
    0x37B95C0: {0x37B95D2: "cmp qword ptr [rsi + 0x10], 1", 0x37B95FB: "call 0x3d66de0",
                0x37B961E: "call 0x3d66e80"},
    0x3D26730: {0x3D26742: "cmp qword ptr [rsi + 0x10], 1", 0x3D2676B: "@64e7f98", 0x3D2678F: "@64e7f90"},
    STRING: {0x141B618: "mov rax, qword ptr [rsi + 8]", 0x141B61C: "mov rsi, qword ptr [rdi + 8]",
             0x141B620: "mov rdx, qword ptr [rdi + 0x10]", 0x141B627: "call 0x141a8c0"},
}
# Packed dates used by the Rust tests (checkpoint_locus_ftr.rs DATES).
DATE_VECTORS = [0xFD0645, 0xF64013, 0xFD36D2, 0xFFFFA117, 0x2010, 0xFFFFFFFF]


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
        _, _, body = image.decode(thunk)
        expect(len(body) == 1 and text(body[0]).startswith("jmp qword ptr [rip") and rip(body[0]) == slot,
               f"thunk {thunk:#x}")
    for create, arity in CREATES.items():
        _, _, body = image.decode(create)
        sets = [text(i) for i in body if re.fullmatch(r"mov qword ptr \[rbx \+ 0x10\], \w+", text(i))]
        expect(sets == [f"mov qword ptr [rbx + 0x10], {arity:#x}" if arity > 9 else
                        f"mov qword ptr [rbx + 0x10], {arity}"], f"create {create:#x} {sets}")
    for tup, (const, value) in TAG_TUPLES.items():
        expect(rel.get(tup) == const and rel.get(tup + 8) == 0x648E1F0, f"tag tuple {tup:#x}")
        expect(int.from_bytes(read_va(data, const, 8), "little") == value, f"tag constant {const:#x}")
    _, _, body = image.decode(FTR)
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
    for runner, arity in RUNNERS.items():
        _, _, body = image.decode(runner)
        expect(f"cmp qword ptr [rdi + 0x10], {arity}" in [text(i) for i in body[:16]], f"runner {runner:#x} arity")
    for va, (test, shift, payload) in OPTIONS.items():
        _, _, body = image.decode(va)
        t = [text(i) for i in body]
        expect(t[2] == test, f"option {va:#x} test")
        expect(("inc rdi" in t, "add rdi, 8" in t) == (shift == "inc rdi", shift == "add rdi, 8"),
               f"option {va:#x} payload offset")
        leas = [rip(i) for i in body if text(i).startswith("lea rcx, [rip")]
        expect(leas == [payload, 0x648E5D8, 0x648E5E8], f"option {va:#x} descriptors {leas}")
        some = "jne" if test.endswith(", 1") else "je"
        expect(t[3].startswith(some), f"option {va:#x} arm order")
        expect("mov qword ptr [rsp + 0x10], 0" in t and "mov qword ptr [rsp + 0x10], 1" in t
               and "call 0x41ae280" in t, f"option {va:#x} arms")
    for va, sites in SITES.items():
        _, _, body = image.decode(va)
        by_va = {i.address: i for i in body}
        for site, want in sites.items():
            i = by_va.get(site)
            ok = i is not None and (("[rip " in text(i) and rip(i) == int(want[1:], 16)) if want.startswith("@")
                                    else text(i) == want)
            expect(ok, f"{site:#x}: {text(i) if i else None} != {want}")
    bodies = {tuple(text(i) for i in image.decode(u)[2]) for u in ZERO}
    expect(bodies == {("xor eax, eax", "cmp rax, qword ptr [rsi]", "seto al", "shl al, 2", "ret")},
           f"zero-sized visitors {bodies}")
    for va, (key, value, count, it) in MAPS.items():
        _, _, body = image.decode(va)
        leas = [rip(i) for i in body if re.fullmatch(r"lea \w+, \[rip [+-] 0x[0-9a-f]+\]", text(i))]
        expect(leas == [key, value, count], f"map {va:#x} descriptors {[hex(x) for x in leas]}")
        expect(f"call {it:#x}" in [text(i) for i in body], f"map {va:#x} iterator")
    return fails


# Executed facts (tools/x86_115.py interpreter; the binary is data).
H = X.HEAP_BASE
ALLOC, FREE, ERROR, GROW = emulate.ALLOC_SLOT, emulate.FREE_SLOT, emulate.ERROR_SLOT, emulate.GROW_SLOT
UNCREATED = 0x8000000000000001


class Run:
    """A machine with allocation hooks and recorded calls."""

    def __init__(self, xi, patches=None):
        rel = xi.relative()
        self.m = m = X.Machine(xi, patches)
        m.step_limit = 200000
        self.arena, self.events = H + 0x100000, []
        for slot in (ALLOC, FREE, ERROR, GROW):
            m.memory.statics[slot] = rel[slot]
        m.slots[rel[ALLOC]] = self.alloc
        m.slots[rel[FREE]] = lambda cpu: None
        m.slots[rel[ERROR]] = self.stop("capacity overflow")
        m.slots[rel[GROW]] = self.stop("growth")
        m.memory.reset(0x200000)

    def stop(self, why):
        def hook(cpu):
            raise X.Halt(why)
        return hook

    def alloc(self, cpu):
        cpu.regs[X.RAX] = self.arena
        self.arena = (self.arena + cpu.regs[X.RDI] + 15) & ~15

    def word(self, at):
        return self.m.memory.read(at, 8)

    def put(self, at, *words):
        for i, w in enumerate(words):
            self.m.memory.write(at + 8 * i, 8, w)

    def lanes(self, arity):
        """Runner hook recording [(value, descriptor)] per lane."""
        def hook(cpu):
            args = cpu.regs[X.RSI]
            out = []
            for k in range(arity):
                ptr, n = self.word(args + 16 * k), self.word(args + 16 * k + 8)
                out.append([(self.word(ptr + 16 * i), self.word(ptr + 16 * i + 8)) for i in range(n)])
            self.events.append(out)
            cpu.regs[X.RAX] = 4
        return hook


def run_runner(xi, runner, arity, counts, node_arity=None, patches=None):
    """Execute a lane runner on a node of uncreated children with fake
    descriptors; returns the recorded create, drop and visit calls."""
    r = Run(xi, patches)
    m = r.m
    node, children, lanes, items, descs = H + 0x100, H + 0x1000, H + 0x200, H + 0x2000, H + 0x8000
    r.put(node, 2, children, arity if node_arity is None else node_arity)
    for k in range(arity):
        r.put(children + 24 * k, UNCREATED, 0, 0)
    visit, create = 0x7000000000, 0x7100000000
    for k, n in enumerate(counts):
        r.put(lanes + 16 * k, items + 0x400 * k, n)
        for i in range(n):
            d = descs + 0x40 * (16 * k + i)
            r.put(items + 0x400 * k + 16 * i, 0x5000 + 0x100 * k + i, d)
            r.put(d + 0x18, visit + 16 * k + i, create + 16 * k + i)

    def child(ptr):
        assert (ptr - children) % 24 == 0
        return (ptr - children) // 24

    for k, n in enumerate(counts):
        for i in range(n):
            def on_visit(cpu, k=k, i=i):
                r.events.append(("visit", k, i, cpu.regs[X.RDI] - 0x5000, child(cpu.regs[X.RSI])))
                cpu.regs[X.RAX] = 4

            def on_create(cpu, k=k, i=i):
                out = cpu.regs[X.RDI]
                r.events.append(("create", k, i, cpu.regs[X.RSI] - 0x5000))
                r.put(out, 0x40 + k, 0, 0)
                cpu.regs[X.RAX] = out
            m.slots[visit + 16 * k + i] = on_visit
            m.slots[create + 16 * k + i] = on_create
    m.calls[0x41C70D0] = lambda cpu: r.events.append(("drop", child(cpu.regs[X.RDI])))
    result = m.run(runner, {X.RDI: node, X.RSI: lanes}) & 0xFF
    return result, r.events


def runner_facts(xi):
    """Each lane k goes to child k: the first item creates it from its own
    descriptor (dropping the placeholder), every item visits it, in order."""
    out = {}
    for runner, arity in RUNNERS.items():
        counts = [(k * 2 + 1) % 4 for k in range(arity)]  # 1, 3, 1, 3, ... includes multi-item lanes
        counts[-1] = 0 if arity > 2 else counts[-1]      # one empty lane
        result, events = run_runner(xi, runner, arity, counts)
        want = []
        for k, n in enumerate(counts):
            for i in range(n):
                if i == 0:
                    want += [("create", k, 0, 0x100 * k), ("drop", k)]
                want.append(("visit", k, i, 0x100 * k + i, k))
        assert result == 4 and events == want, (hex(runner), events)
        bad, events = run_runner(xi, runner, arity, counts, node_arity=arity + 1)
        assert bad == 3 and events == [], (hex(runner), bad)
        out[runner] = sum(counts)
    return out


def vector_facts(xi):
    """Vector visitors hand every element (stride from the pointers) to
    lane 0 and the stored length to lane 1 (descriptor 0x6479f20)."""
    out = {}
    for va, (stride, elem) in VECTORS.items():
        for n in (0, 1, 3):
            r = Run(xi)
            r.m.calls[0x41AE280] = r.lanes(2)
            field, buf = H + 0x40, H + 0x4000
            r.put(field, n + 4, buf if n else 8, n)
            r.m.run(va, {X.RDI: field, X.RSI: 0x7700001000})
            (lanes,) = r.events
            assert lanes[0] == [(buf + stride * i, elem) for i in range(n)], (hex(va), lanes)
            ((p, d),) = lanes[1]
            assert d == 0x6479F20 and r.word(p) == n, (hex(va), lanes[1])
        out[va] = stride
    return out


def table_facts(xi):
    """0x46a1ac0 rows: Address key +0xe8, record +0, stride 0x100, count
    from +0x30 (not the length)."""
    for n in (0, 2, 3):
        r = Run(xi)
        r.m.calls[0x41ADC70] = r.lanes(3)
        field, buf = H + 0x40, H + 0x4000
        r.put(field, n + 5, buf if n else 8, n, 0, 0, 0, 0x99)
        r.m.run(0x46A1AC0, {X.RDI: field, X.RSI: 0x7700001000})
        (lanes,) = r.events
        assert lanes[0] == [(buf + 0x100 * i + 0xE8, 0x648F6F8) for i in range(n)], lanes
        assert lanes[1] == [(buf + 0x100 * i, 0x6493138) for i in range(n)], lanes
        ((p, d),) = lanes[2]
        assert d == 0x648F680 and r.word(p) == 0x99, lanes[2]
    return 0x100, 0xE8, 0x30


def wrapper_facts(xi):
    """0x37b95c0 and 0x3d26730 need a one-child node, create child 0 with
    the inner constructor while it is a placeholder, then run the inner
    visitor on (field, child 0)."""
    rel = xi.relative()
    for va, create, visit in ((0x37B95C0, 0x3D66DE0, 0x3D66E80), (0x3D26730, 0x3D5E820, CLOCK)):
        for arity in (1, 2):
            r = Run(xi)
            node, child, field = H + 0x100, H + 0x1000, H + 0x40
            r.put(node, 2, child, arity)
            r.put(child, UNCREATED, 0, 0)

            def on_create(cpu):
                r.events.append("create")
                r.put(cpu.regs[X.RDI], 0x41, 0, 0)
                cpu.regs[X.RAX] = cpu.regs[X.RDI]

            def on_visit(cpu):
                r.events.append(("visit", cpu.regs[X.RDI], cpu.regs[X.RSI]))
                cpu.regs[X.RAX] = 4
            if va == 0x37B95C0:
                r.m.calls[create], r.m.calls[visit] = on_create, on_visit
            else:
                for slot in (0x64E7F98, 0x64E7F90):
                    r.m.memory.statics[slot] = rel[slot]
                r.m.slots[create], r.m.slots[visit] = on_create, on_visit
            r.m.calls[0x41C70D0] = lambda cpu: r.events.append("drop")
            result = r.m.run(va, {X.RDI: field, X.RSI: node}) & 0xFF
            if arity == 1:
                assert result == 4 and r.events == ["create", "drop", ("visit", field, child)], (hex(va), r.events)
                assert r.word(child) == 0x41
            else:
                assert result == 3 and r.events == [], (hex(va), r.events)


def leaf_write(xi, writer, value):
    """Bytes a leaf writer appends to a leaf node's buffer."""
    r = Run(xi)
    src, node, vec, buf = H + 0x40, H + 0x100, H + 0x200, H + 0x400
    r.m.memory.put_bytes(src, value)
    r.put(node, 1 << 63, vec)
    r.put(vec, 64, buf, 0)
    result = r.m.run(writer, {X.RDI: src, X.RSI: node}) & 0xFF
    assert result == 4
    return r.m.memory.bytes_at(buf, r.word(vec + 0x10))


def days_from_ce(packed):
    """chrono num_days_from_ce on the packed year << 13 | ordinal << 4 | flags."""
    year = (packed - (1 << 32) if packed >> 31 else packed) >> 13
    year, ordinal, days = year - 1, (packed >> 4) & 0x1FF, 0
    if year < 0:
        cycles = 1 + (-year) // 400
        year, days = year + cycles * 400, days - cycles * 146097
    hundreds = year // 100
    return days + ((year * 1461) >> 2) - hundreds + (hundreds >> 2) + ordinal


def leaf_facts(xi):
    rng = random.Random(115)
    value = bytes(range(1, 33))
    assert leaf_write(xi, QWORD, value) == value[:8]
    assert leaf_write(xi, F64, value) == value[:8]
    assert leaf_write(xi, BYTE, value) == value[:1]
    assert leaf_write(xi, ADDRESS, value) == value[:20]
    dates = {}
    for packed in DATE_VECTORS + [rng.getrandbits(32) for _ in range(300)]:
        got = int.from_bytes(leaf_write(xi, DATE, packed.to_bytes(4, "little")), "little", signed=True)
        assert got == days_from_ce(packed), hex(packed)
        flags = leaf_write(xi, DATE, (packed ^ 0xF).to_bytes(4, "little"))
        assert int.from_bytes(flags, "little", signed=True) == got, "flags read"
        dates[packed] = got
    return {p: dates[p] for p in DATE_VECTORS}, len(dates)


def map_facts(xi):
    """Ring arm: stride, value offset, descriptors and slot order against
    the traversal reference; tree arm: the iterator's node layout and slot
    fit, with in-order runs on synthetic node images."""
    out = {}
    for va, (key, value, count, it) in MAPS.items():
        emu = emulate.Emulator(xi, va, 0x41ADC70, it, False)
        probe = emu.run((2, emulate.BUFFER, 0, 2))
        (k0, kd), (k1, _) = probe["keys"]
        (v0, vd), _ = probe["values"]
        stride, offset = k1 - k0, v0 - k0
        assert k0 == emulate.BUFFER and (kd, vd, probe["extra"][0][1]) == (key, value, count), hex(va)
        rings = 0
        for cap, head, length in reference.cases(6):
            order, _ = emulate.ring_order(emu, stride, offset, cap, head, length)
            assert order == reference.native_indices(cap, head, length), (hex(va), cap, head, length)
            rings += 1
        layout = emulate.iterator_layout(xi, it)
        tree = emulate.Emulator(xi, va, 0x41ADC70, it, True)
        fit = emulate.slot_map(tree, layout)
        runs, failures = traversal.tree_runs(tree, layout, fit)
        assert failures == 0 and emulate.tree_pairs(tree, emulate.Tree(3, layout), 3, root=0) == [], hex(va)
        assert layout["parent_idx"] == layout["len"] - 2 and fit["key_offset"] + 11 * fit["key_size"] <= \
            layout["parent_idx"], hex(va)
        slots = (layout["parent"], fit["key_offset"], fit["value_offset"], fit["value_size"], layout["len"],
                 layout["edges"])
        out[va] = {"stride": stride, "offset": offset, "key": fit["key_size"], "slots": slots,
                   "rings": rings, "runs": runs}
    return out


def implementation_checks(row, facts, source, locus, test):
    fails = []

    def const(name):
        m = re.search(rf"const {name}: usize = (0x[0-9a-f]+|\d+);", source)
        return int(m[1], 0) if m else None

    def pair(name):
        m = re.search(rf"const {name}: \(u64, usize\) = \((\d+), (0x[0-9a-f]+|\d+)\);", source)
        return (int(m[1]), int(m[2], 0)) if m else None

    if row["key"] != "ftr" or int(row["visit"], 16) != FTR or int(row["descriptor"], 16) != 0x64793F8:
        fails.append("captures row 0.3")
    if const("FTR") != int(row["compact_offset"], 16) or const("FTR_LEN") != DESCRIPTORS[0x64793F8][0]:
        fails.append("FTR offset or length")
    names = ["BOOK", "SET", "TABLE", "NAMED", "ALIASES", "WORD", None, None, "NESTED", "BYTE"]
    for i, (name, (off, _)) in enumerate(zip(names, LOOP)):
        if name and pair(name) != (i, off):
            fails.append(f"{name} {pair(name)} != {(i, off)}")
    m = re.search(r"const UNITS: \[\(u64, usize\); 2\] = \[\((\d+), (0x[0-9a-f]+)\), \((\d+), (0x[0-9a-f]+)\)\];",
                  source)
    if not m or [(int(m[1]), int(m[2], 16)), (int(m[3]), int(m[4], 16))] != [(6, LOOP[6][0]), (7, LOOP[7][0])]:
        fails.append("UNITS")
    for va, name in MAP_NAMES.items():
        m = re.search(rf"const {name}: Map = Map \{{ stride: (\w+), key: (\w+), offset: (\w+), "
                      rf"slots: \((\w+), (\w+), (\w+), (\w+), (\w+), (\w+)\) \}};", source)
        f = facts["maps"][va]
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        if got != (f["stride"], f["key"], f["offset"], *f["slots"]):
            fails.append(f"map {name} {got} != {f}")
    stride, key, count = facts["table"]
    want = {"ROWS": 8, "LEN": 0x10, "COUNT": count, "ROW": stride, "ROW_KEY": key, "VEC_PTR": 8, "VEC_LEN": 0x10,
            "LEVEL_ROW": facts["vectors"][0x3D67010], "PAIR_ROW": facts["vectors"][0x3D68390]}
    for k, v in want.items():
        if const(k) != v:
            fails.append(f"{k} {const(k)} != {v}")
    if facts["vectors"][0x3D66E80] != facts["vectors"][0x3D68390]:
        fails.append("history vector stride")
    # Call wiring that follows the lane facts.
    for needle in (
            "sink.quad(&p(0), b, 0x68);",
            "vector(sink, &at(&p(1), 0), &b[0..0x18], LEVEL_ROW,",
            "s.unit(&at(q, 0), e, 0x20);\n        s.quad(&at(q, 1), e, 0);\n        s.qword(&at(q, 2), e, 0x28);",
            "vector(sink, &at(&p(1), 1), &b[0x18..0x30], PAIR_ROW, allocations, pair)?;",
            "sink.qword(&p(2), b, 0x88);", "sink.qword(&p(3), b, 0x90);", "sink.put(&p(4), &b[0x98..0xac]);",
            "map(sink, &prices, &b[0x48..0x68], &PRICES,",
            "vector(sink, &at(&p(6), 0), &b[0x30..0x48], PAIR_ROW, allocations, pair)?;",
            "sink.put(&p(7), &b[0xac..0xad]);",
            "sink.option(&p(0), u32::from(r[0xc4]), |s, q| s.put(q, &r[0xc5..0xd9]))?;",
            "let tag = u32::from_le_bytes(r[0..4].try_into().unwrap());",
            "let v = &r[8..0x80];", "s.qword(&at(q, 1), v, 0x20);",
            "let some = v[0x68..0x6c] != [0; 4];", "band(s, q, &v[0x28..0x70])", "s.qword(&at(q, 3), v, 0x70);",
            "sink.quad(&at(path, 0), b, 0);\n    sink.quad(&at(path, 1), b, 0x20);\n    sink.date(&at(path, 2), b, 0x40);",
            "map(sink, &shares, &r[0x80..0xa0], &SHARES,",
            "let some = r[0xc0..0xc4] != [0; 4];\n    sink.tagged(&p(3), some, |s, q| s.date(q, r, 0xc0));",
            "map(sink, &epochs, &r[0xa0..0xc0], &EPOCHS,",
            "s.qword(&at(&q, 0), v, 0);\n        for i in 1..6 {\n            s.unit(&at(&q, i), v, 8 * i as usize);",
            "sink.string(&p(0), &v[0..0x18], allocations)?;\n    sink.qword(&p(1), v, 0x38);",
            "map(sink, &stamps, &v[0x18..0x38], &STAMPS,",
            "s.clock(&at(&at(&stamps, 1), 0), value, 0);",
            "sink.qword(&p(3), v, 0x40);\n    sink.qword(&p(4), v, 0x48);",
            "s.put(&[i, 1], &v[..20]);",
            "map(s, &[i, 1], &v[..32], &INNER, allocations,", "s.unit(&[i, 1, 1], value, 0);",
            "self.put(path, &s[0x10..0x18]);\n        self.put(path, bytes);",
            "fn pair(sink: &mut Sink, path: &[u64], b: &[u8]) {\n    sink.qword(&at(path, 0), b, 0);\n"
            "    sink.qword(&at(path, 1), b, 8);",
            "sink.put(&at(path, 1), &field[VEC_LEN..VEC_LEN + 8]);",
            "sink.put(&at(path, 2), &map[24..32]);",
            "let set = address_sets::subtree(&b[SET.1..SET.1 + 24], nodes)?;",
            "if tag > 1 {\n            return None;"):
        if needle not in source:
            fails.append(f"wiring: {needle[:60]!r}")
    if "self.qword(&at(path, i), b, off + 8 * i as usize);" not in source:
        fails.append("quad")
    m = re.search(r"let mut year = i64::from\(packed as i32 >> 13\) - 1;\n"
                  r"    let ordinal = i64::from\(\(packed >> 4\) & 0x1ff\);", source)
    if not m or "(days + ((year * 1461) >> 2) - hundreds + (hundreds >> 2) + ordinal) as i32" not in source \
            or "days -= cycles * 146_097;" not in source or "let cycles = 1 + (-year) / 400;" not in source:
        fails.append("date writer")
    vectors = re.search(r"const DATES: \[\(u32, i32\); 6\] = \[(.*?)\];", test, re.S)
    pairs = [(int(a, 16), int(b)) for a, b in re.findall(r"\((0x[0-9a-f]+), (-?\d+)\)", vectors[1])] if vectors else []
    if pairs != list(facts["dates"].items()):
        fails.append(f"test DATES {pairs}")
    if "children[3] = locus_ftr::subtree(\n        &image[locus_ftr::FTR..locus_ftr::FTR + locus_ftr::FTR_LEN],\n" \
            "        nodes,\n        allocations,\n    );" not in locus:
        fails.append("locus child 3 wiring")
    return fails


def controls(image, rel, row, facts, texts):
    caught = total = 0
    for slot in (0x64793F8 + 0x18, 0x6478930 + 0x18, 0x6493138 + 0x18, 0x6478820 + 0x18, 0x6477A70 + 0x18,
                 0x64759F8 + 0x18, 0x6476BE8 + 0x20, 0x64DF5F8, 0x648E5E8, 0x6478E08 + 0x18):
        wrong = dict(rel)
        wrong[slot] = wrong.get(slot, 0) + 0x10
        total += 1
        caught += bool(binary_facts(image, wrong))
    _, _, body = image.decode(FTR)
    lea158 = next(i.address for i in body if re.fullmatch(r"lea \w+, \[rdi \+ 0x158\]", text(i)))
    _, _, body = image.decode(0x3D223E0)
    lea_c4 = next(i.address for i in body if re.fullmatch(r"lea \w+, \[rdi \+ 0xc4\]", text(i)))
    for va, owner, old, new in (
            (lea158, FTR, 0x58, 0x50),            # Address set field
            (0x3D24FAA, FTR, 0x0A, 0x0B),         # 10 children
            (lea_c4, 0x3D223E0, 0xC4, 0xC5),      # byte option field
            (0x37B95D2, 0x37B95C0, 0x01, 0x02),   # wrapper arity
            (0x4514477, 0x4514470, 0x01, 0x02)):  # byte tag value
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel))
    xi = X.load_image()
    # Executed controls: a table stride edit (add rbp, 0xf0) and an ordinal
    # mask edit (and ecx, 0xff) are caught by the executed checks.
    for name, run in (
            ("table stride", lambda: table_facts_patched(xi, {0x46A1BE0 + 3: 0xF0, 0x46A1BE0 + 4: 0x00})),
            ("date ordinal mask", lambda: date_patched(xi))):
        total += 1
        try:
            run()
        except (AssertionError, X.Halt):
            caught += 1
    for target, old, new in (
            ("rust", "pub(super) const FTR: usize = 0x7d8;", "pub(super) const FTR: usize = 0x7e0;"),
            ("rust", "const SET: (u64, usize) = (1, 0x158);", "const SET: (u64, usize) = (1, 0x150);"),
            ("rust", "const ROW_KEY: usize = 0xe8;", "const ROW_KEY: usize = 0xd0;"),
            ("rust", "const LEVEL_ROW: usize = 0x30;", "const LEVEL_ROW: usize = 0x28;"),
            ("rust", "slots: (0, 8, 0xe4, 12, 0x16a, 0x170)", "slots: (0, 8, 0xe0, 12, 0x16a, 0x170)"),
            ("rust", "const ALIAS_MAP: Map = Map { stride: 0x30, key: 24, offset: 0x18,",
             "const ALIAS_MAP: Map = Map { stride: 0x30, key: 20, offset: 0x18,"),
            ("rust", "const STAMPS: Map = Map { stride: 0x20, key: 20, offset: 0x14,",
             "const STAMPS: Map = Map { stride: 0x20, key: 20, offset: 0x18,"),
            ("rust", "sink.qword(&p(2), b, 0x88);", "sink.qword(&p(2), b, 0x90);"),
            ("rust", "let some = v[0x68..0x6c] != [0; 4];", "let some = v[0x40..0x44] != [0; 4];"),
            ("rust", "sink.option(&p(0), u32::from(r[0xc4]), |s, q| s.put(q, &r[0xc5..0xd9]))?;",
             "sink.option(&p(0), u32::from(r[0xc4]), |s, q| s.put(q, &r[0xc4..0xd8]))?;"),
            ("rust", "s.unit(&at(q, 0), e, 0x20);", "s.qword(&at(q, 0), e, 0x20);"),
            ("rust", "    sink.qword(&at(path, 0), b, 0);\n    sink.qword(&at(path, 1), b, 8);",
             "    sink.qword(&at(path, 0), b, 8);\n    sink.qword(&at(path, 1), b, 0);"),
            ("rust", "let ordinal = i64::from((packed >> 4) & 0x1ff);", "let ordinal = i64::from((packed >> 3) & 0x1ff);"),
            ("test", "(0xfd0645, 738985)", "(0xfd0645, 738986)"),
            ("locus", "children[3] = locus_ftr::subtree", "children[2] = locus_ftr::subtree")):
        t = dict(texts)
        assert t[target].count(old) == 1, old
        t[target] = t[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(row, facts, t["rust"], t["locus"], t["test"]))
    return caught, total


def table_facts_patched(xi, patches):
    """table_facts with patched code bytes (mutation control)."""
    global Run
    original = Run

    class Patched(original):
        def __init__(self, xi, _=None):
            super().__init__(xi, patches)
    Run = Patched
    try:
        return table_facts(xi)
    finally:
        Run = original


def date_patched(xi):
    """The executed date check rejects a writer whose ordinal mask is 0xff."""
    r = Run(xi, {0x141BDEA + 3: 0x00})
    packed = 0xFD36D2
    src, node, vec, buf = H + 0x40, H + 0x100, H + 0x200, H + 0x400
    r.m.memory.put_bytes(src, packed.to_bytes(4, "little"))
    r.put(node, 1 << 63, vec)
    r.put(vec, 64, buf, 0)
    r.m.run(DATE, {X.RDI: src, X.RSI: node})
    got = int.from_bytes(r.m.memory.bytes_at(buf, 4), "little", signed=True)
    assert got == days_from_ce(packed)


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
        print(f"PASS: {'upstream' if item in UPSTREAM else 'shared ring_maps reader'} {item}/verify.py")
    with CAPTURES.open(newline="") as f:
        rows = {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}
    rel = relative_relocations(image.data)
    fails = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} slots, {len(THUNKS)} thunks, {len(CREATES)} "
          f"constructors, {len(TAG_TUPLES)} tag tuples, {len(LOOP_SITES) + sum(map(len, SITES.values()))} "
          f"instruction sites, {len(ZERO)} zero-sized visitors")
    print("PASS: field loop 0x3d24e80: 10 children: " + ", ".join(f"+{o:#x}:{d:#x}" for o, d in LOOP))
    print(f"PASS: {len(GROUPS)} group visitors: lanes recovered from stack stores; {len(OPTIONS)} option visitors "
          f"(byte tag 1 at +1, dword tag 1 at +8, two nonzero-date niches at +0)")
    xi = X.load_image()
    facts = {}
    items = runner_facts(xi)
    print(f"PASS: executed {len(RUNNERS)} lane runners ({', '.join(f'{r:#x}/{a}' for r, a in RUNNERS.items())}): "
          f"lane k -> child k, created by its first item, every item visited in order; wrong arity -> 3, no calls "
          f"({sum(items.values())} items)")
    facts["vectors"] = vector_facts(xi)
    print("PASS: executed vector visitors " + ", ".join(f"{v:#x} (stride {s:#x}, element {VECTORS[v][1]:#x})"
                                                         for v, s in facts["vectors"].items())
          + ": elements to lane 0, stored length to lane 1 (0x6479f20)")
    facts["table"] = table_facts(xi)
    print("PASS: executed table 0x46a1ac0: stride 0x100, Address key +0xe8 (0x648f6f8), record +0 (0x6493138), "
          "count word +0x30 (0x648f680)")
    wrapper_facts(xi)
    print("PASS: executed wrappers 0x37b95c0 (0x3d66de0/0x3d66e80) and 0x3d26730 (0x3d5e820/0x3d5e950): "
          "one-child node, inner visitor on child 0; arity 2 -> 3")
    facts["dates"], n = leaf_facts(xi)
    print(f"PASS: executed leaf writers: qword, binary64 (8 bytes), byte (1), Address 0x141b9b0 (20); date "
          f"0x141bdb0 equals num_days_from_ce on {n} packed values and ignores the 4 flag bits; test vectors "
          + ", ".join(f"{p:#x}->{d}" for p, d in facts["dates"].items()))
    facts["maps"] = map_facts(xi)
    for va, f in facts["maps"].items():
        print(f"PASS: map {va:#x}: stride {f['stride']:#x}, key {f['key']}, value +{f['offset']:#x}, iterator "
              f"{MAPS[va][3]:#x} slots {tuple(hex(x) for x in f['slots'])}; {f['rings']} ring layouts, "
              f"{f['runs']} in-order tree runs")
    for va in (FTR, *GROUPS, *OPTIONS, *MAPS, *VECTORS, 0x46A1AC0, 0x37B95C0, 0x3D26730, DATE, *RUNNERS):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    texts = {"rust": RUST.read_text(), "locus": LOCUS.read_text(), "test": TEST.read_text()}
    fails = implementation_checks(rows["0.3"], facts, texts["rust"], texts["locus"], texts["test"])
    assert not fails, fails
    print("PASS: Rust offsets, map strides/keys/value offsets/tree slots, table and vector geometry, call wiring, "
          "date formula, test date vectors and child 3 wiring match the binary facts")
    caught, total = controls(image, rel, rows["0.3"], facts, texts)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_ftr", "--test", "checkpoint_locus", "--test", "checkpoint_locus_blp",
               "--test", "checkpoint_locus_ust", "--test", "checkpoint_locus_uac", "--test", "checkpoint_locus_vlt",
               "--test", "checkpoint_locus_uar", "--test", "checkpoint_locus_msc", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_ftr, checkpoint_locus, checkpoint_locus_blp, checkpoint_locus_ust, "
              "checkpoint_locus_uac, checkpoint_locus_vlt, checkpoint_locus_uar, checkpoint_locus_msc and "
              "checkpoint_root tests")


if __name__ == "__main__":
    main()
