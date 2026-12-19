"""Bind the hl-node reader of Locus child 12 (vlt) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, re-derives both map visitor templates (vaults and their
followers) with the tracker traversal analyser, executes the two tree
iterators' layout probes, reads the child lists of the five struct
visitors from their stores, checks the enum, status and Address set
writers, descriptors and relocation slots at exact sites, binds the Rust
constants and layouts to those facts and applies mutation controls. With
--cargo it also runs the hl-node tests.
"""

import argparse
import copy
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path(__file__).resolve().parents[3]
ITEMS = ROOT / "research/work-items"
TRAVERSAL = ITEMS / "RE-009-node115-tracker-map-traversal"
sys.path[:0] = [str(TRAVERSAL), str(ROOT / "tools")]
from verify import Image, analyse, OTHER_RUNNER, text  # noqa: E402
from freeze_snapshot_115 import read_va, relative_relocations  # noqa: E402
import emulate  # noqa: E402
import x86_115  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_vlt.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
TREES = ROOT / "src/hl-node/src/checkpoint_root/ring_maps/trees.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)

VLT_VISITOR, FOLLOWER_VISITOR = 0x3C64570, 0x3C4F3B0
VAULT, FOLLOWER, OWNERSHIP, SHARES, LEDGER = 0x44E6290, 0x44E79B0, 0x44E78E0, 0x46F5490, 0x47126A0
ENUM, STATUS, STATUS_NEW, SET, QUS_SET, UNIT = 0x44E9A00, 0x43D1450, 0x43D1400, 0x450FFC0, 0x4511E20, 0x41D6980
STRING, BYTE, F64 = 0x141B610, 0x1419D40, 0x1419900
ITERATORS = {VLT_VISITOR: 0x37C7F00, FOLLOWER_VISITOR: 0x37C2A90}
RUNNERS = {VAULT: (None, 13), FOLLOWER: (0x41AD9A0, 4), OWNERSHIP: (0x41AE280, 2),
           SHARES: (0x41AE280, 2), LEDGER: (0x41AE280, 2)}

# descriptor: (size at +8, visit at +0x18, create at +0x20)
DESCRIPTORS = {
    0x6479510: (32, VLT_VISITOR, 0x3B83660),   # Locus vlt (captures row 0.12)
    0x6477BD8: (20, 0x150D9E0, 0x150D9D0),     # vault key: Address thunk
    0x6477C00: (184, VAULT, 0x44E6200),        # vault value
    0x6473FF8: (8, 0x14199B0, 0x14196D0),      # map count
    0x6488430: (24, STRING, 0x141B600),        # name, description
    0x648C850: (12, 0x3D5E950, 0x3D5E820),     # clocks
    0x64884D0: (20, 0x41F8050, 0x43025F0),     # vault_user, leader
    0x648C878: (32, FOLLOWER_VISITOR, 0x3C4D910),  # user_states
    0x648C8A0: (8, F64, 0x14196D0),            # commission; follower ownership
    0x64884F8: (1, BYTE, 0x14193F0),           # three bools
    0x648C8C8: (8, 0x1603EC0, 0x1603EB0),      # lockup: thunk to slot 0x64df4d0
    0x648C8F0: (32, ENUM, 0x43D1610),          # relationship
    0x648C918: (1, STATUS, STATUS_NEW),        # status
    0x6476BC0: (20, 0x41F8050, 0x43025F0),     # follower key
    0x6476D78: (48, FOLLOWER, 0x44E7950),      # follower value
    0x648CDB8: (16, OWNERSHIP, 0x43D1610),     # follower +0
    0x648CDE0: (8, LEDGER, 0x46F53F0),         # follower +0x10
    0x648CD90: (8, SHARES, 0x46F5440),         # ownership +8
    0x64828C8: (8, 0x14199B0, 0x14196D0),      # shares qword
    0x6484D08: (8, 0x14199B0, 0x14196D0),      # ledger qword
    0x6484B28: (0, UNIT, 0x41AD060),           # zero-sized unit
    0x648D060: (24, SET, 0x45070A0),           # Parent payload: Address set
    0x6488138: (8, 0x14199B0, 0x14196D0),      # relationship tag
    0x648E3D0: (20, 0x150D9E0, 0x150D9D0),     # member (0x450ffc0)
    0x648E538: (20, 0x41F8050, 0x43025F0),     # member (0x4511e20, qus)
}
SLOTS = {0x64DF600: 0x141B9B0, 0x64DF4D0: F64, 0x64DF538: 0x14199B0, 0x64DF560: 0x14196D0}
THUNKS = {0x150D9E0: 0x64DF600, 0x41F8050: 0x64DF600, 0x1603EC0: 0x64DF4D0}

# Struct visitors: (field offset, descriptor) per child, in visit order.
CHILDREN = {
    VAULT: [(0x20, 0x6488430), (0x38, 0x6488430), (0x80, 0x648C850), (0x8C, 0x64884D0),
            (0xA0, 0x64884D0), (0x50, 0x648C878), (0x70, 0x648C8A0), (0xB4, 0x64884F8),
            (0x78, 0x648C8C8), (0xB5, 0x64884F8), (0x0, 0x648C8F0), (0xB6, 0x64884F8),
            (0xB7, 0x648C918)],
    FOLLOWER: [(0x0, 0x648CDB8), (0x10, 0x648CDE0), (0x18, 0x648C850), (0x24, 0x648C850)],
    OWNERSHIP: [(0x0, 0x648C8A0), (0x8, 0x648CD90)],
    SHARES: [(0x0, 0x64828C8), (0x8, 0x6484B28)],
    LEDGER: [(0x0, 0x6484D08), (0x8, 0x6484B28)],
}
MAP_DESCRIPTORS = {VLT_VISITOR: (0x6477BD8, 0x6477C00, 0x6473FF8),
                   FOLLOWER_VISITOR: (0x6476BC0, 0x6476D78, 0x6473FF8)}

SITES = {
    VAULT: {0x44E63E9: "cmp qword ptr [rsi + 0x10], 0xd"},
    ENUM: {
        0x44E9A05: "mov rax, qword ptr [rdi]",
        0x44E9A08: "test rax, rax",
        0x44E9A0D: "cmp eax, 1",
        0x44E9A16: "mov qword ptr [rsp + 8], 1",
        0x44E9A2E: "cmp qword ptr [rsi + 0x10], 2",
        0x44E9A47: "lea rbx, [rcx + 0x18]",
        0x44E9A5E: "@64df560",
        0x44E9A6E: "mov qword ptr [rsp + 8], 0",
        0x44E9A97: "lea rbx, [rcx + 0x18]",
        0x44E9AAE: "@64df560",
        0x44E9AD5: "@64df538",
        0x44E9AE1: "add rdi, 8",
        0x44E9AE5: "mov qword ptr [rsp + 8], 2",
        0x44E9AEE: "mov qword ptr [rsp + 0x10], 0",
        0x44E9AF7: "mov qword ptr [rsp + 0x18], rdi",
        0x44E9AFC: "@648d060",
        0x44E9B08: "mov qword ptr [rsp + 0x28], 1",
        0x44E9B11: "lea rax, [rsp + 8]",
        0x44E9B1B: "@6488138",
        0x44E9B32: "call 0x41aed60",
    },
    STATUS: {
        0x43D145F: "cmp byte ptr [rdi], 1",
        0x43D1464: "mov qword ptr [rsp], 1",
        0x43D1477: "cmp qword ptr [rsi + 0x10], 0",
        0x43D1492: "@64df560",
        0x43D14A2: "mov qword ptr [rsp], 0",
        0x43D14CC: "@64df560",
        0x43D14F1: "@64df538",
    },
    STATUS_NEW: {
        0x43D1404: "mov edi, 0x18",
        0x43D1421: "mov qword ptr [rbx], 1",
        0x43D142C: "mov qword ptr [rbx + 0x10], 1",
    },
    UNIT: {0x41D6980: "xor eax, eax", 0x41D6982: "cmp rax, qword ptr [rsi]",
           0x41D6985: "seto al", 0x41D6988: "shl al, 2", 0x41D698B: "ret"},
    STRING: {0x141B618: "mov rax, qword ptr [rsi + 8]", 0x141B61C: "mov rsi, qword ptr [rdi + 8]",
             0x141B620: "mov rdx, qword ptr [rdi + 0x10]", 0x141B627: "call 0x141a8c0"},
    BYTE: {0x1419D45: "movzx ecx, byte ptr [rdi]"},
    F64: {0x1419905: "movsd xmm0, qword ptr [rdi]"},
    VLT_VISITOR: {0x3C6471B: "@6477bd8", 0x3C64722: "@6477c00", 0x3C64834: "@6473ff8"},
    FOLLOWER_VISITOR: {0x3C4F555: "@6476bc0", 0x3C4F55C: "@6476d78", 0x3C4F674: "@6473ff8"},
    0x37C7F00: {0x37C80C1: "lea rax, [rcx + rcx*4]", 0x37C80C5: "lea rax, [rdx + rax*4]",
                0x37C80C9: "add rax, 0x7f0", 0x37C80CF: "imul rcx, rcx, 0xb8",
                0x37C80D6: "add rdx, rcx", 0x37C80D9: "add rdx, 8"},
    0x37C2A90: {0x37C2C61: "lea rax, [rcx + rcx*4]", 0x37C2C65: "lea rax, [rsi + rax*4]",
                0x37C2C69: "add rax, 0x218", 0x37C2C6F: "lea rdx, [rcx + rcx*2]",
                0x37C2C73: "shl rdx, 4", 0x37C2C77: "add rdx, rsi"},
}
# Return blocks give (keys, key step, values, value width) for each iterator.
TREE_SLOTS = {0x37C7F00: (0x7F0, 0, 8, 0xB8), 0x37C2A90: (0x218, 0, 0, 0x30)}


def rip(ins):
    return ins.address + ins.size + ins.disp


def struct_children(body, runner):
    """(field offset, descriptor) pairs stored to the stack before the
    runner call, from lea/add/mov register tracking on rdi and rip."""
    regs = {"rdi": ("field", 0)}
    stores = {}
    calls = []
    for i in body:
        t = text(i)
        m = re.fullmatch(r"lea (\w+), \[rdi \+ (0x[0-9a-f]+|\d+)\]", t)
        if m:
            regs[m[1]] = ("field", int(m[2], 0))
            continue
        m = re.fullmatch(r"lea (\w+), \[rip [+-] 0x[0-9a-f]+\]", t)
        if m:
            regs[m[1]] = ("desc", rip(i))
            continue
        m = re.fullmatch(r"add rdi, (0x[0-9a-f]+|\d+)", t)
        if m and regs.get("rdi", (None,))[0] == "field":
            regs["rdi"] = ("field", regs["rdi"][1] + int(m[1], 0))
            continue
        m = re.fullmatch(r"mov qword ptr \[rsp \+ (0x[0-9a-f]+|\d+)\], (\w+)", t)
        if m and m[2] in regs:
            stores[int(m[1], 0)] = regs[m[2]]
            continue
        m = re.fullmatch(r"mov (\w+), (\w+)", t)
        if m and m[2] in regs:
            regs[m[1]] = regs[m[2]]
            continue
        # Any other write to a register forgets what it held.
        m = re.match(r"\w+ (\w+)(?:,|$)", t)
        if m:
            regs.pop(m[1], None)
        if t.startswith("call "):
            calls.append(t)
    fields = sorted(k for k, v in stores.items() if v[0] == "field")
    pairs = []
    for at in fields:
        d = stores.get(at + 8)
        if d and d[0] == "desc":
            pairs.append((stores[at][1], d[1]))
    return pairs, calls


def canonical(lines):
    """Renumber jump labels by first appearance."""
    names = {}
    out = []
    for line in map(str, lines):
        out.append(re.sub(r"L\d+", lambda m: names.setdefault(m[0], f"L{len(names)}"), line))
    return out


def normalized(image, rel, start):
    end, _, body = image.decode(start)
    out = []
    for i in body:
        t = text(i)
        if "[rip " in t:
            target = rip(i)
            t = t.split("[")[0] + f"@{target:#x}"
            if i.mnemonic in ("call", "jmp"):
                t += f"->{rel.get(target, 0):#x}"
        elif i.mnemonic.startswith("j") or i.mnemonic == "call":
            try:
                target = int(i.op_str, 16)
                t = f"{i.mnemonic} " + (f"+{target - start:#x}" if start <= target < end else f"{target:#x}")
            except ValueError:
                pass
        out.append(t)
    return out


def binary_facts(image, rel):
    """Return (failures, facts) for one data image and relocation view."""
    fails = []
    facts = {}

    def expect(cond, what):
        if not cond:
            fails.append(what)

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
    for va, sites in SITES.items():
        _, _, body = image.decode(va)
        by_va = {i.address: i for i in body}
        for site, want in sites.items():
            i = by_va.get(site)
            if i is None:
                fails.append(f"{site:#x} not an instruction")
                continue
            ok = ("[rip " in text(i) and rip(i) == int(want[1:], 16)) if want.startswith("@") else text(i) == want
            expect(ok, f"{site:#x}: {text(i)} != {want}")
    # Struct visitors: child lists from their stores, one runner call each.
    for va, (runner, count) in RUNNERS.items():
        _, _, body = image.decode(va)
        pairs, calls = struct_children(body, runner)
        expect(pairs == CHILDREN[va], f"{va:#x} children {[(hex(a), hex(b)) for a, b in pairs]}")
        expect(len(pairs) == count, f"{va:#x} child count")
        if va != VAULT:
            expect(calls == [f"call {runner:#x}"], f"{va:#x} runner {calls}")
    facts["vault_children"] = CHILDREN[VAULT]
    facts["follower_children"] = CHILDREN[FOLLOWER]
    # Map visitors: shared traversal template, stride, value offset.
    templates = json.loads((TRAVERSAL / "records.json").read_text())["templates"]
    for va, iterator in ITERATORS.items():
        bound, dispatch, loop = analyse(image, va, OTHER_RUNNER)
        expect(canonical(dispatch) == canonical(templates["dispatch"])
               and canonical(loop) == canonical(templates["loop"]), f"{va:#x} map template")
        expect(bound["tree_iterator"] == f"{iterator:#x}", f"{va:#x} tree iterator")
        expect(len(bound["runner_calls"]) == 1, f"{va:#x} runner call")
        facts[f"{va:#x}"] = (int(bound["stride"], 16), int(bound["value_offset"], 16))
    # The Parent payload's Address set visitor is the qus visitor's twin:
    # only the member descriptor differs, and both members are thunks to
    # the same 20-byte writer slot.
    a, b = normalized(image, rel, SET), normalized(image, rel, QUS_SET)
    diff = [(x, y) for x, y in zip(a, b) if x != y]
    expect(len(a) == len(b) and diff == [("lea rax, @0x648e3d0", "lea rax, @0x648e538")], f"set twin {diff}")
    return fails, facts


def tree_layouts():
    """Execute the iterators' layout probes (parent, parent edge, length,
    edges) on the loaded #115 image."""
    xi = x86_115.load_image()
    out = {}
    for iterator in ITERATORS.values():
        lay = emulate.iterator_layout(xi, iterator)
        keys, _, values, width = TREE_SLOTS[iterator]
        out[iterator] = (lay["parent"], keys, values, width, lay["len"], lay["edges"], lay["parent_idx"])
    return out


def rust_constants(source):
    def const(name):
        return int(re.search(rf"const {name}: (?:usize|u64) = (0x[0-9a-f]+|\d+);", source)[1], 0)
    return {k: const(k) for k in ("VLT", "ROW", "NAME", "DESCRIPTION", "CREATE_TIME", "VAULT_USER", "LEADER",
                                  "USER_STATES", "COMMISSION", "IS_CLOSED", "LOCKUP", "ALLOW_DEPOSITS",
                                  "RELATIONSHIP", "ALWAYS_CLOSE", "STATUS", "FOLLOWER_ROW", "PARENT")}


ORDER = ("NAME", "DESCRIPTION", "CREATE_TIME", "VAULT_USER", "LEADER", "USER_STATES", "COMMISSION",
         "IS_CLOSED", "LOCKUP", "ALLOW_DEPOSITS", "RELATIONSHIP", "ALWAYS_CLOSE", "STATUS")


def implementation_checks(rows, facts, layouts, source, locus, trees):
    fails = []
    c = rust_constants(source)
    row = rows["0.12"]
    if row["key"] != "vlt" or int(row["visit"], 16) != VLT_VISITOR or int(row["descriptor"], 16) != 0x6479510:
        fails.append("captures row 0.12")
    stride, value = facts[f"{VLT_VISITOR:#x}"]
    fstride, fvalue = facts[f"{FOLLOWER_VISITOR:#x}"]
    want = {"VLT": int(row["compact_offset"], 16), "ROW": stride, "FOLLOWER_ROW": fstride, "PARENT": 2}
    want.update({name: off for name, (off, _) in zip(ORDER, facts["vault_children"])})
    for k, v in want.items():
        if c[k] != v:
            fails.append(f"{k} {c[k]:#x} != {v:#x}")
    if value != 0x18 or fvalue != 0x18:
        fails.append("map value offsets")
    # Rust visit order: the finish() group lists the columns in ORDER.
    body = source[source.index("fn finish(self) -> ReductionNode {\n        group([\n            self.name"):]
    names = re.findall(r"self\.(\w+)\.finish\(\)", body[:body.index("])\n    }")])
    if [n.upper().replace("FOLLOWERS", "USER_STATES") for n in names] != list(ORDER):
        fails.append(f"column order {names}")
    if "children[12] = locus_vlt::subtree(&image[locus_vlt::VLT..locus_vlt::VLT + 32], allocations);" not in locus:
        fails.append("locus child 12 wiring")
    if "ring_maps::project(12, field, ROW, allocations" not in source \
            or "ring_maps::entries(field, FOLLOWER_ROW, allocations" not in source:
        fails.append("shared ring/tree map reader")
    rust_layouts = {int(k): tuple(int(x, 0) for x in v.split(", "))
                    for k, v in re.findall(r"^ +(\d+) => \(([^)]*)\),$", trees, re.M)}
    for (strd, iterator) in ((stride, 0x37C7F00), (fstride, 0x37C2A90)):
        parent, keys, values, width, length, edges, parent_idx = layouts[iterator]
        # trees.rs: (parent, keys, values, value width, length, edges).
        if rust_layouts.get(strd) != (parent, keys, values, width, length, edges) \
                or parent_idx != length - 2 or width != strd - 0x18:
            fails.append(f"tree layout {strd}: {rust_layouts.get(strd)}")
    return fails


def table():
    with CAPTURES.open(newline="") as f:
        return {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}


def file_offset(image, va):
    for s in image.sections:
        if s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
            return s["offset"] + va - s["address"]
    raise KeyError(hex(va))


def patched(image, va, owner, old, new):
    """Copy of the image with one immediate/displacement byte changed."""
    _, _, body = image.decode(owner)
    ins = next(i for i in body if i.address == va)
    k = bytes(ins.bytes).rindex(bytes([old]))
    clone = copy.copy(image)
    data = bytearray(image.data)
    data[file_offset(image, va) + k] = new
    clone.data = bytes(data)
    return clone


def controls(image, rel, rows, facts, layouts, source, locus, trees):
    caught = total = 0
    for slot, delta in ((0x6479510 + 0x18, 0x10), (0x6477C00 + 0x18, 0x10), (0x648C8F0 + 0x18, 0x10),
                        (0x648C918 + 0x18, 0x10), (0x6484B28 + 0x18, 0x10), (0x648D060 + 0x18, 0x10),
                        (0x64DF600, 0x10), (0x64DF4D0, 0x10)):
        wrong = dict(rel)
        wrong[slot] += delta
        total += 1
        caught += bool(binary_facts(image, wrong)[0])
    # Swapped vault field offsets (name/create_time), status compare,
    # enum child, Parent tag, follower clock offset.
    for va, owner, old, new in ((0x44E62C4, VAULT, 0x80, 0x88), (0x44E62A1, VAULT, 0x20, 0x28),
                                (0x43D145F, STATUS, 1, 2), (0x44E9A47, ENUM, 0x18, 0x30),
                                (0x44E9AE5, ENUM, 2, 3), (0x44E79F5, FOLLOWER, 0x24, 0x28),
                                (0x37C80C9, 0x37C7F00, 0xF0, 0xF8)):
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel)[0])
    for old, new, target in (("const VLT: usize = 0xa18;", "const VLT: usize = 0xa38;", "rust"),
                             ("const ROW: usize = 0xd0;", "const ROW: usize = 0xc8;", "rust"),
                             ("const LOCKUP: usize = 0x78;", "const LOCKUP: usize = 0x70;", "rust"),
                             ("const STATUS: usize = 0xb7;", "const STATUS: usize = 0xb6;", "rust"),
                             ("const FOLLOWER_ROW: usize = 0x48;", "const FOLLOWER_ROW: usize = 0x40;", "rust"),
                             ("const PARENT: u64 = 2;", "const PARENT: u64 = 1;", "rust"),
                             ("            self.is_closed.finish(),\n            self.lockup.finish(),",
                              "            self.lockup.finish(),\n            self.is_closed.finish(),", "rust"),
                             ("children[12] = locus_vlt::subtree", "children[11] = locus_vlt::subtree", "locus"),
                             ("208 => (0, 0x7f0, 8, 0xb8, 0x8ce, 0x8d0),", "208 => (0, 0x7f0, 8, 0xb8, 0x8cc, 0x8d0),", "trees"),
                             ("72 => (0x210, 0x218, 0, 48, 0x2f6, 0x2f8),", "72 => (0x210, 0x218, 0, 48, 0x2f6, 0x2f0),", "trees")):
        texts = {"rust": source, "locus": locus, "trees": trees}
        assert texts[target].count(old) == 1, old
        texts[target] = texts[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(rows, facts, layouts, texts["rust"], texts["locus"], texts["trees"]))
    return caught, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo", action="store_true", help="also run the hl-node tests")
    args = parser.parse_args()
    image = Image()
    image.md.detail = True
    assert hashlib.sha256(image.data).hexdigest() == SHA
    print(f"PASS: authenticated node #115 {SHA} ({len(image.data):,} bytes)")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for item in UPSTREAM:
        run = subprocess.run([sys.executable, "-B", str(ITEMS / item / "verify.py")],
                             cwd=ROOT, env=env, capture_output=True, text=True)
        assert run.returncode == 0, f"{item}: {run.stdout}{run.stderr}"
        print(f"PASS: upstream {item}/verify.py")
    rows = table()
    rel = relative_relocations(image.data)
    fails, facts = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} relocation slots, {len(THUNKS)} thunks and "
          f"{sum(map(len, SITES.values()))} instruction sites in {len(SITES)} FDE bodies")
    for va in ITERATORS:
        stride, value = facts[f"{va:#x}"]
        print(f"PASS: map visitor {va:#x}: shared traversal template, stride {stride:#x}, value +{value:#x}, "
              f"tree iterator {ITERATORS[va]:#x}")
    for va, (runner, count) in RUNNERS.items():
        how = f"via {runner:#x}" if runner else "in its own create/visit loop"
        print(f"PASS: struct visitor {va:#x}: {count} children {how}: "
              + ", ".join(f"+{off:#x}:{desc:#x}" for off, desc in CHILDREN[va]))
    print(f"PASS: Address set visitor {SET:#x} equals qus visitor {QUS_SET:#x} outside its member descriptor")
    layouts = tree_layouts()
    for iterator, (parent, keys, values, width, length, edges, parent_idx) in layouts.items():
        print(f"PASS: tree iterator {iterator:#x} (executed): parent +{parent:#x}, keys +{keys:#x}+20*i, values "
              f"+{values:#x}+{width:#x}*i, parent edge +{parent_idx:#x}, length +{length:#x}, edges +{edges:#x}")
    for va in (VLT_VISITOR, FOLLOWER_VISITOR, VAULT, FOLLOWER, OWNERSHIP, SHARES, LEDGER, ENUM, STATUS, SET,
               0x37C7F00, 0x37C2A90):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    source, locus, trees = RUST.read_text(), LOCUS.read_text(), TREES.read_text()
    fails = implementation_checks(rows, facts, layouts, source, locus, trees)
    assert not fails, fails
    print("PASS: Rust offsets, column order, child 12 wiring and both tree layouts match the binary facts")
    caught, total = controls(image, rel, rows, facts, layouts, source, locus, trees)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_vlt", "--test", "checkpoint_locus_msc", "--test",
               "checkpoint_locus_uar", "--test", "checkpoint_locus", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_vlt, checkpoint_locus_msc, checkpoint_locus_uar, "
              "checkpoint_locus and checkpoint_root tests")


if __name__ == "__main__":
    main()
