"""Bind the hl-node reader of Locus child 7 (uaR) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, re-derives the map visitor template with the tracker traversal
analyser, checks the value visitor, enum writer, branch constructor,
tree iterator, descriptors and relocations at exact instruction sites,
binds the Rust constants to those facts, and applies mutation controls.
With --cargo it also runs the hl-node tests.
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_uar.rs"
TREES = ROOT / "src/hl-node/src/checkpoint_root/ring_maps/trees.rs"
RING_MAPS = ROOT / "src/hl-node/src/checkpoint_root/ring_maps.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)

VISITOR, ITERATOR, VALUES, ENUM, BRANCH = 0x3C52840, 0x37C3960, 0x4510AC0, 0x3B82F10, 0x3B82EB0
JUMP_TABLE = 0x7B1CAC
ARMS = (0x3B82F2C, 0x3B82FEE, 0x3B82FAE, 0x3B82FCE, 0x3B82F4F, 0x3B83046, 0x3B83096)

# descriptor: (size word at +8, visit at +0x18, create at +0x20 or None)
DESCRIPTORS = {
    0x6479470: (None, VISITOR, 0x3B83660),   # Locus uaR (captures row 0.7)
    0x6476BC0: (20, 0x41F8050, 0x43025F0),    # map key: Address
    0x6476FD0: (24, VALUES, 0x45070A0),       # map value: enum set
    0x6473FF8: (8, 0x14199B0, 0x14196D0),     # qword leaf (map count, tag)
    0x648E448: (16, ENUM, BRANCH),            # one set record
    0x648E1F0: (8, 0x14199B0, 0x14196D0),     # per-user count
    0x6474048: (8, 0x3916050, None),          # tag 0 payload
    0x6474070: (8, 0x457D480, None),          # tag 1 payload
    0x6474020: (8, 0x4302E70, None),          # tag 2 payload
    0x6473FD0: (8, 0x457D480, None),          # tag 3 payload
}
SLOTS = {0x64DF538: 0x14199B0, 0x64DF560: 0x14196D0}
THUNKS = (0x3916050, 0x457D480, 0x4302E70)

# Exact instruction text at sites inside FDE-bounded bodies. "@X" means a
# RIP-relative operand that resolves to X.
SITES = {
    VISITOR: {
        0x3C52851: "mov rdx, qword ptr [rdi + 0x18]",
        0x3C52892: "mov rbx, qword ptr [rdi]",
        0x3C52968: "mov rcx, qword ptr [rdi + 8]",
        0x3C5296C: "mov rax, qword ptr [rdi + 0x10]",
        0x3C529EE: "@6476bc0",
        0x3C529F5: "@6476fd0",
        0x3C52A62: "lea rbp, [r13 + 0x18]",
        0x3C52A75: "call 0x37c3960",
        0x3C52B04: "@6473ff8",
        0x3C52B40: "call 0x41adc70",
    },
    VALUES: {
        0x4510AD1: "mov r13, qword ptr [rdi + 0x10]",
        0x4510B41: "mov rcx, qword ptr [rdi]",
        0x4510B63: "mov rbp, qword ptr [rdi + 8]",
        0x4510B8E: "shl r14, 4",
        0x4510B92: "add rbx, r14",
        0x4510BA5: "@648e448",
        0x4510BD7: "movzx eax, word ptr [r13 + 0xba]",
        0x4510C20: "mov r13, qword ptr [r13 + 0xc0]",
        0x4510CB0: "mov rbx, qword ptr [r13 + 0xb0]",
        0x4510CC3: "movzx r14d, word ptr [r13 + 0xb8]",
        0x4510CCE: "cmp r14w, word ptr [rbx + 0xba]",
        0x4510CE1: "lea rax, [rbx + r14*8]",
        0x4510CE5: "add rax, 0xc8",
        0x4510DE4: "@648e1f0",
        0x4510E15: "call 0x41ae280",
    },
    ENUM: {
        0x3B82F15: "mov rax, qword ptr [rdi]",
        0x3B82F18: "add rdi, 8",
        0x3B82F1C: "@7b1cac",
        0x3B82F23: "movsxd rax, dword ptr [rcx + rax*4]",
        0x3B8300C: "mov qword ptr [rsp + 0x20], rax",
        0x3B83011: "mov qword ptr [rsp + 0x28], 4",
        0x3B83024: "@6473ff8",
        0x3B8303B: "call 0x41aed60",
        0x3B830FD: "@64df538",
    },
    BRANCH: {
        0x3B82EB4: "mov edi, 0x78",
        0x3B82EDD: "mov qword ptr [rax + 0x60], rcx",
        0x3B82EE1: "mov qword ptr [rbx], 5",
        0x3B82EEC: "mov qword ptr [rbx + 0x10], 5",
    },
    ITERATOR: {
        0x37C398B: "movzx edx, word ptr [rax + 0x1ee]",
        0x37C3A60: "mov rdx, qword ptr [rax]",
        0x37C3A6F: "movzx ecx, word ptr [rax + 0x1ec]",
        0x37C3A8B: "add rax, 0x1f8",
        0x37C3AA3: "lea rax, [r8 + 0x1f0]",
        0x37C3B21: "lea rax, [rcx + rcx*4]",
        0x37C3B25: "lea rax, [rdx + rax*4]",
        0x37C3B29: "add rax, 0x110",
        0x37C3B2F: "lea rcx, [rcx + rcx*2]",
        0x37C3B33: "lea rdx, [rdx + rcx*8 + 8]",
    },
}


def arm_facts(by_va, arm):
    """(tag, payload child, payload descriptor) of one jump-table arm."""
    first = text(by_va[arm])
    tag = int(re.fullmatch(r"mov qword ptr \[rsp \+ 8\], (\d)", first)[1])
    nxt = by_va[arm].address + by_va[arm].size
    second = text(by_va[nxt])
    if second == f"mov qword ptr [rsp + 0x10], {tag}":
        # Payload arm: child index = tag, payload pointer = record + 8.
        third = by_va[nxt + by_va[nxt].size]
        assert text(third) == "mov qword ptr [rsp + 0x18], rdi"
        lea = by_va[third.address + third.size]
        assert text(lea).startswith("lea rax, [rip")
        return tag, tag, lea.address + lea.size + lea.disp
    # Unit arm: only the shared tag child of the five-entry branch.
    window = []
    at = nxt
    while len(window) < 12:
        window.append(text(by_va[at]))
        at += by_va[at].size
    assert "cmp qword ptr [rsi + 0x10], 5" in window, window
    assert "lea rbx, [rcx + 0x60]" in window, window
    return tag, None, None


def binary_facts(image, rel):
    """Return (failures, facts) for one data image and relocation view."""
    fails = []
    facts = {}

    def expect(cond, what):
        if not cond:
            fails.append(what)

    data = image.data
    for desc, (size, visit, create) in DESCRIPTORS.items():
        if size is not None:
            expect(int.from_bytes(read_va(data, desc + 8, 8), "little") == size, f"{desc:#x} size")
        expect(rel.get(desc + 0x18) == visit, f"{desc:#x} visit")
        if create is not None:
            expect(rel.get(desc + 0x20) == create, f"{desc:#x} create")
    for slot, target in SLOTS.items():
        expect(rel.get(slot) == target, f"slot {slot:#x}")
    for va, sites in SITES.items():
        _, _, body = image.decode(va)
        by_va = {i.address: i for i in body}
        for site, want in sites.items():
            i = by_va.get(site)
            if i is None:
                fails.append(f"{site:#x} not an instruction")
                continue
            if want.startswith("@"):
                ok = "[rip " in text(i) and i.address + i.size + i.disp == int(want[1:], 16)
            else:
                ok = text(i) == want
            expect(ok, f"{site:#x}: {text(i)} != {want}")
    for thunk in THUNKS:
        _, _, body = image.decode(thunk)
        expect(len(body) == 1 and text(body[0]).startswith("jmp qword ptr [rip")
               and body[0].address + body[0].size + body[0].disp == 0x64DF538, f"thunk {thunk:#x}")
    # Map visitor template, stride and value offset.
    bound, dispatch, loop = analyse(image, VISITOR, OTHER_RUNNER)
    templates = json.loads((TRAVERSAL / "records.json").read_text())["templates"]
    expect({"dispatch": dispatch, "loop": loop} == templates, "map visitor template")
    expect(bound["tree_iterator"] == f"{ITERATOR:#x}", "tree iterator")
    expect(bound["runner_calls"] == ["0x3c52b40"], "runner call")
    facts["stride"] = int(bound["stride"], 16)
    facts["value_offset"] = int(bound["value_offset"], 16)
    # Jump table: seven arms, four payload arms (child = tag), three units.
    _, _, body = image.decode(ENUM)
    by_va = {i.address: i for i in body}
    targets = []
    for k in range(len(ARMS)):
        entry = int.from_bytes(read_va(data, JUMP_TABLE + 4 * k, 4), "little", signed=True)
        targets.append(JUMP_TABLE + entry)
    expect(targets == list(ARMS), f"jump table {[hex(t) for t in targets]}")
    arms = []
    for k, target in enumerate(targets):
        try:
            arms.append(arm_facts(by_va, target))
        except (AssertionError, KeyError, TypeError) as error:
            fails.append(f"arm {k} at {target:#x}: {error!r}")
    expect([a[0] for a in arms] == list(range(len(ARMS))), "arm tags")
    payload = [(t, c, d) for t, c, d in arms if c is not None]
    expect([(t, c) for t, c, _ in payload] == [(t, t) for t in range(4)], "payload children")
    expect([DESCRIPTORS.get(d, (None, None))[1] for _, _, d in payload] == [0x3916050, 0x457D480, 0x4302E70, 0x457D480],
           "payload descriptors")
    facts["tags"] = len(arms)
    facts["payload_tags"] = len(payload)
    return fails, facts


def rust_constants(source):
    def const(name):
        return int(re.search(rf"const {name}: (?:usize|u64) = (0x[0-9a-f]+|\d+);", source)[1], 0)
    return {k: const(k) for k in ("UAR", "ROW", "PARENT", "PARENT_EDGE", "LEN", "EDGES", "ELEMENT",
                                  "PAYLOAD_TAGS", "TAGS")}


def implementation_checks(rows, facts, source, trees, ring_maps):
    fails = []
    c = rust_constants(source)
    row = rows["0.7"]
    want = {
        "UAR": int(row["compact_offset"], 16), "ROW": facts["stride"], "PARENT": 0xB0,
        "PARENT_EDGE": 0xB8, "LEN": 0xBA, "EDGES": 0xC0, "ELEMENT": 16,
        "PAYLOAD_TAGS": facts["payload_tags"], "TAGS": facts["tags"],
    }
    for k, v in want.items():
        if c[k] != v:
            fails.append(f"{k} {c[k]:#x} != {v:#x}")
    if row["key"] != "uaR" or int(row["visit"], 16) != VISITOR:
        fails.append("captures row 0.7")
    if "children[7] = locus_uar::subtree" not in (ROOT / "src/hl-node/src/checkpoint_root/locus.rs").read_text():
        fails.append("locus child 7 wiring")
    if "ring_maps::project(7, field, ROW, allocations" not in source:
        fails.append("shared ring/tree map reader")
    # The shared tree reader's 48-byte layout must match iterator 0x37c3960:
    # parent +0, keys +0x110 (20 each), values +8 (24 each), length +0x1ee,
    # edges +0x1f0. The ring path must read the value at the visitor offset.
    if "48 => (0, 0x110, 8, 24, 0x1ee, 0x1f0)," not in trees:
        fails.append("tree layout for 48-byte rows")
    if "let offset = if stride == 41 { 20 } else { 24 };" not in ring_maps or facts["value_offset"] != 24:
        fails.append("ring value offset")
    return fails


def table():
    with CAPTURES.open(newline="") as f:
        return {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}


def file_offset(image, va):
    for s in image.sections:
        if s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
            return s["offset"] + va - s["address"]
    raise KeyError(hex(va))


def patched(image, va, disp_from, disp_to):
    """Copy of the image with one displacement byte changed at va."""
    _, _, body = image.decode(next(s for s in SITES if va in SITES[s]))
    ins = next(i for i in body if i.address == va)
    raw = bytes(ins.bytes)
    k = raw.rindex(bytes([disp_from]))
    clone = copy.copy(image)
    data = bytearray(image.data)
    data[file_offset(image, va) + k] = disp_to
    clone.data = bytes(data)
    return clone


def controls(image, rel, rows, facts, source, trees, ring_maps):
    caught = total = 0
    # Relocation rebinding.
    for slot, delta in ((0x6479470 + 0x18, 0x10), (0x6476FD0 + 0x18, 0x10), (0x648E448 + 0x20, 0x10),
                        (0x6474070 + 0x18, 0x10), (0x64DF538, 0x10)):
        wrong = dict(rel)
        wrong[slot] += delta
        total += 1
        caught += bool(binary_facts(image, wrong)[0])
    # Instruction displacement changes (set node layout, branch child 4,
    # map value offset, tree iterator key array).
    for va, old, new in ((0x4510CB0, 0xB0, 0xB8), (0x4510BD7, 0xBA, 0xBC), (0x4510C20, 0xC0, 0xC8),
                         (0x3C52A62, 0x18, 0x20), (0x37C3B29, 0x10, 0x18), (0x3B82EDD, 0x60, 0x68)):
        total += 1
        caught += bool(binary_facts(patched(image, va, old, new), rel)[0])
    # Swap two jump-table entries (tag 1 and tag 2 arms).
    clone = copy.copy(image)
    data = bytearray(image.data)
    a, b = file_offset(image, JUMP_TABLE + 4), file_offset(image, JUMP_TABLE + 8)
    data[a:a + 4], data[b:b + 4] = data[b:b + 4], data[a:a + 4]
    clone.data = bytes(data)
    total += 1
    caught += bool(binary_facts(clone, rel)[0])
    # Rust constant and layout edits.
    for old, new, target in (("const UAR: usize = 0x9f8;", "const UAR: usize = 0xa18;", "rust"),
                             ("const ROW: usize = 0x30;", "const ROW: usize = 0x38;", "rust"),
                             ("const PARENT: usize = 0xb0;", "const PARENT: usize = 0xb8;", "rust"),
                             ("const LEN: usize = 0xba;", "const LEN: usize = 0xb8;", "rust"),
                             ("const EDGES: usize = 0xc0;", "const EDGES: usize = 0xc8;", "rust"),
                             ("const ELEMENT: usize = 16;", "const ELEMENT: usize = 24;", "rust"),
                             ("const PAYLOAD_TAGS: u64 = 4;", "const PAYLOAD_TAGS: u64 = 3;", "rust"),
                             ("const TAGS: u64 = 7;", "const TAGS: u64 = 8;", "rust"),
                             ("48 => (0, 0x110, 8, 24, 0x1ee, 0x1f0),", "48 => (0, 0x110, 8, 24, 0x1ec, 0x1f0),", "trees")):
        texts = {"rust": source, "trees": trees}
        assert texts[target].count(old) == 1, old
        texts[target] = texts[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(rows, facts, texts["rust"], texts["trees"], ring_maps))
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
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} relocation slots and "
          f"{sum(map(len, SITES.values()))} instruction sites in {len(SITES)} FDE bodies")
    print(f"PASS: map visitor {VISITOR:#x}: traversal template, stride {facts['stride']:#x}, value "
          f"+{facts['value_offset']:#x}, tree iterator {ITERATOR:#x}, runner call 0x3c52b40")
    print(f"PASS: enum writer {ENUM:#x}: jump table {JUMP_TABLE:#x} has {facts['tags']} arms, "
          f"{facts['payload_tags']} payload arms write child = tag; unit arms write child 4 only")
    for va in (VISITOR, VALUES, ENUM, BRANCH, ITERATOR):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    source, trees, ring_maps = RUST.read_text(), TREES.read_text(), RING_MAPS.read_text()
    fails = implementation_checks(rows, facts, source, trees, ring_maps)
    assert not fails, fails
    print("PASS: Rust constants, child 7 wiring and the shared 48-byte map layout match the binary facts")
    caught, total = controls(image, rel, rows, facts, source, trees, ring_maps)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_uar", "--test", "checkpoint_locus", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_uar, checkpoint_locus and checkpoint_root tests")


if __name__ == "__main__":
    main()
