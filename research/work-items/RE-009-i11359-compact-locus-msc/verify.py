"""Bind the hl-node reader of Locus child 15 (msc) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, checks the msc visitor's seven ordered slices, the 7-way group
runner, the uts map visitor, its tree iterator, the leaf writers,
descriptors and relocations at exact instruction sites, binds the Rust
constants to those facts and applies mutation controls. With --cargo it
also runs the hl-node tests.
"""

import argparse
import copy
import csv
import hashlib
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
from verify import Image, text  # noqa: E402
from freeze_snapshot_115 import read_va, relative_relocations  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_msc.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
TREES = ROOT / "src/hl-node/src/checkpoint_root/ring_maps/trees.rs"
RING_MAPS = ROOT / "src/hl-node/src/checkpoint_root/ring_maps.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)

VISITOR, RUNNER7, UTS, ITERATOR, F64, F64_THUNK = (
    0x3D24CB0, 0x41AE3E0, 0x3C57AD0, 0x37C4430, 0x1419900, 0x1603EC0)

DESCRIPTORS = {  # descriptor: (size at +8, visit at +0x18, create at +0x20)
    0x6479560: (None, VISITOR, 0x3D1DA10),     # Locus msc (captures row 0.15)
    0x64788E0: (8, F64_THUNK, 0x1603EB0),      # apw
    0x6474380: (1, 0x1419D40, 0x14193F0),      # ape, tse, scr
    0x6473FF8: (8, 0x14199B0, 0x14196D0),      # mts, nts, uts values and count
    0x6478908: (32, UTS, 0x3B83660),           # uts
    0x6476BC0: (20, 0x41F8050, 0x43025F0),     # uts keys
}
SLOTS = {0x64DF4D0: F64}

# Slice k of the visitor is (data pointer at [rsp + 8 + 0x10k], descriptor at
# [rsp + 0x10 + 0x10k]); the group pointers at 0x3d24d34.. take them in order.
SITES = {
    VISITOR: {
        0x3D24CBA: "lea rcx, [rdi + 0x20]", 0x3D24CBE: "mov qword ptr [rsp + 8], rcx",
        0x3D24CC3: "@64788e0", 0x3D24CCA: "mov qword ptr [rsp + 0x10], rcx",
        0x3D24CCF: "lea rcx, [rdi + 0x38]", 0x3D24CD3: "mov qword ptr [rsp + 0x18], rcx",
        0x3D24CD8: "@6474380", 0x3D24CDF: "mov qword ptr [rsp + 0x20], rcx",
        0x3D24CE4: "lea rdx, [rdi + 0x39]", 0x3D24CE8: "mov qword ptr [rsp + 0x28], rdx",
        0x3D24CED: "mov qword ptr [rsp + 0x30], rcx",
        0x3D24CF2: "lea rdx, [rdi + 0x28]", 0x3D24CF6: "mov qword ptr [rsp + 0x38], rdx",
        0x3D24CFB: "@6473ff8", 0x3D24D02: "mov qword ptr [rsp + 0x40], rdx",
        0x3D24D07: "lea rsi, [rdi + 0x30]", 0x3D24D0B: "mov qword ptr [rsp + 0x48], rsi",
        0x3D24D10: "mov qword ptr [rsp + 0x50], rdx",
        0x3D24D15: "mov qword ptr [rsp + 0x58], rdi",
        0x3D24D1A: "@6478908", 0x3D24D21: "mov qword ptr [rsp + 0x60], rdx",
        0x3D24D26: "add rdi, 0x3a", 0x3D24D2A: "mov qword ptr [rsp + 0x68], rdi",
        0x3D24D2F: "mov qword ptr [rsp + 0x70], rcx",
        0x3D24D34: "lea rcx, [rsp + 8]", 0x3D24D4A: "lea rcx, [rsp + 0x18]",
        0x3D24D63: "lea rcx, [rsp + 0x28]", 0x3D24D7C: "lea rcx, [rsp + 0x38]",
        0x3D24D95: "lea rcx, [rsp + 0x48]", 0x3D24DAE: "lea rcx, [rsp + 0x58]",
        0x3D24DC7: "lea rcx, [rsp + 0x68]", 0x3D24DE0: "lea rsi, [rsp + 0x78]",
        0x3D24DE8: "call 0x41ae3e0",
    },
    UTS: {
        0x3C57AE1: "mov rdx, qword ptr [rdi + 0x18]",
        0x3C57B22: "mov r15, qword ptr [rdi]",
        0x3C57BFC: "mov r15, qword ptr [rdi + 8]",
        0x3C57C00: "mov rdx, qword ptr [rdi + 0x10]",
        0x3C57C21: "mov rdx, qword ptr [rdi + 8]",
        0x3C57C25: "shl rax, 5", 0x3C57C2C: "shl r15, 5", 0x3C57C33: "shl rcx, 5",
        0x3C57C7A: "@6476bc0", 0x3C57C81: "@6473ff8",
        0x3C57CA0: "mov qword ptr [rax + rcx + 8], rbx",
        0x3C57CE9: "lea rax, [r13 + 0x20]",
        0x3C57CF2: "lea rbp, [r13 + 0x18]",
        0x3C57D05: "call 0x37c4430",
        0x3C57D39: "mov qword ptr [rax + rcx + 8], r15",
        0x3C57D79: "mov rax, qword ptr [rsp + 0x38]",
        0x3C57D96: "mov qword ptr [rsp + 0xa0], rbx",
        0x3C57DCB: "call 0x41adc70",
    },
    ITERATOR: {
        0x37C445B: "movzx edx, word ptr [rax + 0x13e]",
        0x37C4530: "mov rdx, qword ptr [rax]",
        0x37C453F: "movzx ecx, word ptr [rax + 0x13c]",
        0x37C4573: "lea rax, [r8 + 0x140]",
        0x37C45F1: "lea rax, [rcx + rcx*4]",
        0x37C45F5: "lea rax, [rdx + rax*4]",
        0x37C45F9: "add rax, 0x60",
        0x37C45FD: "lea rdx, [rdx + rcx*8 + 8]",
    },
    F64: {
        0x1419905: "movsd xmm0, qword ptr [rdi]",
        0x1419924: "cmp rcx, 8",
        0x141992E: "movsd qword ptr [rcx + rax], xmm0",
        0x1419933: "add rax, 8",
    },
}


def binary_failures(image, rel):
    fails = []

    def expect(cond, what):
        if not cond:
            fails.append(what)

    for desc, (size, visit, create) in DESCRIPTORS.items():
        if size is not None:
            expect(int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, f"{desc:#x} size")
        expect(rel.get(desc + 0x18) == visit, f"{desc:#x} visit")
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
    _, _, body = image.decode(F64_THUNK)
    expect(len(body) == 1 and text(body[0]).startswith("jmp qword ptr [rip")
           and body[0].address + body[0].size + body[0].disp == 0x64DF4D0, "apw thunk")
    # The group runner requires exactly seven destination children.
    _, _, body = image.decode(RUNNER7)
    expect("cmp qword ptr [rdi + 0x10], 7" in [text(i) for i in body], "runner arity 7")
    return fails


def rust_constants(source):
    def const(name):
        return int(re.search(rf"const {name}: usize = (0x[0-9a-f]+|\d+);", source)[1], 0)
    return {k: const(k) for k in ("MSC", "MSC_LEN", "APW", "APE", "TSE", "MTS", "NTS", "UTS",
                                  "UTS_ROW", "SCR")}


def rust_order(source):
    """Child order of the Rust group: field names of each pushed child."""
    body = source[source.index("Some(group(["):]
    body = body[:body.index("]))")]
    return re.findall(r"\b(APW|APE|TSE|MTS|NTS|SCR|uts)\b", body)


def implementation_failures(rows, source, locus, trees, ring_maps):
    fails = []
    c = rust_constants(source)
    row, nxt = rows["0.15"], rows["0.10"]
    want = {"MSC": int(row["compact_offset"], 16),
            "MSC_LEN": int(nxt["compact_offset"], 16) - int(row["compact_offset"], 16),
            "APW": 0x20, "APE": 0x38, "TSE": 0x39, "MTS": 0x28, "NTS": 0x30, "UTS": 0,
            "UTS_ROW": 0x20, "SCR": 0x3A}
    for k, v in want.items():
        if c[k] != v:
            fails.append(f"{k} {c[k]:#x} != {v:#x}")
    if row["key"] != "msc" or int(row["visit"], 16) != VISITOR or nxt["key"] != "ctr":
        fails.append("captures rows 0.15/0.10")
    if rust_order(source) != ["APW", "APE", "TSE", "MTS", "NTS", "uts", "SCR"]:
        fails.append(f"Rust child order {rust_order(source)}")
    if "children[15] = locus_msc::subtree(" not in locus:
        fails.append("locus child 15 wiring")
    if "32 => (0, 0x60, 8, 8, 0x13e, 0x140)," not in trees:
        fails.append("tree layout for 32-byte rows")
    if "let offset = if stride == 41 { 20 } else { 24 };" not in ring_maps:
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


def patched(image, va, old, new):
    """Copy of the image with the last `old` byte of one instruction changed."""
    fn = next(f for f, sites in SITES.items() if va in sites)
    ins = next(i for i in image.decode(fn)[2] if i.address == va)
    k = bytes(ins.bytes).rindex(bytes([old]))
    data = bytearray(image.data)
    data[file_offset(image, va) + k] = new
    clone = copy.copy(image)
    clone.data = bytes(data)
    return clone


def controls(image, rel, rows, source, locus, trees, ring_maps):
    caught = total = 0
    for slot in (0x6479560 + 0x18, 0x64788E0 + 0x18, 0x6478908 + 0x18, 0x6476BC0 + 0x18, 0x64DF4D0):
        wrong = dict(rel)
        wrong[slot] += 0x10
        total += 1
        caught += bool(binary_failures(image, wrong))
    # Swap ape/tse source bytes, move apw, change the uts stride, value
    # offset, iterator key array and f64 width.
    for va, old, new in ((0x3D24CCF, 0x38, 0x39), (0x3D24CBA, 0x20, 0x28), (0x3C57CE9, 0x20, 0x28),
                         (0x3C57CF2, 0x18, 0x10), (0x37C45F9, 0x60, 0x68), (0x1419933, 0x08, 0x04),
                         (0x3D24D26, 0x3A, 0x3B)):
        total += 1
        caught += bool(binary_failures(patched(image, va, old, new), rel))
    for old, new, target in (("const APW: usize = 0x20;", "const APW: usize = 0x28;", "rust"),
                             ("const APE: usize = 0x38;", "const APE: usize = 0x39;", "rust"),
                             ("const MTS: usize = 0x28;", "const MTS: usize = 0x30;", "rust"),
                             ("const SCR: usize = 0x3a;", "const SCR: usize = 0x3b;", "rust"),
                             ("const UTS_ROW: usize = 0x20;", "const UTS_ROW: usize = 0x30;", "rust"),
                             ("const MSC: usize = 0xa38;", "const MSC: usize = 0xa18;", "rust"),
                             ("Some(flag(field, APE)?),\n        Some(flag(field, TSE)?),",
                              "Some(flag(field, TSE)?),\n        Some(flag(field, APE)?),", "rust"),
                             ("32 => (0, 0x60, 8, 8, 0x13e, 0x140),", "32 => (0, 0x60, 8, 8, 0x13c, 0x140),",
                              "trees")):
        texts = {"rust": source, "trees": trees}
        assert texts[target].count(old) == 1, old
        texts[target] = texts[target].replace(old, new)
        total += 1
        caught += bool(implementation_failures(rows, texts["rust"], locus, texts["trees"], ring_maps))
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
    fails = binary_failures(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} relocation slot, apw thunk, 7-way runner "
          f"and {sum(map(len, SITES.values()))} instruction sites in {len(SITES)} FDE bodies")
    print("PASS: msc slices in order: apw +0x20 (f64 bytes), ape +0x38, tse +0x39, mts +0x28, "
          "nts +0x30, uts +0 (map), scr +0x3a")
    print("PASS: uts map: stride 0x20, Address key, qword value +0x18, tree iterator 0x37c4430 "
          "(values +8, keys +0x60, length +0x13e), count +0x18 to runner 0x41adc70")
    for va in (VISITOR, UTS, ITERATOR, F64, RUNNER7):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    source, locus = RUST.read_text(), LOCUS.read_text()
    trees, ring_maps = TREES.read_text(), RING_MAPS.read_text()
    fails = implementation_failures(rows, source, locus, trees, ring_maps)
    assert not fails, fails
    print("PASS: Rust offsets, child order, child 15 wiring and the shared 32-byte map layout match")
    caught, total = controls(image, rel, rows, source, locus, trees, ring_maps)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_msc", "--test", "checkpoint_locus_uar", "--test",
               "checkpoint_locus", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_msc, checkpoint_locus_uar, checkpoint_locus and "
              "checkpoint_root tests")


if __name__ == "__main__":
    main()
