"""Bind the hl-node reader of Locus child 4 (ust) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, checks the table visitor 0x46a4900 and the shared runner
0x41adc70 at exact instruction sites, reads the ten (field, descriptor)
children of value visitor 0x4307310 from its stack stores, checks the
enum jump table, the option and two-state visitors, constructors,
descriptors, thunks and slots, binds the Rust constants and column order
to those facts and applies mutation controls. With --cargo it also runs
the hl-node tests.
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
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_ust.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)

TABLE, RUNNER, VALUE = 0x46A4900, 0x41ADC70, 0x4307310
KIND, OPTION, TWO_STATE, STATUS = 0x3BCCA10, 0x4513B70, 0x41F9590, 0x43D1450
QWORD, CLOCK, BYTE, ADDRESS = 0x14199B0, 0x3D5E950, 0x1419D40, 0x41F8050
JUMP_TABLE = 0x7B1EA8

# descriptor: (size at +8, visit at +0x18, create at +0x20)
DESCRIPTORS = {
    0x6479420: (72, TABLE, 0x46A0FB0),       # Locus ust (captures row 0.4)
    0x648F6F8: (20, ADDRESS, 0x43025F0),     # row key: Address thunk
    0x6493458: (64, VALUE, 0x4307290),       # row value
    0x648F680: (8, QWORD, 0x14196D0),        # table count word
    0x64839E0: (8, 0x44E99F0, 0x44E99E0),    # +0: thunk to slot 0x64df530
    0x6482968: (8, QWORD, 0x14196D0),        # +8, +0x20, +0x28
    0x6484A60: (8, 0x459CA40, 0x459C8F0),    # +0x10, +0x18: thunk to slot 0x64df4d8
    0x6482708: (12, CLOCK, 0x3D5E820),       # +0x30 clock (Context time)
    0x64828A0: (1, BYTE, 0x14193F0),         # +0x3e stored byte
    0x6483A08: (1, KIND, 0x3D1DBD0),         # +0x3c five-arm enum
    0x6484A88: (1, OPTION, 0x4512870),       # +0x3d optional two-state
    0x648E9E0: (1, TWO_STATE, 0x41F91C0),    # option payload
    0x648E1F0: (8, QWORD, 0x14196D0),        # option tag
}
SLOTS = {0x64DF600: 0x141B9B0, 0x64DF530: QWORD, 0x64DF4D8: QWORD, 0x64DF560: 0x14196D0,
         0x64DF538: QWORD}
THUNKS = {ADDRESS: 0x64DF600, 0x44E99F0: 0x64DF530, 0x459CA40: 0x64DF4D8}
# Static (field, descriptor) tuples of 0x4513b70's tag group: (constant, value).
TAG_TUPLES = {0x648E5D8: (0x459280, 1), 0x648E5E8: (0x459348, 0)}

# 0x4307310 children in visit order (stack tuples [rsp+0x38+0x10*i]).
CHILDREN = [(0x0, 0x64839E0), (0x8, 0x6482968), (0x10, 0x6484A60), (0x18, 0x6484A60),
            (0x30, 0x6482708), (0x20, 0x6482968), (0x3E, 0x64828A0), (0x28, 0x6482968),
            (0x3C, 0x6483A08), (0x3D, 0x6484A88)]
QWORD_DESCRIPTORS = {0x64839E0, 0x6482968, 0x6484A60}

SITES = {
    TABLE: {
        0x46A4911: "mov r13, qword ptr [rdi + 0x30]",     # count word
        0x46A49D0: "mov rcx, qword ptr [rdi + 0x10]",     # dense length
        0x46A49E7: "mov r13, qword ptr [rdi + 8]",        # row pointer
        0x46A49EB: "shl rcx, 5",                          # 0x60 = 0x20 * 3
        0x46A49EF: "lea rbp, [rcx + rcx*2]",
        0x46A49F3: "add r13, 0x48",                       # key offset
        0x46A49FE: "@648f6f8",                            # key descriptor
        0x46A4A05: "@6493458",                            # value descriptor
        0x46A4A10: "lea rax, [r13 - 0x40]",               # value = row + 8
        0x46A4A20: "mov qword ptr [rcx + rdx], rax",
        0x46A4A24: "mov qword ptr [rcx + rdx + 8], r14",
        0x46A4A31: "add r13, 0x60",
        0x46A4A35: "add rbp, -0x60",
        0x46A4A57: "mov qword ptr [rax + rcx], r13",
        0x46A4A5B: "mov qword ptr [rax + rcx + 8], r12",
        0x46A4A9D: "mov qword ptr [rsp + 0x40], r13",     # count value
        0x46A4AAC: "@648f680",                            # count descriptor
        0x46A4AB8: "mov qword ptr [rsp + 0x58], r14",     # values
        0x46A4ABD: "mov qword ptr [rsp + 0x60], rcx",
        0x46A4AC2: "mov qword ptr [rsp + 0x68], rax",     # keys
        0x46A4AC7: "mov qword ptr [rsp + 0x70], r15",
        0x46A4AE2: "lea rsi, [rsp + 0x58]",
        0x46A4AEA: "call 0x41adc70",
    },
    RUNNER: {
        0x41ADC99: "cmp qword ptr [rdi + 0x10], 3",
        0x41ADCD8: "lea rbx, [rax + 0x18]",
        0x41ADD26: "cmp qword ptr [r13], rax",
        0x41ADD34: "call qword ptr [rbx + 0x20]",
        0x41ADD54: "add qword ptr [rsp + 8], 0x30",
    },
    VALUE: {
        0x430740A: "cmp qword ptr [rsi + 0x10], 0xa",     # ten children
        0x430753C: "lea rbp, [rsp + 0x38]",               # first tuple
        0x4307592: "cmp qword ptr [r14], r12",            # create on first visit
        0x430759F: "call qword ptr [rbx + 0x20]",
        0x430757A: "call qword ptr [rbx + 0x18]",
        0x43075C5: "cmp rcx, 0xf0",                       # 10 * 0x18
        0x43075D7: "add rcx, 0x18",
    },
    KIND: {
        0x3BCCA15: "movzx eax, byte ptr [rdi]",
        0x3BCCA18: "@7b1ea8",
        0x3BCCA3D: "cmp qword ptr [rsi + 0x10], 0",
        0x3BCCBD0: "@64df538",
    },
    OPTION: {
        0x4513B77: "cmp byte ptr [rdi], 2",
        0x4513B7C: "mov qword ptr [rsp + 8], 8",
        0x4513B85: "mov qword ptr [rsp + 0x10], 0",       # None: no payload
        0x4513B8E: "@648e5e8",
        0x4513B97: "mov qword ptr [rsp + 0x28], rdi",
        0x4513B9C: "@648e9e0",
        0x4513BB2: "mov qword ptr [rsp + 0x10], 1",       # Some: one payload
        0x4513BBB: "@648e5d8",
        0x4513BC7: "mov qword ptr [rsp + 0x20], 1",
        0x4513BD8: "call 0x41ae280",
    },
    0x41AE280: {0x41AE2A9: "cmp qword ptr [rdi + 0x10], 2"},
    0x3D1DBD0: {0x3D1DBD4: "mov edi, 0x18", 0x3D1DBFC: "mov qword ptr [rbx + 0x10], 1"},
    0x41F91C0: {0x41F91C4: "mov edi, 0x18", 0x41F91EC: "mov qword ptr [rbx + 0x10], 1"},
    0x4512870: {0x4512874: "mov edi, 0x30", 0x45128A0: "mov qword ptr [rbx + 0x10], 2"},
}


def rip(ins):
    return ins.address + ins.size + ins.disp


def value_children(body):
    """(field offset, descriptor) tuples stored at [rsp+0x38+0x10*i]."""
    regs = {"rdi": ("field", 0)}
    stores = {}
    for i in body:
        t = text(i)
        if m := re.fullmatch(r"lea (\w+), \[rdi \+ (0x[0-9a-f]+|\d+)\]", t):
            regs[m[1]] = ("field", int(m[2], 0))
        elif m := re.fullmatch(r"lea (\w+), \[rip [+-] 0x[0-9a-f]+\]", t):
            regs[m[1]] = ("desc", rip(i))
        elif (m := re.fullmatch(r"add rdi, (0x[0-9a-f]+|\d+)", t)) and regs.get("rdi", ("",))[0] == "field":
            regs["rdi"] = ("field", regs["rdi"][1] + int(m[1], 0))
        elif m := re.fullmatch(r"mov qword ptr \[rsp \+ (0x[0-9a-f]+|\d+)\], (\w+)", t):
            if m[2] in regs:
                stores[int(m[1], 0)] = regs[m[2]]
        elif m := re.fullmatch(r"mov (\w+), (\w+)", t):
            if m[2] in regs:
                regs[m[1]] = regs[m[2]]
            else:
                regs.pop(m[1], None)
        elif m := re.match(r"\w+ (\w+)(?:,|$)", t):
            regs.pop(m[1], None)
    out = []
    for k in range(10):
        field, desc = stores.get(0x38 + 0x10 * k), stores.get(0x40 + 0x10 * k)
        if not (field and desc and field[0] == "field" and desc[0] == "desc"):
            break
        out.append((field[1], desc[1]))
    return out


def normalized(image, rel, start):
    """Body text with rip targets resolved and local branches relative."""
    end, _, body = image.decode(start)
    out = []
    for i in body:
        t = text(i)
        if "[rip " in t:
            t = t.split("[")[0] + f"@{rip(i):#x}"
        elif i.mnemonic.startswith("j") or i.mnemonic == "call":
            try:
                target = int(i.op_str, 16)
                t = f"{i.mnemonic} " + (f"+{target - start:#x}" if start <= target < end else f"{target:#x}")
            except ValueError:
                pass
        out.append(t)
    return out


def binary_facts(image, rel):
    fails = []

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
    for tup, (const, value) in TAG_TUPLES.items():
        expect(rel.get(tup) == const and rel.get(tup + 8) == 0x648E1F0, f"tag tuple {tup:#x}")
        expect(int.from_bytes(read_va(data, const, 8), "little") == value, f"tag constant {const:#x}")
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
    _, _, body = image.decode(VALUE)
    got = value_children(body)
    expect(got == CHILDREN, f"value children {[(hex(a), hex(b)) for a, b in got]}")
    # Enum arms: table entries 0-4 land inside the FDE and store LE64 i;
    # entry 5 does not belong to it.
    end, _, body = image.decode(KIND)
    by_va = {i.address: i for i in body}
    arms = 0
    for k in range(8):
        target = JUMP_TABLE + int.from_bytes(read_va(data, JUMP_TABLE + 4 * k, 4), "little", signed=True)
        if not KIND <= target < end:
            break
        i = by_va.get(target)
        expect(i is not None and text(i) == f"mov qword ptr [rsp], {k}", f"arm {k} at {target:#x}")
        arms += 1
    facts = {"arms": arms}
    # The payload writer is the status writer that the vlt packet binds,
    # instruction for instruction.
    a, b = normalized(image, rel, TWO_STATE), normalized(image, rel, STATUS)
    expect(a == b, "two-state twin")
    return fails, facts


def rust_constants(source):
    def const(name, kind="usize"):
        return int(re.search(rf"const {name}: {kind} = (0x[0-9a-f]+|\d+);", source)[1], 0)

    out = {k: const(k) for k in ("UST", "UST_LEN", "ROWS", "LEN", "COUNT", "ROW", "VALUE", "KEY", "CLOCK",
                                 "FLAG", "KIND", "OPTION")}
    out.update({k: const(k, "u8") for k in ("KINDS", "NONE")})
    body = re.search(r"const QWORDS: \[\(usize, usize\); \d+\] = \[([^;]*)\];", source)[1]
    out["QWORDS"] = [tuple(int(x, 0) for x in p.split(", ")) for p in re.findall(r"\(([^)]*)\)", body)]
    return out


ORDER = ("next(),\n            next(),\n            next(),\n            next(),\n            self.clock.finish(),\n"
         "            next(),\n            self.flag.finish(),\n            next(),\n")


def implementation_checks(row, facts, source, locus):
    fails = []
    c = rust_constants(source)
    if row["key"] != "ust" or int(row["visit"], 16) != TABLE or int(row["descriptor"], 16) != 0x6479420:
        fails.append("captures row 0.4")
    by_desc = {}
    for i, (off, desc) in enumerate(CHILDREN):
        by_desc.setdefault(desc, []).append((i, off))
    want = {
        "UST": int(row["compact_offset"], 16),
        "UST_LEN": DESCRIPTORS[0x6479420][0],
        "ROWS": 8, "LEN": 0x10, "COUNT": 0x30, "ROW": 0x60, "KEY": 0x48, "VALUE": 0x48 - 0x40,
        "QWORDS": [(i, off) for i, (off, d) in enumerate(CHILDREN) if d in QWORD_DESCRIPTORS],
        "CLOCK": by_desc[0x6482708][0][1], "FLAG": by_desc[0x64828A0][0][1],
        "KIND": by_desc[0x6483A08][0][1], "OPTION": by_desc[0x6484A88][0][1],
        "KINDS": facts["arms"], "NONE": 2,
    }
    for k, v in want.items():
        if c[k] != v:
            fails.append(f"{k} {c[k]} != {v}")
    # Rust finish order: qwords 0-3, clock 4, qword 5, flag 6, qword 7,
    # enum 8, option 9; the value span is the descriptor size.
    kinds = ["q" if d in QWORD_DESCRIPTORS else hex(d) for _, d in CHILDREN]
    if kinds[:8] != ["q"] * 4 + ["0x6482708", "q", "0x64828a0", "q"] or ORDER not in source \
            or "Some(group([self.kind.finish()]))," not in source:
        fails.append("Rust column order")
    if f"columns.value(&row[VALUE..VALUE + {DESCRIPTORS[0x6493458][0]:#x}])?;" not in source:
        fails.append("Rust value span")
    if "self.payload.finish().map(|bits| group([Some(bits)]))," not in source \
            or "self.payload.word(u64::from(option == 1));" not in source \
            or "self.tags.word(u64::from(option != NONE));" not in source:
        fails.append("Rust option arms")
    if "children[4] = locus_ust::subtree(\n        &image[locus_ust::UST..locus_ust::UST + locus_ust::UST_LEN]," \
            not in locus:
        fails.append("locus child 4 wiring")
    return fails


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




def controls(image, rel, row, facts, source, locus):
    caught = total = 0
    for slot in (0x6479420 + 0x18, 0x6493458 + 0x18, 0x6483A08 + 0x18, 0x6484A88 + 0x18,
                 0x648E9E0 + 0x18, 0x6484A60 + 0x18, 0x64DF530, 0x648E5D8):
        wrong = dict(rel)
        wrong[slot] += 0x10
        total += 1
        caught += bool(binary_facts(image, wrong)[0])
    for va, owner, old, new in (
            (0x46A4911, TABLE, 0x30, 0x38),    # count word
            (0x46A49F3, TABLE, 0x48, 0x40),    # key offset
            (0x46A4A10, TABLE, 0xC0, 0xC8),    # value offset (disp -0x40)
            (0x46A4A31, TABLE, 0x60, 0x58),    # stride
            (0x430736A, VALUE, 0x30, 0x38),    # clock field
            (0x4307396, VALUE, 0x3E, 0x3F),    # flag field
            (0x430740A, VALUE, 0x0A, 0x0B),    # child count
            (0x4513B77, OPTION, 0x02, 0x03),   # None byte
            (0x3BCCB75, KIND, 0x01, 0x05),  # arm 1 value
            (0x41F959F, TWO_STATE, 0x01, 0x02)):  # payload compare
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel)[0])
    for old, new in (
            ("const UST: usize = 0x968;", "const UST: usize = 0x9b0;"),
            ("const ROW: usize = 0x60;", "const ROW: usize = 0x58;"),
            ("const KEY: usize = 0x48;", "const KEY: usize = 0x40;"),
            ("const VALUE: usize = 0x8;", "const VALUE: usize = 0x0;"),
            ("(3, 0x18), (5, 0x20)", "(3, 0x20), (5, 0x18)"),
            ("const CLOCK: usize = 0x30;", "const CLOCK: usize = 0x28;"),
            ("const FLAG: usize = 0x3e;", "const FLAG: usize = 0x3d;"),
            ("const KINDS: u8 = 5;", "const KINDS: u8 = 6;"),
            ("const NONE: u8 = 2;", "const NONE: u8 = 0;"),
            ("            self.clock.finish(),\n            next(),\n",
             "            next(),\n            self.clock.finish(),\n"),
            ("self.payload.word(u64::from(option == 1));", "self.payload.word(u64::from(option));"),
            ("children[4] = locus_ust::subtree", "children[3] = locus_ust::subtree")):
        texts = {"rust": source, "locus": locus}
        target = "locus" if old.startswith("children[") else "rust"
        assert texts[target].count(old) == 1, old
        texts[target] = texts[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(row, facts, texts["rust"], texts["locus"]))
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
    with CAPTURES.open(newline="") as f:
        rows = {r["path"]: r for r in csv.DictReader(f, delimiter="\t")}
    assert (rows["0.0.5"]["descriptor"], rows["0.0.5"]["visit"]) == ("0x6482708", "0x3d5e950")
    print("PASS: clock descriptor 0x6482708 is the Context time descriptor (captures row 0.0.5)")
    rel = relative_relocations(image.data)
    fails, facts = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} relocation slots, {len(THUNKS)} thunks, "
          f"{len(TAG_TUPLES)} tag tuples and {sum(map(len, SITES.values()))} instruction sites")
    print("PASS: value visitor 0x4307310: 10 children: "
          + ", ".join(f"+{off:#x}:{desc:#x}" for off, desc in CHILDREN))
    print(f"PASS: enum 0x3bcca10: jump table {JUMP_TABLE:#x} has {facts['arms']} arms, arm i stores LE64 i")
    print(f"PASS: payload writer {TWO_STATE:#x} equals the vlt status writer {STATUS:#x} after normalization")
    for va in (TABLE, RUNNER, VALUE, KIND, OPTION, TWO_STATE, 0x41AE280, 0x3D1DBD0, 0x41F91C0, 0x4512870,
               *THUNKS):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    source, locus = RUST.read_text(), LOCUS.read_text()
    fails = implementation_checks(rows["0.4"], facts, source, locus)
    assert not fails, fails
    print("PASS: Rust table words, row geometry, value offsets, column order, enum and option arms and "
          "child 4 wiring match")
    caught, total = controls(image, rel, rows["0.4"], facts, source, locus)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_ust", "--test", "checkpoint_locus_uac", "--test", "checkpoint_locus",
               "--test", "checkpoint_locus_vlt", "--test", "checkpoint_locus_uar", "--test",
               "checkpoint_locus_msc", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_ust, checkpoint_locus_uac, checkpoint_locus, checkpoint_locus_vlt, "
              "checkpoint_locus_uar, checkpoint_locus_msc and checkpoint_root tests")


if __name__ == "__main__":
    main()
