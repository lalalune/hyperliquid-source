"""Bind the hl-node reader of Locus child 11 (uac) to pinned node #115 bytes.

Static only: authenticates the ELF, re-runs the Locus capture table
verifier, checks the table visitor 0x46a5870 and the shared runner
0x41adc70 at exact instruction sites, reads the singleton group lists of
the three record visitors from their stack stores, checks descriptors,
the Address thunk and its slot, binds the Rust constants and column order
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
RUST = ROOT / "src/hl-node/src/checkpoint_root/locus_uac.rs"
LOCUS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
UPSTREAM = ("RE-009-node115-locus-context-root-captures",)

TABLE, RUNNER = 0x46A5870, 0x41ADC70
RECORD, GROUP, STAMP = 0x3B83280, 0x3B83490, 0x4306A30
QWORD, CLOCK, ADDRESS = 0x14199B0, 0x3D5E950, 0x41F8050

# descriptor: (size at +8, visit at +0x18, create at +0x20)
DESCRIPTORS = {
    0x64794E8: (72, TABLE, 0x46A0FB0),       # Locus uac (captures row 0.11)
    0x648F6F8: (20, ADDRESS, 0x43025F0),     # row key: Address thunk
    0x6493520: (200, RECORD, 0x3B83200),     # row record
    0x648F680: (8, QWORD, 0x14196D0),        # table count word
    0x6473FF8: (8, QWORD, 0x14196D0),        # record qwords
    0x6474178: (40, GROUP, 0x3B83430),       # five-qword group
    0x64741A0: (24, STAMP, 0x41F7BE0),       # qword and clock
    0x6482968: (8, QWORD, 0x14196D0),        # stamp qword
    0x6482708: (12, CLOCK, 0x3D5E820),       # stamp clock (Context time)
}
SLOTS = {0x64DF600: 0x141B9B0}
THUNKS = {ADDRESS: 0x64DF600}

# Record visitors: (field offset, descriptor) per singleton group, in
# group order, and the arity-checked runner each calls.
GROUPS = {
    RECORD: ([(0x30, 0x6473FF8), (0x38, 0x6473FF8), (0x40, 0x6473FF8), (0x48, 0x6473FF8),
              (0x50, 0x6474178), (0x78, 0x6474178), (0xA0, 0x6474178),
              (0x0, 0x64741A0), (0x18, 0x64741A0)], 0x41AD3C0),
    GROUP: ([(0x0, 0x6473FF8), (0x8, 0x6473FF8), (0x10, 0x6473FF8), (0x18, 0x6473FF8),
             (0x20, 0x6473FF8)], 0x41AD070),
    STAMP: ([(0x0, 0x6482968), (0x8, 0x6482708)], 0x41AE280),
}
ARITY = {0x41AD3C0: (0x41AD3EC, 9), 0x41AD070: (0x41AD099, 5), 0x41AE280: (0x41AE2A9, 2),
         RUNNER: (0x41ADC99, 3)}

SITES = {
    TABLE: {
        0x46A5881: "mov r13, qword ptr [rdi + 0x30]",     # count word
        0x46A5940: "mov rcx, qword ptr [rdi + 0x10]",     # dense length
        0x46A5957: "mov r13, qword ptr [rdi + 8]",        # row pointer
        0x46A595B: "imul rbp, rcx, 0xe8",                 # row stride
        0x46A5969: "@648f6f8",                            # key descriptor
        0x46A5970: "@6493520",                            # value descriptor
        0x46A598C: "mov qword ptr [rax + rcx], r13",      # value = row base
        0x46A5990: "add r13, 0xe8",
        0x46A5997: "mov qword ptr [rax + rcx + 8], r14",
        0x46A59BD: "lea rax, [r13 + 0xd0]",               # key = row + 0xd0
        0x46A59D0: "mov qword ptr [rcx + rdx], rax",
        0x46A59D4: "mov qword ptr [rcx + rdx + 8], r12",
        0x46A5A16: "mov qword ptr [rsp + 0x40], r13",     # count value
        0x46A5A25: "@648f680",                            # count descriptor
        0x46A5A31: "mov qword ptr [rsp + 0x58], r14",     # keys
        0x46A5A36: "mov qword ptr [rsp + 0x60], rcx",
        0x46A5A3B: "mov qword ptr [rsp + 0x68], rax",     # values
        0x46A5A40: "mov qword ptr [rsp + 0x70], r15",
        0x46A5A5B: "lea rsi, [rsp + 0x58]",
        0x46A5A63: "call 0x41adc70",
    },
    RUNNER: {
        0x41ADCD8: "lea rbx, [rax + 0x18]",               # child 1
        0x41ADD26: "cmp qword ptr [r13], rax",            # create on first visit
        0x41ADD34: "call qword ptr [rbx + 0x20]",
        0x41ADD54: "add qword ptr [rsp + 8], 0x30",       # child 2
    },
}


def rip(ins):
    return ins.address + ins.size + ins.disp


def group_list(body):
    """Singleton groups passed in rsi to the visitor's runner: each group
    points to one (field offset, descriptor) tuple on the stack."""
    regs = {"rdi": ("field", 0)}
    stores, arg, calls = {}, None, []
    for i in body:
        t = text(i)
        if m := re.fullmatch(r"lea (\w+), \[rdi \+ (0x[0-9a-f]+|\d+)\]", t):
            regs[m[1]] = ("field", int(m[2], 0))
        elif m := re.fullmatch(r"lea (\w+), \[rip [+-] 0x[0-9a-f]+\]", t):
            regs[m[1]] = ("desc", rip(i))
        elif m := re.fullmatch(r"lea (\w+), \[rsp \+ (0x[0-9a-f]+|\d+)\]", t):
            regs[m[1]] = ("stack", int(m[2], 0))
            if m[1] == "rsi":
                arg = int(m[2], 0)
        elif (m := re.fullmatch(r"add rdi, (0x[0-9a-f]+|\d+)", t)) and regs.get("rdi", ("",))[0] == "field":
            regs["rdi"] = ("field", regs["rdi"][1] + int(m[1], 0))
        elif m := re.fullmatch(r"mov qword ptr \[rsp \+ (0x[0-9a-f]+|\d+)\], (\w+)", t):
            src = regs.get(m[2]) or (("imm", int(m[2], 0)) if re.fullmatch(r"0x[0-9a-f]+|\d+", m[2]) else None)
            stores[int(m[1], 0)] = src
        elif m := re.fullmatch(r"mov (\w+), (\w+)", t):
            if m[2] in regs:
                regs[m[1]] = regs[m[2]]
            else:
                regs.pop(m[1], None)
        else:
            if t.startswith("call "):
                calls.append(t)
            if m := re.match(r"\w+ (\w+)(?:,|$)", t):
                regs.pop(m[1], None)
    out = []
    at = arg
    while at is not None and (stores.get(at) or ("",))[0] == "stack":
        if stores.get(at + 8) != ("imm", 1):
            break
        tuple_at = stores[at][1]
        field, desc = stores.get(tuple_at), stores.get(tuple_at + 8)
        if not (field and desc and field[0] == "field" and desc[0] == "desc"):
            break
        out.append((field[1], desc[1]))
        at += 16
    return out, calls


def binary_facts(image, rel):
    fails = []

    def expect(cond, what):
        if not cond:
            fails.append(what)

    for desc, (size, visit, create) in DESCRIPTORS.items():
        expect(int.from_bytes(read_va(image.data, desc + 8, 8), "little") == size, f"{desc:#x} size")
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
    for runner, (site, arity) in ARITY.items():
        _, _, body = image.decode(runner)
        i = next((i for i in body if i.address == site), None)
        expect(i is not None and text(i) == f"cmp qword ptr [rdi + 0x10], {arity}", f"{runner:#x} arity")
    for va, (want, runner) in GROUPS.items():
        _, _, body = image.decode(va)
        pairs, calls = group_list(body)
        expect(pairs == want, f"{va:#x} groups {[(hex(a), hex(b)) for a, b in pairs]}")
        expect(calls == [f"call {runner:#x}"], f"{va:#x} runner {calls}")
        expect(ARITY[runner][1] == len(want), f"{va:#x} arity")
    return fails


def rust_constants(source):
    def const(name):
        return int(re.search(rf"const {name}: usize = (0x[0-9a-f]+|\d+);", source)[1], 0)

    def array(name):
        body = re.search(rf"const {name}: \[usize; \d+\] = \[([^\]]*)\];", source)[1]
        return [int(x, 0) for x in body.split(", ")]

    out = {k: const(k) for k in ("UAC", "UAC_LEN", "ROWS", "LEN", "COUNT", "ROW", "KEY", "GROUP_WORDS",
                                 "STAMP_CLOCK")}
    out.update({k: array(k) for k in ("WORDS", "GROUPS", "STAMPS")})
    return out


def implementation_checks(row, source, locus):
    fails = []
    c = rust_constants(source)
    if row["key"] != "uac" or int(row["visit"], 16) != TABLE or int(row["descriptor"], 16) != 0x64794E8:
        fails.append("captures row 0.11")
    record = GROUPS[RECORD][0]
    want = {
        "UAC": int(row["compact_offset"], 16),
        "UAC_LEN": DESCRIPTORS[0x64794E8][0],
        # Sites in 0x46a5870.
        "ROWS": 8, "LEN": 0x10, "COUNT": 0x30, "ROW": 0xE8, "KEY": 0xD0,
        "WORDS": [off for off, d in record if d == 0x6473FF8],
        "GROUPS": [off for off, d in record if d == 0x6474178],
        "STAMPS": [off for off, d in record if d == 0x64741A0],
        "GROUP_WORDS": len(GROUPS[GROUP][0]),
        "STAMP_CLOCK": GROUPS[STAMP][0][1][0],
    }
    for k, v in want.items():
        if c[k] != v:
            fails.append(f"{k} {c[k]} != {v}")
    # Group members are consecutive qwords; stamps are (qword, clock).
    if [off for off, _ in GROUPS[GROUP][0]] != [8 * i for i in range(c["GROUP_WORDS"])] \
            or GROUPS[STAMP][0][0][0] != 0:
        fails.append("group member offsets")
    # Record order: children 0-3 words, 4-6 groups, 7-8 stamps; the record
    # ends (200 bytes) before the key.
    kinds = [d for _, d in record]
    if kinds != [0x6473FF8] * 4 + [0x6474178] * 3 + [0x64741A0] * 2:
        fails.append("record child kinds")
    if "group(words.chain(groups).chain(stamps))" not in source:
        fails.append("Rust column order")
    if "self.words.iter_mut().zip(&WORDS)" not in source or "n.append(&r[base..base + 8]);" not in source \
            or "t.time(&r[base + STAMP_CLOCK..base + STAMP_CLOCK + 12]);" not in source:
        fails.append("Rust record reads")
    if "keys.finish(),\n        values,\n        Some(ReductionNode::Leaf(blake3_hash(&field[COUNT..COUNT + 8]))),"\
            not in source:
        fails.append("Rust table children")
    if DESCRIPTORS[0x6493520][0] > c["KEY"] or c["KEY"] + 20 > c["ROW"]:
        fails.append("row geometry")
    if "children[11] = locus_uac::subtree(\n        &image[locus_uac::UAC..locus_uac::UAC + locus_uac::UAC_LEN]," \
            not in locus:
        fails.append("locus child 11 wiring")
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


def controls(image, rel, row, source, locus):
    caught = total = 0
    for slot in (0x64794E8 + 0x18, 0x6493520 + 0x18, 0x648F6F8 + 0x18, 0x6474178 + 0x18,
                 0x64741A0 + 0x18, 0x6482708 + 0x18, 0x64DF600):
        wrong = dict(rel)
        wrong[slot] += 0x10
        total += 1
        caught += bool(binary_facts(image, wrong))
    for va, owner, old, new in (
            (0x46A5881, TABLE, 0x30, 0x38),    # count word
            (0x46A5940, TABLE, 0x10, 0x18),    # dense length
            (0x46A595B, TABLE, 0xE8, 0xE0),    # stride
            (0x46A59BD, TABLE, 0xD0, 0xC8),    # key offset
            (0x3B832DE, RECORD, 0x78, 0x80),   # second group field
            (0x3B83311, RECORD, 0x18, 0x20),   # second stamp
            (0x4306A48, STAMP, 0x8, 0x10),     # stamp clock
            (0x3B834B9, GROUP, 0x10, 0x18),    # group member
            (0x41AD3EC, 0x41AD3C0, 9, 8),      # record runner arity
            (0x41ADD54, RUNNER, 0x30, 0x18)):  # count child
        total += 1
        caught += bool(binary_facts(patched(image, va, owner, old, new), rel))
    for old, new, target in (
            ("const UAC: usize = 0x9b0;", "const UAC: usize = 0x9f8;", "rust"),
            ("const COUNT: usize = 0x30;", "const COUNT: usize = 0x10;", "rust"),
            ("const LEN: usize = 0x10;", "const LEN: usize = 0x30;", "rust"),
            ("const ROW: usize = 0xe8;", "const ROW: usize = 0xd0;", "rust"),
            ("const KEY: usize = 0xd0;", "const KEY: usize = 0xc8;", "rust"),
            ("const WORDS: [usize; 4] = [0x30, 0x38, 0x40, 0x48];",
             "const WORDS: [usize; 4] = [0x38, 0x30, 0x40, 0x48];", "rust"),
            ("const STAMPS: [usize; 2] = [0, 0x18];", "const STAMPS: [usize; 2] = [0x18, 0];", "rust"),
            ("const STAMP_CLOCK: usize = 8;", "const STAMP_CLOCK: usize = 0xc;", "rust"),
            ("group(words.chain(groups).chain(stamps))", "group(words.chain(stamps).chain(groups))", "rust"),
            ("children[11] = locus_uac::subtree", "children[10] = locus_uac::subtree", "locus")):
        texts = {"rust": source, "locus": locus}
        assert texts[target].count(old) == 1, old
        texts[target] = texts[target].replace(old, new)
        total += 1
        caught += bool(implementation_checks(row, texts["rust"], texts["locus"]))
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
    print("PASS: stamp clock descriptor 0x6482708 is the Context time descriptor (captures row 0.0.5)")
    rel = relative_relocations(image.data)
    fails = binary_facts(image, rel)
    assert not fails, fails
    print(f"PASS: {len(DESCRIPTORS)} descriptors, {len(SLOTS)} relocation slot, {len(THUNKS)} thunk, "
          f"{sum(map(len, SITES.values()))} instruction sites and {len(ARITY)} runner arity checks")
    for va, (pairs, runner) in GROUPS.items():
        print(f"PASS: record visitor {va:#x}: {len(pairs)} singleton groups via {runner:#x}: "
              + ", ".join(f"+{off:#x}:{desc:#x}" for off, desc in pairs))
    for va in (TABLE, RUNNER, RECORD, GROUP, STAMP, *(r for r in ARITY if r != RUNNER), ADDRESS):
        end, digest, body = image.decode(va)
        print(f"  FDE {va:#x}..{end:#x} sha256 {digest} ({len(body)} instructions)")
    source, locus = RUST.read_text(), LOCUS.read_text()
    fails = implementation_checks(rows["0.11"], source, locus)
    assert not fails, fails
    print("PASS: Rust table words, row geometry, record offsets, column order and child 11 wiring match")
    caught, total = controls(image, rel, rows["0.11"], source, locus)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml",
               "--test", "checkpoint_locus_uac", "--test", "checkpoint_locus", "--test", "checkpoint_locus_vlt",
               "--test", "checkpoint_locus_uar", "--test", "checkpoint_locus_msc", "--test", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus_uac, checkpoint_locus, checkpoint_locus_vlt, "
              "checkpoint_locus_uar, checkpoint_locus_msc and checkpoint_root tests")


if __name__ == "__main__":
    main()
