"""Bind the compact Locus children read by hl-node to pinned node #115 bytes.

Static only: reads the authenticated ELF, re-runs the three upstream packet
verifiers this unit depends on, checks the visitor routes they do not cover,
binds the Rust offsets to the binary-derived capture table, and applies
mutation controls. With --cargo it also runs the hl-node tests.
"""

import argparse
import csv
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from freeze_snapshot_115 import read_va, relative_relocations, rip_target, sections  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"
ITEMS = ROOT / "research/work-items"
CAPTURES = ITEMS / "RE-009-node115-locus-context-root-captures/captures.tsv"
LOCUS_RS = ROOT / "src/hl-node/src/checkpoint_root/locus.rs"
UPSTREAM = (
    "RE-009-node115-locus-context-root-captures",
    "RE-009-node115-context-option-root-leaves",
    "RE-009-i11359-locus-scalar-root",
)
QWORD, BYTE, TIME = 0x14199B0, 0x1419D40, 0x3D5E950
QWORD_THUNKS = (0x457D610, 0x4303720)
HARDFORK, TX_INDEX = 0x4306E30, 0x45146F0


def file_offset(data, va):
    (sec,) = [s for s in sections(data)
              if s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]]
    return sec["offset"] + va - sec["address"]


def table():
    with CAPTURES.open(newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    return {r["path"]: r for r in rows}


def binary_checks(data, rows):
    """Return a list of failures; empty means every check passed."""
    fails = []
    rels = relative_relocations(data)

    def expect(cond, what):
        if not cond:
            fails.append(what)

    # Time visitor: one tail jump through a slot bound to the clock leaf
    # writer shared with the standalone Exchange clocks.
    expect(rip_target(data, TIME, b"\xff\x25", 6) == 0x64DF5A0, "time thunk slot")
    expect(rels.get(0x64DF5A0) == 0x141B1E0, "time slot target")
    for thunk in QWORD_THUNKS:
        expect(rip_target(data, thunk, b"\xff\x25", 6) == 0x64DF530, f"thunk {thunk:#x}")
    expect(rels.get(0x64DF530) == QWORD, "qword slot target")
    # One-byte writer: movzbl (%rdi); capacity test against 1; movb; incq.
    for va, enc in ((0x1419D45, "0fb60f"), (0x1419D61, "4883fa01"),
                    (0x1419D6B, "880c02"), (0x1419D6E, "48ffc0")):
        expect(read_va(data, va, len(enc) // 2) == bytes.fromhex(enc), f"byte writer {va:#x}")
    # Qword writer: movq (%rdi); capacity test against 8; store; add 8.
    for va, enc in ((0x14199B5, "488b0f"), (0x14199D2, "4883fa08"),
                    (0x14199DC, "48890c02"), (0x14199E0, "4883c008")):
        expect(read_va(data, va, len(enc) // 2) == bytes.fromhex(enc), f"qword writer {va:#x}")
    # Every Locus and Context descriptor still binds the tabled visitor and
    # constructor (+0x18 visit, +0x20 create).
    for path, row in rows.items():
        descriptor = int(row["descriptor"], 16)
        expect(rels.get(descriptor + 0x18) == int(row["visit"], 16), f"{path} visit")
        expect(rels.get(descriptor + 0x20) == int(row["create"], 16), f"{path} create")
    return fails


def context_classes(rows):
    """Visitor class and offset for the 13 Context inputs, from the table."""
    out = []
    for i in range(13):
        row = rows[f"0.0.{i}"]
        visit = int(row["visit"], 16)
        kind = {QWORD: "qword", BYTE: "byte", TIME: "time", HARDFORK: "pair",
                TX_INDEX: "option"}.get(visit)
        if visit in QWORD_THUNKS:
            kind = "qword"
        out.append((row["key"], kind, int(row["compact_offset"], 16)))
    return out


def rust_context(source):
    """Ordered (kind, offset) reads in the Rust Context visitor body."""
    body = source[source.index("fn context("):source.index("pub(super) fn children(")]
    tail = body[body.index("Some(dense(["):]
    reads = []
    for line in tail.splitlines():
        m = re.search(r"// (\d+) (\w+)", line)
        if not m:
            continue
        if "dense([qword(image, " in line:
            a, b = re.findall(r"qword\(image, (0x[0-9a-f]+)\)", line)
            reads.append((m.group(2), "pair", int(a, 16), int(b, 16)))
        elif "qword(image," in line:
            reads.append((m.group(2), "qword", int(re.search(r"0x[0-9a-f]+", line).group(), 16)))
        elif "clock(&image[" in line:
            a, b = re.findall(r"0x[0-9a-f]+", line)[:2]
            reads.append((m.group(2), "time", int(a, 16), int(b, 16) - int(a, 16)))
        elif "tx_index" in line:
            reads.append((m.group(2), "option"))
        elif "use_system_nonce" in line:
            reads.append((m.group(2), "byte"))
    opt = re.search(r"\(image\[\.\.4\]", body) and re.search(r"qword\(image, (0x[0-9a-f]+)\)", body)
    byte = re.search(r"let use_system_nonce = image\[(0x[0-9a-f]+)\]", body)
    return reads, int(opt.group(1), 16), int(byte.group(1), 16)


def implementation_checks(rows, source):
    fails = []
    reads, option_value, byte_at = rust_context(source)
    classes = context_classes(rows)
    if len(reads) != 13:
        return [f"Rust Context visits {len(reads)} inputs, not 13"]
    for (key, kind, at), read in zip(classes, reads):
        if read[0] != key or read[1] != kind:
            fails.append(f"Context order {key}/{kind} != {read[:2]}")
        elif kind == "qword" and read[2] != at:
            fails.append(f"{key} offset {read[2]:#x} != {at:#x}")
        elif kind == "pair" and (read[2], read[3]) != (at, at + 8):
            fails.append(f"{key} pair offsets")
        elif kind == "time" and (read[2], read[3]) != (at, 12):
            fails.append(f"{key} clock extent")
        elif kind == "option" and (at, option_value) != (0, 8):
            fails.append("tx_index tag/value offsets")
        elif kind == "byte" and byte_at != at:
            fails.append("use_system_nonce offset")
    names = re.search(r"LOCUS_FIELDS: \[&str; LOCUS_CHILD_COUNT\] = \[(.*?)\];", source, re.S)
    rust_names = re.findall(r'"(\w+)"', names.group(1))
    if rust_names != [rows[f"0.{i}"]["key"] for i in range(16)]:
        fails.append("Locus child names/order")
    qus = int(re.search(r"const QUS: usize = (0x[0-9a-f]+);", source).group(1), 16)
    if qus != int(rows["0.9"]["compact_offset"], 16) or rows["0.9"]["key"] != "qus":
        fails.append("qus offset")
    return fails


def controls(data, rows, source):
    """Each mutation must be detected."""
    caught = 0
    total = 0
    for path in ("0.0", "0.9", "0.0.1", "0.0.3", "0.0.5", "0.0.11"):
        for column in ("visit", "create"):
            mutated = {p: dict(r) for p, r in rows.items()}
            mutated[path][column] = hex(int(rows[path][column], 16) + 0x10)
            total += 1
            caught += bool(binary_checks(data, mutated))
    for old, new in (("qword(image, 0x38)", "qword(image, 0x40)"),
                     ("qword(image, 0x30),", "qword(image, 0x28),"),
                     ("clock(&image[0x6c..0x78])", "clock(&image[0x60..0x6c])"),
                     ("dense([qword(image, 0x18), qword(image, 0x20)])",
                      "dense([qword(image, 0x20), qword(image, 0x18)])"),
                     ("image[0x78]", "image[0x79]"),
                     ("const QUS: usize = 0xb78;", "const QUS: usize = 0xb80;"),
                     ('"uaR", "blp"', '"blp", "uaR"')):
        assert source.count(old) >= 1, old
        total += 1
        caught += bool(implementation_checks(rows, source.replace(old, new, 1)))
    # Widen the one-byte writer's capacity test from 1 to 2.
    wrong = bytearray(data)
    wrong[file_offset(data, 0x1419D61) + 3] = 0x02
    total += 1
    caught += bool(binary_checks(bytes(wrong), rows))
    return caught, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo", action="store_true", help="also run the hl-node tests")
    args = parser.parse_args()
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, "target digest"
    print(f"PASS: authenticated node #115 {SHA} ({len(data):,} bytes)")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    for item in UPSTREAM:
        run = subprocess.run([sys.executable, "-B", str(ITEMS / item / "verify.py")],
                             cwd=ROOT, env=env, capture_output=True, text=True)
        assert run.returncode == 0, f"{item}: {run.stdout}{run.stderr}"
        print(f"PASS: upstream {item}/verify.py")
    rows = table()
    assert len(rows) == 29
    fails = binary_checks(data, rows)
    assert not fails, fails
    print("PASS: 29 Locus/Context descriptors bind their tabled visitors and constructors")
    print("PASS: time visitor 0x3d5e950 -> slot 0x64df5a0 -> 0x141b1e0; qword thunks -> 0x14199b0")
    print("PASS: byte writer 0x1419d40 appends one byte; qword writer 0x14199b0 appends eight")
    source = LOCUS_RS.read_text()
    fails = implementation_checks(rows, source)
    assert not fails, fails
    print("PASS: Rust Context reads 13 inputs in table order with tabled offsets and widths")
    print("PASS: Rust Locus names follow paths 0.0-0.15; qus descriptor at +0xb78")
    caught, total = controls(data, rows, source)
    assert caught == total, f"controls {caught}/{total}"
    print(f"PASS: {caught}/{total} mutation controls rejected")
    if args.cargo:
        cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path",
               "src/hl-node/Cargo.toml", "--test", "checkpoint_locus", "--test",
               "checkpoint_root", "--lib", "checkpoint_root"]
        env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work/target"))
        run = subprocess.run(cmd, cwd=ROOT, env=env)
        assert run.returncode == 0, "cargo tests"
        print("PASS: hl-node checkpoint_locus, checkpoint_root and lib checkpoint_root tests")


if __name__ == "__main__":
    main()
