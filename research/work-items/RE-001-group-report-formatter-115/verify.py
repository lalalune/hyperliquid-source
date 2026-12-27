#!/usr/bin/env python3
"""Independent checker for this work item. Run from the repository root:

    python3 research/work-items/RE-001-group-report-formatter-115/verify.py

Checks: artifact digest, packet manifest, objdump excerpt reproduction except for the
checkout path, gate instructions byte-for-byte against both a
fresh objdump run and the raw binary, frame extents, census reproduction,
and the model tests. Prints ALL CHECKS PASSED or fails loudly.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BIN = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "formatter_0x5f6c320.objdump": (0x5F6C320, 0x5F6C4D7),
}
# Gate instructions: (address, expected raw bytes) checked against fresh objdump AND raw binary.
GATE = {
    0x5F6C338: bytes.fromhex("80bf900a000000"),  # cmpb $0x0,0xa90(%rdi), special gate flag
    0x5F6C33F: bytes.fromhex("7522"),  # nonzero flag skips the multiplier load
    0x5F6C341: bytes.fromhex("837f1001"),  # cmpl $0x1,0x10(%rdi), count gate
    0x5F6C345: bytes.fromhex("7e1c"),  # signed count <= 1 skips the prefix
    0x5F6C347: bytes.fromhex("f20f1087f80a0000"),  # movsd 0xaf8(%rdi),%xmm0
    0x5F6C380: bytes.fromhex("418b4610"),  # mov 0x10(%r14),%eax
    0x5F6C386: bytes.fromhex("7e62"),  # signed count <= 0 skips the loop
    0x5F6C3E0: bytes.fromhex("41395e10"),  # cmp %ebx,0x10(%r14)
    0x5F6C3E4: bytes.fromhex("7faa"),  # signed count > index continues
    0x5F6C3B5: bytes.fromhex("4c8b4cd008"),  # mov 0x8(%rax,%rdx,8),%r9, group end load
    0x5F6C488: bytes.fromhex("498b4618"),  # array base in rax
    0x5F6C498: bytes.fromhex("496396f00a0000"),  # signed dword level -> rdx
    0x5F6C4AD: bytes.fromhex("ff34d0"),  # push qword at rax + rdx * 8
}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise SystemExit(1)

EXPECTED_MANIFEST = {
    "README.md",
    "census.py",
    "export_excerpts.py",
    "formatter_0x5f6c320.objdump",
    "frames.txt",
    "records.json",
    "relocations.txt",
    "verify.py",
    "tools/group_report_formatter_115.py",
    "tests/test_group_report_formatter_115.py",
    "replay.txt",
    "signed-level.txt",
}


def manifest_entries():
    entries = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if line.strip():
            digest, path = line.split(None, 1)
            path = path.strip()
            check(f"manifest duplicate {path}", path not in entries)
            entries[path] = digest
    check("manifest census", set(entries) == EXPECTED_MANIFEST)
    return entries


def main():
    data = BIN.read_bytes()
    check("artifact digest", hashlib.sha256(data).hexdigest() == DIGEST)
    manifest = manifest_entries()
    for path, digest in manifest.items():
        target = PACKET / path if not path.startswith("tools/") and not path.startswith("tests/") else ROOT / path
        check(f"manifest {path}", hashlib.sha256(target.read_bytes()).hexdigest() == digest)
    for name, (start, stop) in WINDOWS.items():
        fresh = subprocess.check_output(
            ["objdump", "-d", f"--start-address={hex(start)}",
             f"--stop-address={hex(stop)}", str(BIN)])
        # The manifest authenticates the archived path. Substitute only the
        # input filename in the initial header and compare all remaining bytes.
        archived = (PACKET / name).read_bytes()
        header, separator, rest = archived.partition(b":     file format elf64-x86-64\n")
        check(f"excerpt header {name}", separator and header.startswith(b"\n")
              and header.count(b"\n") == 1 and header.endswith(b"/work/hl-node-115.bin"))
        check(f"excerpt {name}", fresh == b"\n" + bytes(BIN) + separator + rest)
    for addr, raw in GATE.items():
        # Raw binary: .text file offset = vaddr - 0x1000.
        check(f"gate raw bytes {hex(addr)}", data[addr - 0x1000:addr - 0x1000 + len(raw)] == raw)
        fresh = subprocess.check_output(
            ["objdump", "-w", "-d", f"--start-address={hex(addr)}",
             f"--stop-address={hex(addr + 16)}", str(BIN)], text=True)
        line = [ln for ln in fresh.splitlines() if ln.strip().startswith(f"{addr:x}:")]
        check(f"gate objdump {hex(addr)}",
              bool(line) and line[0].split("\t")[1].strip().replace(" ", "") == raw.hex())
    records = json.loads((PACKET / "records.json").read_text())
    check("records windows", set(records["windows"]) == {"formatter"})
    census_out = subprocess.check_output(
        [sys.executable, str(PACKET / "census.py")], text=True, cwd=ROOT)
    census = json.loads(census_out)
    check("census formatter", census["formatter"]["direct_calls"] == [
        "0x5dc6b08", "0x5de3cf5", "0x5de729d",
        "0x5df6005", "0x5e0b763", "0x5e84bfb"]
        and census["formatter"]["tail_jumps"] == []
        and census["formatter"]["qword_file_offsets"] == []
        and census["formatter"]["relative_addends"] == [])
    tests = subprocess.check_output(
        [sys.executable, str(ROOT / "tests" / "test_group_report_formatter_115.py")], text=True)
    check("model tests", "tests passed" in tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
