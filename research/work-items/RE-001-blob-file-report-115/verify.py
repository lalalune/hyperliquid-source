#!/usr/bin/env python3
"""Independent checker for this work item. Run from the repository root:

    python3 research/work-items/RE-001-blob-file-report-115/verify.py

Checks: artifact digest, packet manifest, exact objdump excerpt regeneration
apart from the checkout directory, three gate instructions against both a
fresh objdump run and the raw binary, frame extents, census reproduction,
and the model tests. Prints ALL CHECKS PASSED or fails loudly.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
BIN = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOWS = {
    "reporter_0x5ef0670.objdump": (0x5EF0670, 0x5EF0A3C),
    "leaf_0x5dd3570.objdump": (0x5DD3570, 0x5DD357D),
}
# Gate instructions: (address, expected raw bytes) checked against fresh objdump AND raw binary.
GATE = {
    0x5EF06CA: bytes.fromhex("e8a12eeeff"),  # call leaf in the reporter
    0x5EF0710: bytes.fromhex("f20f5ec8"),    # divsd %xmm0,%xmm1 (the ratio)
    0x5DD3578: bytes.fromhex("4883c03e"),    # add $0x3e,%rax in the leaf
}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise SystemExit(1)


def matches_excerpt(saved, fresh):
    # The manifest authenticates the complete archived export. Only the
    # checkout directory in objdump's first header varies between machines.
    suffix = b"/work/hl-node-115.bin:     file format elf64-x86-64\n"
    directory, marker, body = saved.partition(suffix)
    if (not marker or not body or not directory.startswith(b"\n/")
            or directory.count(b"\n") != 1 or b"\r" in directory):
        return False
    return fresh == b"\n" + os.fsencode(ROOT) + suffix + body


EXPECTED_FRAMES_TXT_EXACT = ['Node #115 work binary work/hl-node-115.bin, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', "FDE extents decoded from the binary's own .eh_frame (tools/fde_extents.py", 'eh_frame_records logic; offsets below are file offsets of the records):', '- reporter 0x5ef0670..0x5ef0a3c (972 bytes): FDE record at file offset 0x13ead0c, record length 0x50, CIE record at file offset 0x13d7108, LSDA at file offset 0x413c8f (landing pads at 0x5ef0a18..0x5ef0a37 belong to this FDE).', '- leaf 0x5dd3570..0x5dd357d (13 bytes): FDE record at file offset 0xff52b8, record length 0x10, CIE record at file offset 0xca6ed8, no LSDA.', "Each window's FDE end equals the byte after its ret, and the following bytes are int3 padding."]

def frames_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_TXT_EXACT else 'frames.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if frames_txt_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    data = BIN.read_bytes()
    check("artifact digest", hashlib.sha256(data).hexdigest() == DIGEST)
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if line.strip():
            digest, path = line.split(None, 1)
            manifest[path.strip()] = digest
    for path, digest in manifest.items():
        target = PACKET / path if not path.startswith("tools/") and not path.startswith("tests/") else ROOT / path
        check(f"manifest {path}", hashlib.sha256(target.read_bytes()).hexdigest() == digest)
    for name, (start, stop) in WINDOWS.items():
        fresh = subprocess.check_output(
            ["objdump", "-d", f"--start-address={hex(start)}",
             f"--stop-address={hex(stop)}", str(BIN)])
        check(f"excerpt {name}", matches_excerpt((PACKET / name).read_bytes(), fresh))
    for addr, raw in GATE.items():
        # Raw binary: .text file offset = vaddr - 0x1000.
        check(f"gate raw bytes {hex(addr)}", data[addr - 0x1000:addr - 0x1000 + len(raw)] == raw)
        fresh = subprocess.check_output(
            ["objdump", "-d", f"--start-address={hex(addr)}",
             f"--stop-address={hex(addr + len(raw))}", str(BIN)], text=True)
        check(f"gate in fresh objdump {hex(addr)}", " ".join(f"{b:02x}" for b in raw) in fresh.replace("\t", " "))
    records = json.loads((PACKET / "records.json").read_text())
    census = json.loads(subprocess.check_output(
        [sys.executable, str(PACKET / "census.py")], text=True))
    for label, key in (("reporter", "reporter"), ("leaf", "leaf")):
        check(f"census {label} calls", census[key]["direct_calls"] == records["census"][label]["direct_calls"])
        check(f"census {label} jumps", census[key]["tail_jumps"] == records["census"][label]["tail_jumps"])
    out = subprocess.run([sys.executable, str(ROOT / "tests" / "test_blob_file_report_115.py")],
                         capture_output=True, text=True)
    check("model tests", out.returncode == 0 and "tests passed" in out.stdout)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
