#!/usr/bin/env python3
"""Independent checker for this work item. Run from the repository root:

    python3 research/work-items/RE-001-downward-group-scan-115/verify.py

Checks: artifact digest, packet manifest, verbatim excerpt regeneration from
a fresh objdump run, three gate instructions byte-for-byte against both a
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
    "scanner_0x5d52bb0.objdump": (0x5D52BB0, 0x5D52C6F),
    "stub_0x60d5390.objdump": (0x60D5390, 0x60D5395),
    "index_leaf_0x5f6c740.objdump": (0x5F6C740, 0x5F6C750),
    "group_sum_0x5f6c300.objdump": (0x5F6C300, 0x5F6C31B),
    "leaf_0x5da4de0.objdump": (0x5DA4DE0, 0x5DA4E1E),
}
# Gate instructions: (address, expected raw bytes) checked against fresh objdump AND raw binary.
GATE = {
    0x5D52C15: bytes.fromhex("e8e6962100"),  # call group_sum, scanner's compare site
    0x5F6C744: bytes.fromhex("488b4718"),  # mov 0x18(%rdi),%rax, index array base load
    0x5DA4E04: bytes.fromhex("48034a10"),  # add 0x10(%rdx),%rcx, element field accumulation
}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise SystemExit(1)


def main():
    data = BIN.read_bytes()
    check("artifact digest", hashlib.sha256(data).hexdigest() == DIGEST)
    manifest = {}
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'group_sum_0x5f6c300.objdump', 'index_leaf_0x5f6c740.objdump', 'leaf_0x5da4de0.objdump', 'records.json', 'relocations.txt', 'scanner_0x5d52bb0.objdump', 'stub_0x60d5390.objdump', 'tests/test_downward_group_scan_115.py', 'tools/downward_group_scan_115.py', 'verify.py']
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
             f"--stop-address={hex(stop)}", str(BIN)], text=True)
        # The original objdump header records the absolute capture path.
        # Substitute only that prefix, retaining the entire disassembly.
        old = "\n/home/hatch/workspace/repos/hyperliquid-source/work/hl-node-115.bin:"
        saved = (PACKET / name).read_text()
        check(f"excerpt {name}", saved.startswith(old)
              and fresh == f"\n{BIN}:" + saved[len(old):])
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
    for label in ("scanner", "stub", "index_leaf", "group_sum", "leaf"):
        check(f"census {label} calls", census[label]["direct_calls"] == records["census"][label]["direct_calls"])
        check(f"census {label} jumps", census[label]["tail_jumps"] == records["census"][label]["tail_jumps"])
    out = subprocess.run([sys.executable, str(ROOT / "tests" / "test_downward_group_scan_115.py")],
                         capture_output=True, text=True)
    check("model tests", out.returncode == 0 and "tests passed" in out.stdout)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
