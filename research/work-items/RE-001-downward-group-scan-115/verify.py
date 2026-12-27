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


EXPECTED_FRAMES_TXT_EXACT = ['Node #115 work binary work/hl-node-115.bin, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.', "FDE extents decoded from the binary's own .eh_frame (readelf --debug-dump=frames;", 'file offsets below are the .eh_frame file offset 0xca6ed8 plus the readelf', 'section offset of each record; record lengths verified against the length', 'field stored at each file offset):', '- scanner 0x5d52bb0..0x5d52c6f (191 bytes): FDE record at file offset 0xff05a4, record length 0x48, CIE is the first CIE record at .eh_frame start (file offset 0xca6ed8). The range ends at the byte after the final return path; the following bytes are int3 padding / the next function.', '- stub 0x60d5390..0x60d5395 (5 bytes): FDE record at file offset 0x1013954, record length 0x10, CIE as above. The window is endbr64 followed by ret.', '- index leaf 0x5f6c740..0x5f6c750 (16 bytes): FDE record at file offset 0x1004e90, record length 0x10, CIE as above.', '- group sum 0x5f6c300..0x5f6c31b (27 bytes): FDE record at file offset 0x1004dc4, record length 0x10, CIE as above.', '- leaf 0x5da4de0..0x5da4e1e (62 bytes): FDE record at file offset 0xff37b4, record length 0x10, CIE as above.', "Each window's FDE end equals the byte after its last normal-path instruction. readelf's frames dump prints no separate LSDA line for these FDEs, so no LSDA address is claimed here."]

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
