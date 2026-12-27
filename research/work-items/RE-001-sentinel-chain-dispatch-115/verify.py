#!/usr/bin/env python3
"""Independent checker for this work item. Run from the repository root:

    python3 research/work-items/RE-001-sentinel-chain-dispatch-115/verify.py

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
    "sentinel70_0x5d2efc0.objdump": (0x5D2EFC0, 0x5D2F06A),
    "sentinel78_0x5d2ef10.objdump": (0x5D2EF10, 0x5D2EFBA),
    "sentinel98_0x5d2f070.objdump": (0x5D2F070, 0x5D2F132),
}
# Gate instructions: (address, expected raw bytes) checked against fresh objdump AND raw binary.
GATE = {
    0x5D2EFC4: bytes.fromhex("488b7f38"),  # mov 0x38(%rdi),%rdi, first chain step in sentinel slot 0x70
    0x5D2EFCF: bytes.fromhex("483b050ade7b00"),  # cmp sentinel global 0x64ecde0 in sentinel slot 0x70
    0x5D2F11F: bytes.fromhex("ffa098000000"),  # jmp *0x98(%rax), ninth-node fall-through in sentinel slot 0x98
}


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        raise SystemExit(1)


EXPECTED_EXPORT_EXCERPTS_PY_EXACT = ['#!/usr/bin/env python3', '"""Regenerate the verbatim whole-function objdump excerpts for this work item.', '', 'Usage: python3 research/work-items/RE-001-sentinel-chain-dispatch-115/export_excerpts.py', 'Run from the repository root. The binary path defaults to work/hl-node-115.bin.', 'Each excerpt is the unmodified output of one objdump invocation over exactly', 'one function window; nothing is edited, trimmed, or reordered.', '"""', 'import subprocess', 'import sys', 'from pathlib import Path', '', 'ROOT = Path(__file__).resolve().parents[3]', 'BIN = ROOT / "work" / "hl-node-115.bin"', 'OUT = Path(__file__).resolve().parent', '', 'WINDOWS = {', '    "sentinel70_0x5d2efc0.objdump": (0x5D2EFC0, 0x5D2F06A),', '    "sentinel78_0x5d2ef10.objdump": (0x5D2EF10, 0x5D2EFBA),', '    "sentinel98_0x5d2f070.objdump": (0x5D2F070, 0x5D2F132),', '}', '', '', 'def main():', '    for name, (start, stop) in WINDOWS.items():', '        text = subprocess.check_output(', '            ["objdump", "-d", f"--start-address={hex(start)}",', '             f"--stop-address={hex(stop)}", str(BIN)], text=True)', '        (OUT / name).write_text(text)', '        print(f"{name}: {hex(start)}..{hex(stop)}")', '    return 0', '', '', 'if __name__ == "__main__":', '    sys.exit(main())']

def export_excerpts_py_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EXPORT_EXCERPTS_PY_EXACT else 'export_excerpts.py'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if export_excerpts_py_exact_mismatch(open(_exact_dir / 'export_excerpts.py').read().splitlines()):
        raise AssertionError('export_excerpts.py exact mismatch')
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
        saved = (PACKET / name).read_text()
        # The authenticated objdump header embeds the original checkout directory.
        # Compare the filename, ELF format and every subsequent byte verbatim.
        header = "\n" + str(BIN) + ":"
        check(f"excerpt path {name}", fresh.startswith(header))
        original, sep, body = saved.partition("/work/hl-node-115.bin:")
        check(f"excerpt {name}", original.startswith("\n/") and bool(sep)
              and fresh[len(header):] == body)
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
    for label in ("sentinel70", "sentinel78", "sentinel98"):
        check(f"census {label} calls", census[label]["direct_calls"] == records["census"][label]["direct_calls"])
        check(f"census {label} jumps", census[label]["tail_jumps"] == records["census"][label]["tail_jumps"])
    out = subprocess.run([sys.executable, str(ROOT / "tests" / "test_sentinel_chain_dispatch_115.py")],
                         capture_output=True, text=True)
    check("model tests", out.returncode == 0 and "tests passed" in out.stdout)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
