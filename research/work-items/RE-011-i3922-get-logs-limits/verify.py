#!/usr/bin/env python3
"""RE-011 #3922: re-derive the eth_getLogs limit facts from the pinned node #115 bytes.

Static checks (FDE extents, instruction bytes, RIP-relative targets, .rodata templates, the
u64 argument and the converter table), then the interpreted vectors and their mutation
controls through emulate.py --check. Nothing is executed. Exit status 0 means every check held.

    python3 -B research/work-items/RE-011-i3922-get-logs-limits/verify.py
"""

import pathlib
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

FDES = {  # .eh_frame FDE start -> end
    0x2A2CB70: 0x2A2F0C7,  # eth_getLogs request poll
    0x294A360: 0x294A3D8,  # alloc::fmt::format with a static-str fast path
    0x232DF90: 0x232DFEE,  # block resolver (evm_store.rs:452, RE-015 stream F)
    0x1705060: 0x170517C,  # JSON-RPC error converter
    0x5BDBF30: 0x5BDCFBF,  # delegated EthApiError conversion
}
RIP_TARGETS = {  # instruction VA -> referenced VA
    0x2A2CFF5: 0x459C00,   # &1000u64 for the set-limit message
    0x2A2D013: 0x433A74,   # set-limit template
    0x2A2D828: 0x459C00,   # &1000u64 for the span message
    0x294A36D: 0x444D10,   # span template (static-str arm)
    0x294A39B: 0x444D10,   # span template (format arm)
}
CALLS = {0x2A2D856: 0x294A360, 0x2A2D528: 0x2A04070, 0x2A2D8EC: 0x2502740, 0x2A2D3F6: 0x232DF90,
         0x2A2D44A: 0x232DF90, 0x2A2D347: 0x232DF90, 0x2A2D63C: 0x5C842E0}
TEMPLATES = {
    0x433A74: b"\x33query exceeds max addresses or topics per position \xc0\x00",
    0x444D10: b"\x1equery exceeds max block range \xc0\x00",
    0x43807B: b"\x11block not found: \xc0\x00",
}
RELATIVE = {0x64E2230: 0x1705060, 0x64E2238: 0x5BDBF30, 0x64DF6C8: 0x1689420, 0x64E0A98: 0x1689420,
            0x6445070: None}
CONVERTER_TABLE, CONVERTER_ARMS = 0x941B08, {4: 0x5BDC158, 9: 0x5BDBF5A, 21: 0x5BDC392}
CODE_WORDS = {0x454470: (5, -32602), 0x452880: (7, -32001)}  # (jsonrpsee ErrorCode kind, code)


def main():
    image = x.load_image()
    machine = x.Machine(image)
    blob = image.blob
    failures = []

    def check(ok, text):
        print(("ok   " if ok else "FAIL ") + text)
        if not ok:
            failures.append(text)

    for start, end in FDES.items():
        check(image.fde(start) == (start, end), "FDE %#x..%#x" % (start, end))
    for va, target in RIP_TARGETS.items():
        row = x.decode(machine.read_code, va)
        check(row.op == "lea" and row.b[1] is None and row.b[4] == target,  # decode resolves RIP-relative
              "lea at %#x -> %#x" % (va, target))
    for va, target in CALLS.items():
        row = x.decode(machine.read_code, va)
        check(row.op == "call" and row.target == target, "call at %#x -> %#x" % (va, target))
    for va, text in TEMPLATES.items():
        check(bytes(blob[image.offset(va):image.offset(va) + len(text)]) == text, "template at %#x %r" % (va, text))
    value = struct.unpack_from("<Q", blob, image.offset(0x459C00))[0]
    check(value == 1000, "u64 at 0x459c00 = %d" % value)
    relative = image.relative()
    for slot, target in RELATIVE.items():
        if target is not None:
            check(relative.get(slot) == target, "RELATIVE %#x -> %#x" % (slot, target))
    path, line, column = image.location(0x6445070, relative)
    check((path, line, column) == ("evm_rpc/src/evm_store.rs", 155, 37), "Location 0x6445070 = %s:%d:%d" % (path, line, column))
    for tag, arm in CONVERTER_ARMS.items():
        rel = struct.unpack_from("<i", blob, image.offset(CONVERTER_TABLE) + 4 * tag)[0]
        check(CONVERTER_TABLE + rel == arm, "EthApiError tag %d -> arm %#x" % (tag, arm))
    for va, (kind, code) in CODE_WORDS.items():
        got_kind, got_code = struct.unpack_from("<Ii", blob, image.offset(va))
        check((got_kind, got_code) == (kind, code), "code word %#x = kind %d code %d" % (va, kind, code))

    run = subprocess.run([sys.executable, "-B", str(HERE / "emulate.py"), "--check"], capture_output=True, text=True)
    print(run.stdout, end="")
    check(run.returncode == 0, "emulate.py --check")
    print("%d failures" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
