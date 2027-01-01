"""Census for the node #115 recursive teardown function at 0x5f53f50.

Scans the whole .text section (file range 0x1418300+0x4fd7700, vaddr
base 0x1419300) for direct e8 calls and e9 tail jumps to the window,
for 8-byte little-endian occurrences of the window start in .text,
and scans .rela.dyn/.rela.plt for RELATIVE addends equal to the
window start. Also scans the whole file for 8-byte little-endian
occurrences of the window start (vtable/data references). Uses
bytes.find (C speed) rather than a per-byte Python loop. Prints a
JSON summary to stdout.

Every hit must still be confirmed as a real call by reading its
containing function from its FDE start: the hits to 0x5f53f50 are
the e8 call at 0x5f53fe1 inside this window (the recursive self-call)
and the e8 call at 0x5f54f8e inside element reset 0x5f54ee0 (#2232).
"""

import json
import struct
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = REPO_ROOT / "work" / "hl-node-115.bin"
TEXT_VMA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700
TARGETS = (0x5F53F50,)


def scan_branch(text, opcode, target):
    hits = []
    start = 0
    needle = bytes([opcode])
    while True:
        j = text.find(needle, start)
        if j < 0 or j + 5 > len(text):
            break
        rel = struct.unpack_from("<i", text, j + 1)[0]
        if TEXT_VMA + j + 5 + rel == target:
            hits.append(hex(TEXT_VMA + j))
        start = j + 1
    return hits


def main():
    data = BINARY.read_bytes()
    # The census slices .text and unpacks fixed relocation sections;
    # on a truncated binary the slice silently shrank and the first
    # relocation unpack died with a raw struct.error, so a partial
    # census looked like a tool crash rather than a bad input.
    needed = max(TEXT_OFF + TEXT_SIZE, 0x6BE8 + 0x163CC8,
                 0x16A8B0 + 0x1A10)
    if len(data) < needed:
        raise SystemExit(
            'truncated binary: %d bytes, census needs %d'
            % (len(data), needed))
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    result = {}
    for target in TARGETS:
        qword = []
        start = 0
        needle = struct.pack("<Q", target)
        while True:
            j = text.find(needle, start)
            if j < 0:
                break
            qword.append(hex(TEXT_VMA + j))
            start = j + 1
        whole_file = []
        start = 0
        while True:
            j = data.find(needle, start)
            if j < 0:
                break
            whole_file.append(hex(j))
            start = j + 1
        rela_hits = []
        for off, size in [(0x6BE8, 0x163CC8), (0x16A8B0, 0x1A10)]:
            for i in range(off, off + size, 24):
                _, _, addend = struct.unpack_from("<QQq", data, i)
                if addend == target:
                    rela_hits.append(hex(off + (i - off)))
        result[hex(target)] = {
            "direct_calls": scan_branch(text, 0xE8, target),
            "tail_jumps": scan_branch(text, 0xE9, target),
            "qword_hits": qword,
            "relative_addend_hits": rela_hits,
            "qword_hits_whole_file": whole_file,
        }
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
