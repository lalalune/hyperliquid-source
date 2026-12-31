"""Census for node #115's decimal-keyed group sum 0x5eee310
and its decimal parser 0x61d0df0.

Scans the whole .text section (file range 0x1418300+0x4fd88a0, vaddr
base 0x1419300, i.e. virtual address = file offset + 0x1000) for direct
e8 calls and e9 tail jumps to each window, for 8-byte little-endian
occurrences of each window start in .text, and scans .rela.dyn/.rela.plt
for RELATIVE addends equal to each window start. Also scans the whole
file for 8-byte little-endian occurrences of each window start
(vtable/data references). Uses bytes.find (C speed) rather than a
per-byte Python loop. Prints a JSON summary to stdout.

Result: the caller has 0 direct calls and 0 tail jumps (virtual-getter
shape); the parser has exactly 10 direct calls (this caller's site
0x5eee343 plus the 9 sites recorded by #2301, sites only, not
claimed). Neither window has a qword hit or a RELATIVE addend; see
records.json.
"""

import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = REPO_ROOT / "work" / "hl-node-115.bin"
TEXT_VMA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD88A0
TARGETS = (0x5EEE310, 0x61D0DF0)


def scan_branch(text, opcode, target):
    if not (type(text) is bytes and type(opcode) is int and 0 <= opcode <= 255
            and type(target) is int and 0 <= target < 2**64):
        raise ValueError("scan_branch arguments")
    hits = []
    start = 0
    while True:
        j = text.find(bytes([opcode]), start)
        if j < 0 or j + 5 > len(text):
            break
        rel = struct.unpack_from("<i", text, j + 1)[0]
        if TEXT_VMA + j + 5 + rel == target:
            hits.append(hex(TEXT_VMA + j))
        start = j + 1
    return hits


def main():
    if sys.argv[1:]:
        raise ValueError("usage: census.py")
    data = BINARY.read_bytes()
    if len(data) < max(TEXT_OFF + TEXT_SIZE, 0x16A8B0 + 0x1A10):
        raise ValueError("truncated binary")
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
        rela = []
        for off, length in ((0x6BE8, 0x163CC8), (0x16A8B0, 0x1A10)):
            for i in range(off, off + length, 24):
                _offset, _info, addend = struct.unpack_from("<QQQ", data, i)
                if addend == target:
                    rela.append(hex(i))
        result[hex(target)] = {
            "direct_calls": scan_branch(text, 0xE8, target),
            "tail_jumps": scan_branch(text, 0xE9, target),
            "qword_hits": qword,
            "whole_file_qword_hits": whole_file,
            "rela_addends": rela,
        }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
