"""Caller census for node #115 StatisticsImpl shard-record windows.

Method (same as the neighbouring RE packets): per-byte scan of
the .text file bytes for e8/e9 opcodes, decoding the rel32 target in
objdump virtual-address space (.text file offset = VA - 0x1000), plus
a whole-file qword search for the target VA and a .rela.dyn parse for
R_X86_64_RELATIVE slots whose addend is the target. Prints the
direct call sites, tail jumps, qword hits and RELATIVE slots.
Every site reported here was additionally confirmed as a real
call/jump instruction in objdump output disassembled from its
containing FDE start (see gen_records.py). Note: a vtable slot is
zero in the file and is resolved only by its RELATIVE entry, so any
qword hit that is a RELATIVE entry's addend field is not a separate
reference.
"""

import struct
import sys

TARGETS = (
    0x60D5CD0,  # CPUID logical-processor picker
    0x61C4080,  # per-thread hash seed (re-shipped)
    0x606FBA0,  # StatisticsImpl slot 0xb0: ticker record
    0x606FEF0,  # StatisticsImpl slot 0xd8: histogram record
    0x606FFD0,  # StatisticsImpl slot 0xd0: histogram wrapper
    0x606B1C0,  # HistogramImpl slot 0x20: record thunk (re-shipped)
    0x606B130,  # HistogramImpl record impl (re-shipped)
    0x6071A00,  # StatisticsImpl ctor (re-shipped)
    0x60716D0,  # shard-store builder (re-shipped)
    0x605E170,  # other-system current-shard pointer (cited, not pinned)
    0x61C1E10,  # other-system slot claim (cited, not pinned)
    0x5F0A9C0,  # other-system picker consumer (cited, not pinned)
)
TEXT_OFF, TEXT_SIZE = 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8


def main(path="work/hl-node-115.bin"):
    data = open(path, "rb").read()
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    calls = {t: [] for t in TARGETS}
    tails = {t: [] for t in TARGETS}
    for i in range(len(text) - 5):
        op = text[i]
        if op in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            va = TEXT_OFF + i + 0x1000
            target = va + 5 + rel
            if target in calls:
                (calls if op == 0xE8 else tails)[target].append(hex(va))
    hits = {t: [] for t in TARGETS}
    for t in TARGETS:
        pat = struct.pack("<Q", t)
        start = 0
        while True:
            j = data.find(pat, start)
            if j < 0:
                break
            hits[t].append(hex(j))
            start = j + 1
    slots = {t: [] for t in TARGETS}
    if RELA_SIZE % 24:
        raise ValueError('truncated relocation entry')
    for k in range(RELA_SIZE // 24):
        ro, info, add = struct.unpack_from("<QQq", data, RELA_OFF + k * 24)
        if (info & 0xFFFFFFFF) == 8 and add in slots:
            slots[add].append(hex(ro))
    for t in TARGETS:
        print("target", hex(t))
        print("  direct calls:", " ".join(calls[t]) if calls[t] else "(none)")
        print("  tail jumps:", " ".join(tails[t]) if tails[t] else "(none)")
        print("  qword hits (file offsets):",
              " ".join(hits[t]) if hits[t] else "(none)")
        print("  RELATIVE slots:", " ".join(slots[t]) if slots[t] else "(none)")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
