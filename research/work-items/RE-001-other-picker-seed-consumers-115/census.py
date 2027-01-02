"""Caller census for node #115 remaining per-thread LCG-seed consumers.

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
    0x61C4080,  # per-thread hash seed (re-shipped from #3613)
    0x60D5CD0,  # CPUID logical-processor picker (re-shipped from #3613)
    0x5F6B000,  # oneshot-record builder: two seed sites
    0x5F999D0,  # oneshot-record lookup: one seed site
    0x5FCA940,  # perf-gated flag wait: one seed site
    0x6063150,  # SkipListRep slot 0: geometric height draw
    0x6066B80,  # randomised skiplist descent: one seed site
    0x6066F20,  # SkipListRep slot 14: random-index sampler
    0x60E5610,  # ZSTD CCtx-create consumer: one seed site
    0x60F4A00,  # bitmap-node ctor: one seed site
    0x616F960,  # 0x200-byte ctor: one seed site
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
    addend_fields = {RELA_OFF + k * 24 + 16 for k in range(RELA_SIZE // 24)}
    hits = {t: [] for t in TARGETS}
    for t in TARGETS:
        pat = struct.pack("<Q", t)
        start = 0
        while True:
            j = data.find(pat, start)
            if j < 0:
                break
            if j not in addend_fields:
                hits[t].append(hex(j))
            start = j + 1
    slots = {t: [] for t in TARGETS}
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
