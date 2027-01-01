"""Caller census for node #115 HashLinkListRep slot-0x08 windows.

Method (same as the neighbouring RE packets): per-byte scan of
the .text file bytes for e8/e9 opcodes, decoding the rel32 target in
objdump virtual-address space (.text file offset = VA - 0x1000), plus
a whole-file qword search for the target VA and a .rela.dyn parse for
R_X86_64_RELATIVE slots whose addend is the target. Prints the
direct call sites, tail jumps, qword hits and RELATIVE slots.
A site counts as verified when the byte scan decodes its rel32 to
exactly the target AND the site appears as a call/jump instruction
in objdump output disassembled from its containing FDE start (see
gen_records.py, which cross-checks the printed sites against the
full-text disassembly). Note: a vtable slot is zero in the file and
is resolved only by its RELATIVE entry, so any qword hit that is a
RELATIVE entry's addend field is not a separate reference.
"""

import struct
import sys

TARGETS = (
    0x605F700,  # HashLinkListRep slot-0x08 host
    0x605F6D6,  # host landing-pad cleanup
    0x605EB40,  # HashLinkListRep factory slot-0x98 ctor
    0x605EA00,  # HashLinkListRep slot-0x00 dtor
    0x61BD4F0,  # varint32 decoder
    0x5E9AF30,  # canonical InternalKeySliceTransform slot-0x98
    0x61C38A0,  # 64-bit hash
    0x61C7E30,  # hex encode (re-shipped)
    0x605F290,  # 0x38-byte index builder (re-shipped)
    0x605F340,  # index insert with rehash (re-shipped)
    0x5FCEF60,  # level-gated log dispatch (re-shipped)
)
TEXT_OFF, TEXT_SIZE = 0x1418300, 0x4FD7700
RELA_OFF, RELA_SIZE = 0x6BE8, 0x163CC8


def main(path="work/hl-node-115.bin"):
    data = open(path, "rb").read()
    if len(data) < TEXT_OFF + TEXT_SIZE:
        raise ValueError("truncated text segment")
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
