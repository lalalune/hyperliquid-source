"""Caller census for node #115 plain-table index windows.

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
    0x6198900,  # record host
    0x6198CE2,  # record-host landing-pad cleanup
    0x6198D40,  # dump host
    0x6198790,  # chunked entry append
    0x61985F0,  # chunk-ptrs push-back slow path
    0x6198776,  # length-error throw stub
    0x6198230,  # dump bucket-count computer
    0x6198290,  # chain gather
    0x6198370,  # index serializer
    0x61BD410,  # varint32 encoder
    0x5FCEDA0,  # variadic log dispatcher
    0x61C34A0,  # rocksdb::Hash (referenced callee; pinned by #3525)
    0x606B1C0,  # record thunk (re-shipped #3371)
    0x606B130,  # record impl (re-shipped #3371)
    0x606AFA0,  # bucket index (re-shipped #3371)
    0x606BC90,  # ToString entry (re-shipped #3371)
    0x606B6F0,  # text renderer (re-shipped #3371)
    0x61C7E30,  # hex encode (re-shipped #3585/#3561)
    0x606004C,  # third record-thunk call site (inside #3575 host)
    0x6198AE7,  # record-thunk call site (inside record host)
    0x6198E2A,  # record-thunk call site (inside dump host)
    0x606007D,  # ToString call site (inside #3575 host)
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
    for k in range(RELA_SIZE // 24):
        ro, info, add = struct.unpack_from("<QQq", data, RELA_OFF + k * 24)
        if (info & 0xFFFFFFFF) == 8 and add in slots:
            slots[add].append(hex(ro))
    for t in TARGETS:
        print("target", hex(t), flush=True)
        print("  direct calls:", " ".join(calls[t]) if calls[t] else "(none)", flush=True)
        print("  tail jumps:", " ".join(tails[t]) if tails[t] else "(none)", flush=True)
        print("  qword hits (file offsets):",
              " ".join(hits[t]) if hits[t] else "(none)", flush=True)
        print("  RELATIVE slots:", " ".join(slots[t]) if slots[t] else "(none)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
