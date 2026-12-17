"""Scan node 115 .text for rel32 call/jmp/jcc and rip-relative lea references, and .rela.dyn addends, to 0x283c9b0."""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("named_map_eq_115", HERE / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
TARGET = 0x283c9b0


def main():
    blob = v.d.NODE.read_bytes()
    secs = v.sections(blob)
    text = secs[".text"]
    base, off, size = text[3], text[4], text[5]
    data = blob[off:off + size]
    hits = []
    for i in range(len(data) - 7):
        b = data[i]
        if b in (0xE8, 0xE9):
            if base + i + 5 + struct.unpack_from("<i", data, i + 1)[0] == TARGET:
                hits.append(("call" if b == 0xE8 else "jmp", base + i))
        elif b == 0x0F and 0x80 <= data[i + 1] <= 0x8F:
            if base + i + 6 + struct.unpack_from("<i", data, i + 2)[0] == TARGET:
                hits.append(("jcc", base + i))
        elif b in (0x48, 0x4C) and data[i + 1] == 0x8D and data[i + 2] & 0xC7 == 0x05:
            if base + i + 7 + struct.unpack_from("<i", data, i + 3)[0] == TARGET:
                hits.append(("lea", base + i))
    rela = secs[".rela.dyn"]
    dyn = [va for va, info, addend in struct.iter_unpack("<QQq", blob[rela[4]:rela[4] + rela[5]]) if addend == TARGET]
    for kind, va in hits:
        print("%s %#x" % (kind, va))
    print("text references: %d; .rela.dyn addends: %d" % (len(hits), len(dyn)))


if __name__ == "__main__":
    main()
