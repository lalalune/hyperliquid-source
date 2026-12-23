#!/usr/bin/env python3
"""List every direct rel32 call or jmp in #115 .text to each function of this packet, with the
owners.tsv row (RE-001, Git LFS) of the function that holds each call site (owner evidence)."""
import bisect, gzip, hashlib, re, struct, sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/byte_progress.py").is_file())
from elftools.elf.elffile import ELFFile  # noqa: E402

path = ROOT / "artifacts/node/115/hl-node"
assert hashlib.sha256(path.read_bytes()).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with path.open("rb") as f:
    text = ELFFile(f).get_section_by_name(".text")
    data, base = text.data(), text["sh_addr"]
rows = [l.rstrip(chr(10)).split(chr(9)) for l in gzip.open(ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz", "rt")]
owners = rows[1:]
starts = [int(r[0], 16) for r in owners]
for a in (0x3D98E30, 0x3D9B280, 0x3D99FF0, 0x3D992B0):
    hits = [hex(base + m.start()) for m in re.finditer(rb"[\xe8\xe9]", data)
            if m.start() + 5 <= len(data) and base + m.start() + 5 + struct.unpack_from("<i", data, m.start() + 1)[0] == a]
    print(hex(a), "direct callers", hits)
    for h in hits:
        row = owners[bisect.bisect_right(starts, int(h, 16)) - 1]
        print("   ", h, "in", row[0], row[2], "B:", row[4], row[5] or "-", row[6], "|", row[7])
