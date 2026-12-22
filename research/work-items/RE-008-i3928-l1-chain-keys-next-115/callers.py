#!/usr/bin/env python3
"""List every direct rel32 call or jmp in #115 .text to each function of this packet (owner evidence)."""
import hashlib, re, struct, sys
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "tools/byte_progress.py").is_file())
from elftools.elf.elffile import ELFFile  # noqa: E402

path = ROOT / "artifacts/node/115/hl-node"
assert hashlib.sha256(path.read_bytes()).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with path.open("rb") as f:
    text = ELFFile(f).get_section_by_name(".text")
    data, base = text.data(), text["sh_addr"]
for a in (0x3D3AF50, 0x3D3B230, 0x3DC77C0, 0x451E590):
    hits = [hex(base + m.start()) for m in re.finditer(rb"[\xe8\xe9]", data)
            if m.start() + 5 <= len(data) and base + m.start() + 5 + struct.unpack_from("<i", data, m.start() + 1)[0] == a]
    print(hex(a), "direct callers", hits)
