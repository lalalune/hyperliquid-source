#!/usr/bin/env python3
"""List direct E8 call sites and absolute 8-byte pointers to node #115 0x2c7fd80."""
import re, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  

TARGET = 0x2C7FD80
raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
text = [s for s in sections(raw) if s["name"] == ".text"][0]
body = raw[text["offset"]:text["offset"] + text["size"]]
base = text["address"]
calls = []
for m in re.finditer(b"\xe8", body):
    i = m.start()
    if i + 5 > len(body):
        break
    if base + i + 5 + struct.unpack("<i", body[i + 1:i + 5])[0] == TARGET:
        calls.append(hex(base + i))
print("direct calls to 0x2c7fd80:", calls)
print("absolute pointers to 0x2c7fd80:", [hex(m.start()) for m in re.finditer(re.escape(struct.pack("<Q", TARGET)), raw)])
