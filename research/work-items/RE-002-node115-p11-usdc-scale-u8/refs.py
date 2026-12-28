#!/usr/bin/env python3
"""Referents of the three windows: direct callee (registered label), the Expected vtable at the first lea and the
string its fmt method writes. Reads only the #115 image and the registry; run from anywhere in a checkout."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections  # noqa: E402

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
secs = [s for s in sections(data) if s["address"] and s["type"] != 8]


def at(a, n):
    for s in secs:
        if s["address"] <= a and a + n <= s["address"] + s["size"]:
            return data[s["offset"] + a - s["address"]:s["offset"] + a - s["address"] + n]
    return b""


rela = {}
for s in sections(data):
    if s["name"] == ".rela.dyn":
        for off, info, add in struct.iter_unpack("<QQq", data[s["offset"]:s["offset"] + s["size"]]):
            rela[off] = add
labels = {w["start"]: w["id"] for w in load_registry(ROOT)["windows"] if w["target"] == "node115"}
rip = lambda a, o: a + o + 4 + struct.unpack("<i", at(a + o, 4))[0]
for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]:
    a = r["start"]
    vt = rip(a, 0x23)
    fmt = rela.get(vt + 24)
    # expecting body: mov rdi,[rsi]; mov rax,[rsi+8]; mov rax,[rax+0x18]; lea rsi,[rip+d]; mov edx,len; jmp rax
    ok = at(fmt + 0xb, 3) == bytes.fromhex("488d35")
    text = at(rip(fmt, 0xe), struct.unpack("<I", at(fmt + 0x13, 4))[0]) if ok else b"?"
    call = rip(a, 0x6a)
    print(hex(a), "call", hex(call), labels.get(call, "-"), "vtable", hex(vt), "fmt", hex(fmt),
          labels.get(fmt, "-"), repr(text.decode(errors="replace")), "pieces", hex(rip(a, 0x5b)), at(rip(a, 0x5b), 14))
