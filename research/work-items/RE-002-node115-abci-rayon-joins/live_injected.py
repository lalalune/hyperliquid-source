"""Count join_context closures whose prologue keeps the injected flag (edx or ecx) in a stack slot."""
import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
text = next(s for s in sections(data) if s["name"] == ".text")


def body(start, end):
    off = text["offset"] + start - text["address"]
    return data[off:off + end - start]


md = Cs(CS_ARCH_X86, CS_MODE_64)
STORE = re.compile(r"dword ptr \[rsp \+ 0x[0-9a-f]+\], e(dx|cx)$")


def live(start, end):
    head = [(i.mnemonic, i.op_str) for i in md.disasm(body(start, end), 0)][:14]
    return any(m == "mov" and STORE.match(o) for m, o in head)


shard = json.loads((ROOT / "research/byte-windows/deps-rayon-bridge-jobs.json").read_text())
rows = [w for w in shard["windows"] if "join_context" in w["label"] and "closure" in w["label"]]
print("join_context closure windows in deps-rayon-bridge-jobs.json:", len(rows))
print("with injected kept in a stack slot:", sum(live(w["start"], w["end"]) for w in rows))
for start, end in ((0x2953060, 0x2953542), (0x29548f0, 0x2954dd2), (0x2958e40, 0x2959322)):
    print(hex(start), "injected kept in a stack slot:", live(start, end))
