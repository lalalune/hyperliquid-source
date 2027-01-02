"""Check the constructor boundary, optional upper bound and existing list checks."""
from hashlib import sha256
from pathlib import Path
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("run with assertions enabled")
image = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(image).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
sections, idx = unwind_index(image)
text, = [s for s in sections if s["name"] == ".text"]
offset = text["offset"] - text["address"]
starts = {(r["start"], r["fde"]) for r in idx}
fdes = {r["start"]: r for r in eh_frame_records(image, sections)[1]}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print("Linux x86-64 #115", digest, "Capstone", capstone.__version__)
# First and last address of each half-open basic instruction range.
ranges = {
    0x5f31380: (0x5f3146f, [(0x5f31380, 0x5f3146f)]),
    0x5f315a0: (0x5f316ce, [(0x5f315a0, 0x5f316ce)]),
    0x5f2e8f0: (0x5f2e90e, [(0x5f2e8f0, 0x5f2e90e)]),
    0x5f32a10: (0x5f32b7d, [(0x5f32a4e, 0x5f32a57), (0x5f32a94, 0x5f32a9d)]),
}
inst = {}
for start, (end, windows) in ranges.items():
    record = fdes[start]
    if not (record["end"] == end):
        raise AssertionError()
    if not ((start, record["fde"]) in starts):
        raise AssertionError()
    body = image[start+offset:end+offset]
    decoded = list(decoder.disasm(body, start))
    if not (sum(i.size for i in decoded) == end-start):
        raise AssertionError()
    print("FDE", hex(start), hex(end), sha256(body).hexdigest())
    for i in decoded:
        if any(lo <= i.address < hi for lo, hi in windows):
            inst[i.address] = bytes(i.bytes)
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
anchors = {
    0x5f313f6: "4c896368", 0x5f31444: "f3410f6f442418",
    0x5f3144b: "66410f12442408", 0x5f3162e: "488b4228",
    0x5f31645: "48894368", 0x5f31670: "4885ed",
    0x5f31673: "7409", 0x5f31675: "48837d0800", 0x5f3167a: "7502",
    0x5f3167c: "31ed", 0x5f3167e: "f30f7e5008", 0x5f31683: "f30f7e4820",
    0x5f31699: "0f118380000000", 0x5f2e8f4: "488b5768",
    0x5f2e8fa: "4885d2", 0x5f2e8fd: "740e",
    0x5f32a4e: "488b6b60", 0x5f32a55: "743d",
    0x5f32a94: "488b6b50", 0x5f32a9b: "7435",
}
for address, encoded in anchors.items():
    if not (inst[address].hex() == encoded):
        raise AssertionError()
print("anchors", len(anchors))
