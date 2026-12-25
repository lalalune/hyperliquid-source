"""List the #115 code that reaches 0x3c3ae00: the GOT slot that holds it and every rip-relative use of that slot."""
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_identity_batch_1", HERE.parent / "RE-008-node115-staking-identity-batch-1/verify.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

FUNCTION, SLOT = 0x3C3AE00, 0x64E7098
node = base.Node()
base.require(node.relative(SLOT) == FUNCTION, "slot 0x64e7098 holds 0x3c3ae00")
text = next(s for s in node.sections if s["name"] == ".text")
code = node.data[text["offset"]:text["offset"] + text["size"]]
uses = []
for opcode in (b"\xff\x15", b"\xff\x25"):
    at = code.find(opcode)
    while at != -1:
        va = text["address"] + at
        if va + 6 + struct.unpack_from("<i", code, at + 2)[0] == SLOT:
            uses.append(va)
        at = code.find(opcode, at + 1)
direct = []
at = code.find(b"\xe8")
while at != -1:
    if text["address"] + at + 5 + struct.unpack_from("<i", code, at + 1)[0] == FUNCTION:
        direct.append(text["address"] + at)
    at = code.find(b"\xe8", at + 1)
print("slot 0x64e7098 -> 0x3c3ae00 (R_X86_64_RELATIVE)")
print("indirect calls through the slot", [hex(v) for v in sorted(uses)])
print("direct calls", [hex(v) for v in direct])
