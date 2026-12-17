#!/usr/bin/env python3
"""Describe how the committed extent-mismatch body differs from node 115 (sizes from records.json).

Prints the built and target sizes, the length of the byte-identical prefix and, when
capstone is installed, instruction counts and the identical leading instruction count.
Reads committed files only; it never runs the captured node.
"""
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    doc = json.loads((PACKET / "records.json").read_text())
    for rec in doc["records"]:
        print(rec["id"])
        shape(rec)
    return 0


def shape(rec):
    body = (PACKET / "bodies.bin").read_bytes()[rec["source_offset"]:rec["source_offset"] + rec["built_bytes"]]
    target = verify.Target().read(rec["start"], rec["end"] - rec["start"])
    prefix = next((i for i, (a, b) in enumerate(zip(body, target)) if a != b), min(len(body), len(target)))
    print(f"built={len(body)} target={len(target)} identical_prefix_bytes={prefix}")
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    except ImportError:
        print("capstone unavailable: instruction counts skipped")
        return 0
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    a = [bytes(i.bytes) for i in md.disasm(body, 0)]
    b = [bytes(i.bytes) for i in md.disasm(target, 0)]
    same = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    print(f"instructions built={len(a)} target={len(b)} identical_leading_instructions={same}")
    calls = [sum(i.mnemonic == "call" and not i.op_str.startswith("qword") for i in md.disasm(x, 0))
             for x in (body, target)]
    print(f"direct calls built={calls[0]} target={calls[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
