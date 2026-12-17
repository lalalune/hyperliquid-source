#!/usr/bin/env python3
"""List the direct calls of node 115 0x4487db0 and decode its bounds-panic location (target only).

Reads the captured binary as data only; it never runs it.
"""
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    rec = json.loads((PACKET / "records.json").read_text())["records"][0]
    target = verify.Target()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    last_lea = None
    for ins in md.disasm(target.read(rec["start"], rec["end"] - rec["start"]), rec["start"]):
        if ins.mnemonic == "lea" and "rip" in ins.op_str:
            disp = int(ins.op_str.split("+ ")[1].rstrip("]"), 16)
            last_lea = ins.address + ins.size + disp
        if ins.mnemonic == "call":
            print(f"{ins.address:#x} call {ins.op_str}")
    file, line, col = verify.target_location(target, last_lea)
    print(f"last rip-relative lea {last_lea:#x} -> panic location {file}:{line}:{col}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
