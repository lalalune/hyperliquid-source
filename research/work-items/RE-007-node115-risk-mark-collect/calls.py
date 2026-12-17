#!/usr/bin/env python3
"""List the calls of node 115 0x24e5d00, decode its bounds-panic locations and find its direct callers.
Target only: reads the captured binary as data and never runs it. Needs capstone and numpy.
"""
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    import numpy as np
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    rec = json.loads((PACKET / "records.json").read_text())["records"][0]
    target = verify.Target()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rela = target.secs[".rela.dyn"]
    rows = np.frombuffer(target.blob, dtype="<u8", count=rela["size"] // 8, offset=rela["offset"]).reshape(-1, 3)

    def got(slot):
        hit = np.nonzero(rows[:, 0] == slot)[0]
        if len(hit) == 1 and int(rows[hit[0], 1]) & 0xFFFFFFFF == 8:
            return f"R_X86_64_RELATIVE {int(rows[hit[0], 2]):#x}"
        if len(hit) == 1:
            return f"dynamic reloc type {int(rows[hit[0], 1]) & 0xFFFFFFFF} sym {int(rows[hit[0], 1]) >> 32}"
        return "no .rela.dyn entry"
    for ins in md.disasm(target.read(rec["start"], rec["end"] - rec["start"]), rec["start"]):
        if "rip" in ins.op_str and "[rip + " in ins.op_str:
            disp = int(ins.op_str.split("[rip + ")[1].split("]")[0], 16)
            ea = ins.address + ins.size + disp
            if ins.mnemonic == "call":
                print(f"{ins.address:#x} call [GOT {ea:#x}] -> {got(ea)}")
            elif ins.mnemonic == "lea":
                try:
                    file, line, col = verify.target_location(target, ea)
                    print(f"{ins.address:#x} lea {ea:#x} -> panic location {file}:{line}:{col}")
                except Exception:
                    pass
        elif ins.mnemonic == "call":
            print(f"{ins.address:#x} call {ins.op_str}")
    text = target.text
    blob = np.frombuffer(target.blob, dtype=np.uint8, count=text["size"], offset=text["offset"])
    pos = np.nonzero(blob[:-4] == 0xE8)[0]
    rel = (blob[pos + 1].astype(np.int64) | blob[pos + 2].astype(np.int64) << 8
           | blob[pos + 3].astype(np.int64) << 16 | blob[pos + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    doc = json.loads((PACKET / "records.json").read_text())
    for other in doc["records"] + [{"start": 0x2A153D0, "end": 0x2A153D0 + target.fde_extent(0x2A153D0)}]:
        dst = other["start"]
        hits = pos[text["addr"] + pos + 5 + rel == dst]
        print(f"e8 rel32 call sites targeting {dst:#x}: " + ", ".join(f"{text['addr'] + int(h):#x}" for h in hits))
        calls = [f"{i.address:#x}->{i.op_str}" for i in md.disasm(target.read(dst, other["end"] - dst), dst)
                 if i.mnemonic == "call" and i.op_str.startswith("0x")]
        print(f"  FDE {dst:#x} ({other['end'] - dst} B) direct calls: " + ", ".join(calls))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
