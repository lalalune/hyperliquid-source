#!/usr/bin/env python3
"""Compare the rebuilt collect_extended bodies with #115 0x231e880 / 0x231ef30 (normalized instruction diff).

Normalization: rel32 call/jump targets and RIP-relative displacements are masked. Prints the raw byte
sizes, the instruction counts, the number of instructions in equal runs (difflib) and the differing runs.
    python3 -B compare.py <rebuilt ELF>
"""
import difflib
import re
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[4]
TARGET = ROOT / "artifacts/node/115/hl-node"


def body(path, va=None, name=None):
    elf = ELFFile(open(path, "rb"))
    if name:
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if name in sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                va, size = sym["st_value"], sym["st_size"]
                break
        else:
            raise SystemExit("no symbol " + name)
    else:
        va, size = va
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            elf.stream.seek(va - seg["p_vaddr"] + seg["p_offset"])
            return elf.stream.read(size)


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.syntax = capstone.CS_OPT_SYNTAX_ATT


def lines(data):
    out = []
    for i in MD.disasm(data, 0):
        s = i.mnemonic + " " + i.op_str
        if i.mnemonic.startswith("call"):
            s = "call " + ("*GOT" if "(%rip)" in i.op_str else "REG " + i.op_str if "%" in i.op_str else "REL")
        elif i.mnemonic.startswith("j"):
            s = i.mnemonic + (" L" if "%" not in i.op_str else " " + i.op_str)
        out.append(re.sub(r"-?0x[0-9a-f]+\(%rip\)", "X(%rip)", s))
    return out


def main():
    rebuilt = sys.argv[1]
    elf = ELFFile(open(rebuilt, "rb"))
    names = sorted({s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if "collect_extended" in s.name and "drop_in_place" not in s.name and s["st_size"]})
    for target in (0x231E880, 0x231EF30):
        tb = body(TARGET, (target, 779))
        for name in names:
            sb = body(rebuilt, name=name)
            a, b = lines(sb), lines(tb)
            sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
            same = sum(blk.size for blk in sm.get_matching_blocks())
            print("%#x vs %s: rebuilt %d B, target %d B, insns %d/%d, in equal runs %d"
                  % (target, name[-20:], len(sb), len(tb), len(a), len(b), same))
            if target == 0x231E880 and name == names[0]:
                for tag, i1, i2, j1, j2 in sm.get_opcodes():
                    if tag != "equal":
                        print("  --- %s rebuilt[%d:%d] target[%d:%d]" % (tag, i1, i2, j1, j2))
                        for line in a[i1:i2]:
                            print("    - " + line)
                        for line in b[j1:j2]:
                            print("    + " + line)


if __name__ == "__main__":
    main()
