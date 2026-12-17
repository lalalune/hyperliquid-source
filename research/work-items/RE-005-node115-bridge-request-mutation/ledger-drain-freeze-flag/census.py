#!/usr/bin/env python3
"""Transient censuses behind ledger-drain-freeze-flag (RE-005, #3917). Needs numpy and capstone; verify.py does not
run this script, and its output is recorded in offline.log.

1. Every instruction in .text whose RIP-relative operand addresses 0x64ffe50 or 0x64ffe51.
2. Every instruction in an FDE that writes the given [rsp+disp] slot, and every lea of [rsp+d] with d <= disp there.
3. Writes to a register inside a straight address range.
Run from the repository root. The node binary is read as bytes and never executed.
"""
import pathlib
import sys

import capstone
import numpy as np
from capstone import x86

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[4] / "tools"))
from x86_115 import load_image  # noqa: E402

image = load_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def code(start, end):
    return bytes(image.blob[image.offset(start):image.offset(end)])


def rip_references(targets):
    base, text = image.text_bytes()
    data = np.frombuffer(text, dtype=np.uint8)
    n = len(data) - 4
    disp = (data[:n].astype(np.int64) | data[1:n + 1].astype(np.int64) << 8 | data[2:n + 2].astype(np.int64) << 16 |
            data[3:n + 3].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    end_of_disp = base + np.arange(n, dtype=np.int64) + 4
    found = set()
    for target in targets:
        for tail in range(0, 5):            # immediate bytes after the displacement
            for at in np.nonzero(end_of_disp + tail + disp == target)[0]:
                for back in range(1, 12):
                    start = base + int(at) - back
                    ins = next(md.disasm(text[start - base:start - base + 16], start), None)
                    if ins and ins.address + ins.size == base + int(at) + 4 + tail and "rip" in ins.op_str:
                        found.add((target, ins.address, ins.mnemonic, ins.op_str, image.fde(ins.address)[0]))
    return sorted(found)


def slot_writes(start, end, disp):
    rows = []
    for ins in md.disasm(code(start, end), start):
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RSP and op.mem.index == 0:
                low, high = op.mem.disp, op.mem.disp + op.size
                if ins.mnemonic == "lea" and low <= disp:
                    rows.append("lea   %#x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
                elif op.access & capstone.CS_AC_WRITE and low < disp + 8 and high > disp:
                    rows.append("write %#x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
    return rows


def register_writes(start, end, names):
    rows = []
    for ins in md.disasm(code(start, end), start):
        _, written = ins.regs_access()
        hit = [ins.reg_name(r) for r in written if ins.reg_name(r) in names]
        if hit:
            rows.append("%#x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
    return rows


print("## RIP-relative references to 0x64ffe50 / 0x64ffe51 in .text")
for target, va, mnemonic, ops, fde in rip_references((0x64FFE50, 0x64FFE51)):
    print("%#x %#x %s %s (FDE %#x)" % (target, va, mnemonic, ops, fde))
for name, (start, end, disp) in {"0x5a06600 [rsp+0x18]": (0x5A06600, 0x5A07EB6, 0x18),
                                 "0x5486720 [rsp+0x8]": (0x5486720, 0x54897E0, 0x8)}.items():
    print("## %s: writes, and lea of [rsp+d] with d <= the slot" % name)
    print("\n".join(slot_writes(start, end, disp)) or "none")
for label, start, end, names in (("r15 in 0x5a06600, 0x5a06617..0x5a06733", 0x5A06617, 0x5A06733, {"r15", "r15d"}),
                                 ("r12 in 0x5486720, 0x548673e..0x5486905", 0x548673E, 0x5486905, {"r12", "r12d"}),
                                 ("rbp in 0x5486720, 0x5488d84..0x5488eab", 0x5488D84, 0x5488EAB, {"rbp", "ebp"})):
    print("## writes to %s" % label)
    print("\n".join(register_writes(start, end, names)) or "none")
