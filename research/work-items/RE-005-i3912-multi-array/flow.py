#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check instruction boundaries, in-body edges and the exact operand spans from the Rust object."""
import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from writer import HERE, START, END, SHA, extract, need, unwind


def inspect(code, fields, sites):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    insns = list(dis.disasm(code, START))
    starts = {op.address for op in insns}
    need(sum(op.size for op in insns) == len(code) == END - START, "decode hole")
    edges, operands = [], []
    for op in insns:
        if op.group(cs.CS_GRP_JUMP):
            target = op.operands[0]
            need(target.type == X86_OP_IMM and target.imm in starts, "jump off instruction")
            edges.append((op.address, target.imm))
        rip = any(a.type == X86_OP_MEM and a.mem.base == X86_REG_RIP for a in op.operands)
        if op.group(cs.CS_GRP_CALL) and not rip:
            need(op.operands[0].type == X86_OP_IMM, "unexpected register call")
            operands.append((op.address - START + op.imm_offset, op.imm_size, 4))
        elif rip:
            operands.append((op.address - START + op.disp_offset, op.disp_size,
                             9 if op.group(cs.CS_GRP_CALL) else 2))
    need(operands == [(r["offset"], r["width"], r["kind"]) for r in fields], "operand coverage")
    pcs = {ip - START for ip in starts} | {END - START}
    for at, length, pad, _ in sites:
        need({at, at + length, pad} <= pcs, "unaligned LSDA boundary")
    return sorted(starts), edges, operands


if __name__ == "__main__":
    need(unwind.SHA256 == SHA, "wrong image")
    image = unwind.load_target()
    _, body, fields, _, frame = extract((HERE / "writer.o").read_bytes())
    source = inspect(body, fields, frame["sites"])
    target = inspect(image.body(START, END - START), fields, image.frame(START)["sites"])
    need(source == target, "different control flow")
    print("Capstone", cs.__version__, "image file offset", hex(image._offset(".text", START)))
    print("writer and #115 agree on", len(source[0]), "instruction starts,", len(source[1]),
          "local branch edges,", len(source[2]), "operand spans and", len(frame["sites"]), "LSDA rows")
