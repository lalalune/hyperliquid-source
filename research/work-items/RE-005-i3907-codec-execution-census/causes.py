#!/usr/bin/env python3
"""Why the instructions that no verifier executed were not executed; writes and checks unrun.tsv (see README.md).

Four kinds, from the control flow of each function: `padding` (no-ops between blocks), `unwind` (reached only from the
landing pads of the function's exception table), `stop` (every path from here ends in a call that does not return, or it
is the trap behind such a call) and `open` (a path from here returns or comes back to executed code, so an input could matter). A call target
counts as not returning when, somewhere in the inventory, the bytes after such a call are a landing pad, a trap or the end
of the function. Direct jumps, and jump tables of 32-bit offsets, are followed.

    python3 causes.py            compare with unrun.tsv
    python3 causes.py --write    write it
"""
from __future__ import annotations

import importlib.util
import struct
import sys
from collections import defaultdict
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("census", HERE / "verify.py")
CENSUS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CENSUS)
X = CENSUS.X
from fde_extents import eh_frame_records  # noqa: E402
from unwind_compare_115 import parse_lsda  # noqa: E402

HEADER = "start\trole\tunrun\tpadding\tunwind\tstop\topen\topen runs"


def landing_pads(img, records, start):
    at = records[start].get("lsda")
    if not at:
        return set()
    sites = parse_lsda(img.blob, img.offset(at), len(img.blob), lambda *_: "")["sites"]
    return {start + pad for _, _, pad, _ in sites if pad}


def disassemble(img, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    at = img.offset(start)
    return {i.address: i for i in md.disasm(bytes(img.blob[at:at + end - start]), start)}


def callee(insn):
    op = insn.operands[0]
    if op.type == x86.X86_OP_IMM:
        return op.imm
    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
        return "slot", insn.address + insn.size + op.mem.disp
    return None


def tables(img, code, start, end):
    """Targets of the jump tables that the function names with a rip-relative lea."""
    out = set()
    if not any(i.id == x86.X86_INS_JMP and i.operands[0].type == x86.X86_OP_REG for i in code.values()):
        return out
    for i in code.values():
        if i.id != x86.X86_INS_LEA or i.operands[1].mem.base != x86.X86_REG_RIP:
            continue
        base = i.address + i.size + i.operands[1].mem.disp
        for k in range(256):
            try:
                target = base + struct.unpack_from("<i", img.blob, img.offset(base + 4 * k))[0]
            except X.EvidenceError:
                break
            if not start <= target < end or target not in code:
                break
            out.add(target)
    return out


def follow(code, first, successors):
    seen, todo = set(), [a for a in first if a in code]
    while todo:
        at = todo.pop()
        if at not in seen:
            seen.add(at)
            todo += [s for s in successors(at) if s in code]
    return seen


def classify(img, functions, executed):
    _, fdes = eh_frame_records(img.blob, img.sections)
    records = {row["start"]: row for row in fdes}
    parts, never = {}, set()
    for start, end, *_ in functions:
        code, pads = disassemble(img, start, end), landing_pads(img, records, start)
        parts[start] = code, pads
        for i in code.values():
            after = i.address + i.size
            if i.id == x86.X86_INS_CALL and (after == end or after in pads or code[after].id == x86.X86_INS_UD2):
                never.add(callee(i))
    never.discard(None)
    rows = []
    for start, end, role, _ in functions:
        code, pads = parts[start]

        def successors(at):
            i = code[at]
            if i.id in (x86.X86_INS_RET, x86.X86_INS_UD2, x86.X86_INS_INT3) or i.id == x86.X86_INS_CALL and callee(i) in never:
                return ()
            to = [i.operands[0].imm] if i.group(x86.X86_GRP_JUMP) and i.operands[0].type == x86.X86_OP_IMM else []
            return to if i.id == x86.X86_INS_JMP else [*to, at + i.size]
        done = executed[start]
        normal = follow(code, {start, *tables(img, code, start, end), *done}, successors)
        cleanup = follow(code, pads, successors)
        back = defaultdict(set)
        ends = set(done)
        for at, i in code.items():
            for s in successors(at):
                back[s].add(at)
                if s not in code:
                    ends.add(at)  # tail jump
            if i.id == x86.X86_INS_RET or i.id == x86.X86_INS_JMP and i.operands[0].type != x86.X86_OP_IMM:
                ends.add(at)
        returns = follow(code, ends, lambda at: back[at])
        kinds = defaultdict(set)
        for at in code.keys() - done:
            if code[at].id == x86.X86_INS_NOP:
                kinds["padding"].add(at)
            elif at not in normal:
                last = code[code[at].operands[0].imm] if code[at].id == x86.X86_INS_JMP else code[at]
                if at not in cleanup and last.id != x86.X86_INS_UD2:
                    raise X.EvidenceError("%#x is reached by nothing" % at)
                kinds["unwind" if at in cleanup else "stop"].add(at)
            else:
                kinds["open" if at in returns else "stop"].add(at)
        layout = [(at, at + i.size) for at, i in sorted(code.items())]
        text = ",".join("%x-%x" % (a - start, b - start) for a, b in CENSUS.runs(layout, kinds["open"])) or "-"
        counts = [len(kinds[k]) for k in ("padding", "unwind", "stop", "open")]
        if sum(counts):
            rows.append("%#x\t%s\t%d\t%d\t%d\t%d\t%d\t%s" % (start, role, sum(counts), *counts, text))
    return rows


def main():
    img = X.load_image()
    functions = CENSUS.inventory()
    code = CENSUS.layout(img, functions)
    executed = defaultdict(set)
    for line in (HERE / "executed.tsv").read_text().splitlines()[1:]:
        _, start, text = line.split("\t")
        start = int(start, 16)
        for part in text.split(","):
            a, b = (start + int(n, 16) for n in part.split("-"))
            executed[start].update(at for at, _ in code[start] if a <= at < b)
    rows = classify(img, functions, executed)
    text = "\n".join([HEADER, *rows]) + "\n"
    if "--write" in sys.argv:
        (HERE / "unrun.tsv").write_text(text)
    elif (HERE / "unrun.tsv").read_text() != text:
        print("MISMATCH: unrun.tsv", file=sys.stderr)
        return 1
    total = [sum(int(r.split("\t")[k]) for r in rows) for k in range(2, 7)]
    if total[0] != sum(len(c) for c in code.values()) - sum(len(e) for e in executed.values()):
        raise SystemExit("not every unexecuted instruction has a kind")
    print("OK: %d instructions not executed in %d functions: %d padding, %d unwind, %d stop, %d open" % (total[0], len(rows), *total[1:]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
