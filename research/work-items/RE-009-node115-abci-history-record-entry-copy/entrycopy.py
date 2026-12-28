"""Static RE-009 check: 0x2754c70 against the compiled history record body of 0x420b9c0 (node #115)."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
FIRST = HERE.parent / "RE-009-node115-abci-history-record-entry"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, compare, mutations, operands, require, sha

ORIGINAL = 0x420b9c0
COPY = 0x2754c70
SIZE = 476
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def pinned(name):
    rows = dict(line.split("  ")[::-1] for line in (FIRST / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines())
    data = (FIRST / name).read_bytes()
    require(sha(data) == rows[name], name + " differs from the first packet MANIFEST")
    return data


def shape(target, start):
    """Instruction stream with rip displacements and out-of-function branch targets masked."""
    body = target.body(start)
    out = []
    for ins in MD.disasm(body, start):
        op = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "[rip+X]", ins.op_str)
        if ins.mnemonic == "call" or ins.mnemonic.startswith("j"):
            m = re.match(r"0x([0-9a-f]+)$", op)
            if m:
                dest = int(m.group(1), 16)
                op = "L%x" % (dest - start) if start <= dest < start + len(body) else "EXT"
        out.append(ins.mnemonic + " " + op)
    return out


def layout(target, start):
    "Displacements read from the dropped value (rdi or a register it is copied to) and the element stride."
    body = target.body(start)
    regs, disp, stride = set(["rdi"]), set(), set()
    for ins in MD.disasm(body, start):
        m = re.match(r"mov (r[a-z0-9]+), rdi$", ins.mnemonic + " " + ins.op_str)
        if m:
            regs.add(m.group(1))
        for reg, d in re.findall(r"\[(r[a-z0-9]+) \+ 0x([0-9a-f]+)\]", ins.op_str):
            if reg in regs:
                disp.add(int(d, 16))
        if re.search(r"\[rax \+ rax\*4\]", ins.op_str):
            stride.add("shl 3 then lea rax+rax*4: 40-byte elements")
    return dict(displacements=[hex(d) for d in sorted(disp)], stride=sorted(stride))


def calls_to(target, dest):
    text = [s for s in target.sections if s["name"] == ".text"][0]
    data, off, base = target.data, text["offset"], text["address"]
    starts = sorted(target.fdes)
    rows = []
    i = data.find(b"\xe8", off, off + text["size"])
    while i != -1:
        va = base + i - off
        if va + 5 + struct.unpack_from("<i", data, i + 1)[0] == dest:
            rows.append(dict(call=hex(va), function=hex(starts[bisect.bisect_right(starts, va) - 1])))
        i = data.find(b"\xe8", i + 1, off + text["size"])
    return rows


def audit(write):
    target = Target()
    print("node #115", sha(target.data))
    body = pinned("bodies.bin")
    first = json.loads(pinned("compiled.json"))["records"][0]
    relocs = first["relocations"]
    require(first["start"] == ORIGINAL and len(body) == SIZE, "first packet record")
    print("first packet body", sha(body), "relocation fields", len(relocs))
    census = [s for s in sorted(target.fdes) if target.fdes[s]["end"] - s == SIZE
              and compare(body, target.body(s), relocs)["relocation_qualified"]]
    print("476-byte FDEs qualifying against the compiled body:", [hex(s) for s in census])
    require(census == sorted((ORIGINAL, COPY)), "census")
    native = target.body(COPY)
    comparison = compare(body, native, relocs)
    print(hex(COPY), {k: v for k, v in comparison.items() if not isinstance(v, list)})
    require(comparison["relocation_qualified"], "copy")
    mutations(target, COPY, body, native, relocs)
    windows = byte_progress.load_registry(ROOT)["windows"]
    at = {}
    for w in windows:
        at.setdefault(w["start"], []).append(w["id"])
    mine = {o: v for o, (i, v) in operands(target.disassemble(COPY, native), COPY, COPY + SIZE).items()}
    orig = {o: v for o, (i, v) in operands(target.disassemble(ORIGINAL, target.body(ORIGINAL)), ORIGINAL, ORIGINAL + SIZE).items()}
    require(set(mine) == set(orig) == {r["offset"] for r in relocs}, "relocation offsets")
    links, bound = [], 0
    for r in relocs:
        o = r["offset"]
        va, va0 = mine[o], orig[o]
        row = dict(offset=o, kind=r["kind"], effective_va=hex(va), original_effective_va=hex(va0))
        got, got0 = target.relative.get(va), target.relative.get(va0)
        if va == va0:
            row["basis"], row["bound"] = "same destination", True
        elif r["kind"] == 9 or (got and got == got0 and target.read(va + 8, 16) == target.read(va0 + 8, 16)):
            require(got == got0 and target.read(va + 8, 16) == target.read(va0 + 8, 16), row)
            row["basis"], row["bound"] = "panic Location copy: same file pointer %s, same length/line/column" % hex(got), True
        else:
            a, b = shape(target, va), shape(target, va0)
            row.update(size=len(target.body(va)), original_size=len(target.body(va0)),
                       windows=at.get(va, []), original_windows=at.get(va0, []))
            if a == b:
                row["basis"], row["bound"] = "CGU copy, %d instructions identical outside rip/call displacements" % len(a), True
            else:
                row["basis"], row["bound"] = "NOT identity-bound: callee differs (%d vs %d instructions)" % (len(a), len(b)), False
                row["layout"], row["original_layout"] = layout(target, va), layout(target, va0)
        bound += row["bound"]
        links.append(row)
        print(o, row["effective_va"], row["original_effective_va"], row["basis"], row.get("windows", ""))
        if "layout" in row:
            print("   layout", row["layout"], "original", row["original_layout"])
    print("relocation fields bound by identity: %d / %d" % (bound, len(relocs)))
    callers = calls_to(target, COPY)
    print("callers of", hex(COPY), callers)
    result = dict(target_sha256=sha(target.data), original=hex(ORIGINAL), census=[hex(s) for s in census], records=[dict(
        role="history_record_entry_copy", start=COPY, end=COPY + SIZE, target_body_sha256=sha(native),
        source_path="research/work-items/RE-009-node115-abci-history-record-entry/bodies.bin", source_offset=0,
        source_length=SIZE, source_body_sha256=sha(body), symbol=first["symbol"], relocations=relocs, links=links,
        bound=bound, comparison=comparison, callers=callers)])
    data = (json.dumps(result, indent=2) + "\n").encode()
    path = HERE / "compiled.json"
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "compiled.json")
    print("compiled.json", sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    audit(parser.parse_args().write)
