#!/usr/bin/env python3
"""RE-008. Bound the three remaining TC comparisons without masking instructions."""
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from capstone.x86 import X86_OP_MEM, X86_OP_REG
from replay import (ROOT, SHA, HERE, THIS, PRIOR, PACKED, PINS, MD, FLAGS, LIB, SOURCE,
                    Target, Object, BODIES, table, select, bind, compare, check, sha,
                    fixed_code, incoming)


def candidate(temp):
    for path, digest in PINS.items():
        check(sha(path.read_bytes()) == digest, path.name)
    src = (HERE / "write.rs").read_text()
    start = src.index("impl<A: Encode, B: Encode> Encode for (A, B)")
    old = "self.1.encode(enc)?;\n        Ok(())"
    # Use the second encoder's Result directly, preserving all other definitions.
    unit = src[:start]+src[start:].replace(old, "self.1.encode(enc)", 1)
    check(unit != src, "tuple candidate")
    dest = temp / SOURCE
    dest.parent.mkdir(parents=True)
    dest.write_text(unit+"\n"+(THIS / "writers.rs").read_text()+"\n"+(THIS / "queues.rs").read_text())
    shutil.copyfile(PACKED, dest.with_name(PACKED.name))
    objects = {}
    for mode, extra in [("queue", []), ("borrowed", ["-Zmutable-noalias=no"])]:
        lib = "lib"+mode+".rlib"
        flags = FLAGS+["-Zrandomize-layout", "-Zlayout-seed=10"]+extra
        subprocess.run(flags+LIB[:3]+["--emit=obj="+mode+".o,link="+lib, SOURCE],
                       cwd=temp, env=dict(os.environ, RUSTC_BOOTSTRAP="cs_bincode_enc"), check=True)
        objects[mode] = Object((temp / (mode+".o")).read_bytes())
        subprocess.run(FLAGS[:4]+["--test", "--extern", "cs_bincode_enc="+lib,
                                  THIS / "queue_tests.rs", "-o", "test_"+mode], cwd=temp, check=True)
        subprocess.run(["./test_"+mode], cwd=temp, check=True)
    return objects, sha(dest.read_bytes())


def trace(code, begin, end, initial):
    """Symbolically follow only the straight-line register/stack moves up to a call."""
    state = dict(initial)
    writes, text = [], []
    pc = begin
    for ins in MD.disasm(code[begin:end], begin):
        check(ins.address == pc and ins.mnemonic in ("mov", "movups", "movaps", "lea"),
              "unsupported argument instruction")
        pc += ins.size
        text.append([ins.address, ins.mnemonic, ins.op_str])
        dst, src = ins.operands

        def address(op):
            check(op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment, "memory form")
            base, delta = state[ins.reg_name(op.mem.base)]
            check(base in ("stack", "row", "encoder"), "pointer base")
            return base, delta+op.mem.disp

        if src.type == X86_OP_REG:
            value = state[ins.reg_name(src.reg)]
        elif ins.mnemonic == "lea":
            value = address(src)
        else:
            value = ("load", *address(src), src.size)
        if dst.type == X86_OP_REG:
            state[ins.reg_name(dst.reg)] = value
        else:
            base, off = address(dst)
            check(base == "stack" and ins.mnemonic != "lea", "unexpected write")
            writes.append((off, dst.size, value))
    check(pc == end, "instruction boundary")
    return dict(instructions=text, writes=writes, args=[state[x] for x in ("rdi", "rsi", "rdx")])


def analyze(target, obj, row, prior, ops):
    name, va = row["name"], row["start"]
    borrow = name == "tc_borrow"
    unit = "borrowed" if borrow else "queue"
    dst = target.body(va)
    check(sha(dst) == row["target_body_sha256"], "prior negative comparison")
    symbol, idx = select(obj, unit, name, len(dst))
    src = obj.body(idx)
    qc_roles = BODIES[name.replace("tc_", "qc_")][3]
    sites, rel = bind(obj, idx, target, va, qc_roles.split()[0]+" "+qc_roles)
    linked = bytes(fixed_code(va, src, sites, rel))
    result = compare(src, dst, rel)
    diff = [i for i, (a, b) in enumerate(zip(linked, dst, strict=True)) if a != b]
    check(diff == result["non_relocation_difference_offsets"] and
          len(diff) == (28 if borrow else 19) and not result["relocation_qualified"], "raw gaps")
    first = {"tc_buffer": 292, "tc_count": 275, "tc_borrow": 264}[name]
    spans = [(first, sites[2]["pc"]-va)]
    if borrow:
        spans.insert(0, (237, sites[1]["pc"]-va))
    check(all(any(a <= p < b for a, b in spans) for p in diff), "difference outside arguments")
    initial = {"rsp": ("stack", 0), "r14": ("encoder", 0),
               "r13" if borrow else "rbp": ("row", 0),
               "r15" if borrow else "r12": ("stack", 48)}
    # These are local register labels, not a proof of the entire loop invariant.
    # Check the corresponding definitions and both row-selection alternatives.
    anchors = {
        "tc_buffer": {17: "mov r14, rdx", 163: "lea r12, [rsp + 0x30]",
                      176: "mov rbp, rax", 195: "mov rbp, r13"},
        "tc_count": {27: "mov qword ptr [rsp + 0x28], rdx", 168: "lea r12, [rsp + 0x30]",
                     192: "mov rbp, rax", 211: "mov rbp, r14"},
        "tc_borrow": {17: "mov r14, rdx", 160: "lea r15, [rsp + 0x30]",
                      176: "mov r13, rax", 195: "mov r13, r12"},
    }[name]
    if name == "tc_count":
        del initial["r14"]
    decoded = {i.address: i.mnemonic+" "+i.op_str for i in MD.disasm(dst, 0)}
    check(all(decoded[offset] == text for offset, text in anchors.items()), "register definitions")
    traces = []
    for a, b in spans:
        for code in (linked, dst):
            decoded = list(MD.disasm(code, 0))
            check(sum(i.size for i in decoded) == len(code) and
                  a in {i.address for i in decoded} and b in {i.address for i in decoded},
                  "argument span boundaries")
            check(not any(i.mnemonic.startswith("j") and a < i.operands[0].imm < b
                          for i in decoded), "incoming branch")
        left, right = [trace(code, a, b, initial) for code in (linked, dst)]
        check(left["args"] == right["args"] and left["writes"] == right["writes"],
              "different call inputs")
        traces.append(dict(begin=a, end=b, source=left, target=right))
    args = traces[-1]["target"]
    expected = [(off, 16, ("load", "row", off-16, 16)) for off in (96, 80, 64, 48)]
    expected.append((112, 8, ("row", 96)))
    writer = ("load", "stack", 40, 8) if name == "tc_count" else ("encoder", 0)
    check(args["args"] == [("stack", 120), ("stack", 48), writer] and
          args["writes"] == expected, "signature input layout")
    if borrow:
        check(traces[0]["source"]["args"] == [("stack", 48), ("load", "encoder", 16, 8),
                                              ("load", "row", 24, 8)], "timeout inputs")
    # A changed displacement still decodes as a valid lea but copies the wrong pointer.
    lea, = [ins for ins in MD.disasm(linked[first:spans[-1][1]], first)
            if ins.mnemonic == "lea" and ins.op_str.startswith("rax,") and
            ins.disp == 96]
    altered = bytearray(linked)
    altered[lea.address+lea.disp_offset] ^= 1
    check(trace(altered, first, spans[-1][1], initial)["writes"] != expected, "recovery control")
    record = dict(name=name, start=va, end=va+len(dst), target_body_sha256=sha(dst),
                  source_symbol=symbol, source_hex=src.hex(), source_body_sha256=sha(src),
                  linked_sha256=sha(linked), comparison=result, relocations=rel,
                  sites=sites, initial=initial, anchors=anchors, traces=traces, status="different")
    incoming(target, record, prior, ops, name)
    print(hex(va), name, "length", len(dst), "RELA", len(rel), "different", len(diff),
          "argument spans", spans)
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Target()
    prior = {int(r["start"], 16): r for r in csv.DictReader(
        (PRIOR / "inventory.tsv").read_text().splitlines(), delimiter="\t")}
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    pending = json.loads((THIS / "pending.json").read_bytes())
    check(pending["target_sha256"] == SHA and len(pending["records"]) == 3, "prior negatives")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        objects, source_hash = candidate(Path(temp))
        results = [analyze(target, objects["borrowed" if r["name"] == "tc_borrow" else "queue"],
                           r, prior, ops) for r in pending["records"]]
    path = THIS / "timeout.json"
    data = (json.dumps(dict(target_sha256=SHA, source_sha256=source_hash, records=results),
                       indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, "timeout records")
    print(SHA, sha(data), "PASS argument traces and changed recovery offsets, 0 matched FDEs")


if __name__ == "__main__":
    main()
