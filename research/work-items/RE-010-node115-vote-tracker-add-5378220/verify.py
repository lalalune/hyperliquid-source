#!/usr/bin/env python3
"""Rebuild the harness and compare its Tracker::add instance for VoteGlobalAction with node 115 0x5378220.

Extent-mismatch candidate: the harness body is 10,305 bytes, the #115 function 10,297 bytes, so no
aligned byte comparison exists. The script records both extents and a masked instruction comparison
(RIP displacements, branch targets and stack offsets masked). The captured binary is only read."""
import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5378220, 0x537aa59
NAME = re.compile(r"Tracker.*3add17h[0-9a-f]{16}E$")


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target_body():
    data = TARGET.read_bytes()
    if sha(data) != TARGET_SHA:
        raise SystemExit("target digest differs")
    text = ELFFile(open(TARGET, "rb")).get_section_by_name(".text")
    off = text["sh_offset"] + START - text["sh_addr"]
    return data[off:off + END - START]


def build(out):
    env = dict(os.environ, RUSTFLAGS="-Csave-temps", CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
                    "--manifest-path", str(PACKET / "harness" / "Cargo.toml")], check=True, env=env)
    found = []
    for path in sorted((out / "release" / "deps").glob("signature_pair_probe-*.rcgu.o")):
        if "no-opt" in path.name or path.read_bytes()[:4] != b"\x7fELF":
            continue
        elf = ELFFile(open(path, "rb"))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] > 6000 and NAME.search(sym.name):
                sec = elf.get_section(sym["st_shndx"])
                found.append((sym.name, sec.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]))
    if len(found) != 1:
        raise SystemExit("expected one VoteGlobalAction Tracker::add instance, found %d" % len(found))
    return found[0]


def masked(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for insn in md.disasm(code, 0):
        ops = re.sub(r"\[rip [+-] (0x[0-9a-f]+|\d+)\]", "[rip]", insn.op_str)
        ops = re.sub(r"rsp \+ 0x[0-9a-f]+", "rsp+S", ops)
        if insn.mnemonic[0] == "j" or insn.mnemonic == "call":
            ops = re.sub(r"^0x[0-9a-f]+$", "T", ops)
        out.append(insn.mnemonic + " " + ops)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="rewrite records.json and body.bin from a fresh build")
    args = parser.parse_args()
    target = target_body()
    with tempfile.TemporaryDirectory(prefix="vote-tracker-add-") as tmp:
        symbol, code = build(Path(tmp))
    a, b = masked(target), masked(code)
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    equal = sum(i2 - i1 for op, i1, i2, _, _ in sm.get_opcodes() if op == "equal")
    mnem = difflib.SequenceMatcher(None, [x.split()[0] for x in a], [x.split()[0] for x in b], autojunk=False)
    regs = lambda x: re.sub(r"0x[0-9a-f]+", "X", re.sub(r"\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lh]|[sd]il|[sb]pl|xmm\d+)\b", "R", x))
    rsm = difflib.SequenceMatcher(None, [regs(x) for x in a], [regs(x) for x in b], autojunk=False)
    comparison = dict(mode="extent-mismatch", target_bytes=len(target), source_bytes=len(code),
                      target_instructions=len(a), source_instructions=len(b), masked_equal_instructions=equal,
                      masked_ratio=round(sm.ratio(), 4), mnemonic_ratio=round(mnem.ratio(), 4),
                      register_masked_ratio=round(rsm.ratio(), 4))
    record = dict(id="node115-l1-shared-vote-tracker-add-5378220", start=START, end=END,
                  symbol=re.sub(r"17h[0-9a-f]{16}E$", "E", symbol), target_body_sha256=sha(target),
                  source_offset=0, source_length=len(code), source_body_sha256=sha(code), comparison=comparison)
    doc = dict(schema_version=1, packet=PACKET.name, rustc="1.95.0",
               target=dict(path="artifacts/node/115/hl-node", sha256=TARGET_SHA), records=[record])
    for k, v in comparison.items():
        print("%s %s" % (k, v))
    problems = []
    if args.write:
        (PACKET / "body.bin").write_bytes(code)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    else:
        if (PACKET / "body.bin").read_bytes() != code:
            problems.append("body.bin differs from the build")
        if json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304) != doc:
            problems.append("records.json differs from the build")
    for p in problems:
        print("PROBLEM", p)
    print("FAIL" if problems else "OK: extent-mismatch candidate, %d against %d bytes" % (len(code), len(target)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
