#!/usr/bin/env python3
"""RE-010 (issue 3919): build the two probes of this packet and compare them with node 115.

Usage: python3 -B research/work-items/RE-010-i3919-exchange-venue-partial/compare.py BUILD_DIR

Static comparison only: the node binary is read, never run. For each target function it prints the
target and probe sizes, instruction counts, and how many instructions are equal after branch targets,
call targets and rip-relative displacements are blanked. Nothing here is a byte match.
"""
import difflib
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"

TARGETS = [
    ("probe-venue", "venue_by_name", "deployer_by_name", None, 0x420E150, 789),
    ("probe-venue", "venue_by_name", "check_venue", None, 0x420DB30, 856),
    ("probe-activate", "libfav.so", "activate_outcome_deployer", 0x4E1C, 0x55DA6F0, 815),
    ("probe-activate", "libfav.so", "activate_outcome_deployer", 0x42AC, 0x55DAA20, 815),
]


def segments(blob):
    phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    count = struct.unpack_from("<H", blob, 0x38)[0]
    out = []
    for i in range(count):
        p_type, _flags, offset, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", blob, phoff + i * 56)
        if p_type == 1:
            out.append((vaddr, offset, filesz))
    return out


def read(blob, segs, va, size):
    for vaddr, offset, filesz in segs:
        if vaddr <= va < vaddr + filesz:
            return blob[offset + va - vaddr: offset + va - vaddr + size]
    raise ValueError(hex(va))


def normalized(blob, va, size):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = []
    for ins in md.disasm(read(blob, segments(blob), va, size), va):
        op = ins.op_str
        if ins.mnemonic.startswith("j") or ins.mnemonic == "call":
            op = re.sub(r"0x[0-9a-f]+", "T", op)
        op = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+R", op)
        rows.append(ins.mnemonic + " " + op)
    return rows


def facts(blob, va, size):
    segs = segments(blob)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls, texts, slots = [], [], []
    for ins in md.disasm(read(blob, segs, va, size), va):
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            calls.append(ins.op_str)
        m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", ins.op_str)
        if m:
            where = ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
            if ins.mnemonic == "call":
                slots.append(hex(where))
            elif ins.mnemonic == "lea" and where < 0x1400000:
                raw = read(blob, segs, where, 40)
                texts.append(raw.split(bytes(1))[0][:40].decode("latin-1"))
    return sorted(set(calls)), sorted(set(slots)), texts


def callers(blob, targets):
    """Direct E8/E9 rel32 references to each target in the executable segment (byte scan)."""
    found = {t: [] for t in targets}
    phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    for i in range(struct.unpack_from("<H", blob, 0x38)[0]):
        p_type, flags, offset, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", blob, phoff + i * 56)
        if p_type != 1 or not flags & 1:
            continue
        data = blob[offset: offset + filesz]
        for m in re.finditer(rb"[\xe8\xe9]", data):
            at = m.start()
            if at + 5 > len(data):
                continue
            dest = vaddr + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
            if dest in found:
                found[dest].append(hex(vaddr + at) + (" call" if data[at] == 0xE8 else " jmp"))
    return found


def symbols(path, needle):
    out = subprocess.run(["nm", "-S", "--defined-only", str(path)], check=True,
                         capture_output=True, text=True).stdout
    found = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4 and needle in parts[3]:
            found.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
    return sorted(found)


def build(out):
    for crate in ("probe-venue", "probe-activate"):
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet",
               "--manifest-path", str(HERE / crate / "Cargo.toml"), "--target-dir", str(out / crate)]
        print("build", crate, "cargo +1.95.0 build --release --offline --locked", flush=True)
        subprocess.run(cmd, check=True, env={**os.environ, "CARGO_INCREMENTAL": "0"})


def main():
    out = Path(sys.argv[1]).resolve()
    build(out)
    node = NODE.read_bytes()
    for crate, binary, needle, offset_tag, va, size in TARGETS:
        path = out / crate / "release" / binary
        mine = path.read_bytes()
        chosen = None
        for sva, ssize, name in symbols(path, needle):
            body = read(mine, segments(mine), sva, ssize)
            if offset_tag is None or struct.pack("<I", offset_tag) in body:
                chosen = (sva, ssize, name)
                break
        sva, ssize, name = chosen
        a = normalized(node, va, size)
        b = normalized(mine, sva, ssize)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        same = sum(block.size for block in sm.get_matching_blocks())
        print(f"{hex(va)} target {size} B {len(a)} ins | probe {needle} {ssize} B {len(b)} ins | "
              f"equal normalized ins {same} | ratio {sm.ratio():.3f}")
    for va, size in sorted({(t[4], t[5]) for t in TARGETS}):
        calls, slots, texts = facts(node, va, size)
        print(f"facts {hex(va)}: direct calls {calls}; GOT calls {slots}; lea text {texts}")
    if "--disasm" in sys.argv:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for va, size in sorted({(t[4], t[5]) for t in TARGETS}):
            print(f"disasm {hex(va)} {size} B")
            for ins in md.disasm(read(node, segments(node), va, size), va):
                print(f"  {ins.address:x} {ins.mnemonic} {ins.op_str}")
    if "--callers" in sys.argv:
        for dest, refs in callers(node, sorted({t[4] for t in TARGETS})).items():
            print(f"callers {hex(dest)}: {refs}")


if __name__ == "__main__":
    main()
