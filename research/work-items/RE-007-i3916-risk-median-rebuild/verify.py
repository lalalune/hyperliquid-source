#!/usr/bin/env python3
"""RE-007: rebuild attempt of the #115 median 0x452aec0 and its stable-sort callee 0x36eeba0.

Builds recon/ (rustc 1.95.0, offline, --locked; ThinLTO, 14 codegen units, v0 mangling,
-C save-temps) into work/target-median-rebuild and compares instruction by instruction:

* operands that are relocation fields (rip-relative displacements, call targets) are masked;
* a relative branch must reach the same instruction index;
* every other instruction must be byte-identical.

It also reports the call encodings, the raw byte sizes and the relocation of the sort call
in the post-LTO object, and runs two controls (a flipped byte in the target copy, and the
median compared with the wrong FDE) that must be detected.

    python3 verify.py            # build + compare (about 1-2 min on a warm cache)
"""
import os
import pathlib
import re
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import capstone  # noqa: E402
from x86_115 import load_image  # noqa: E402

TARGET_DIR = ROOT / "work" / "target-median-rebuild"
FLAGS = "-C symbol-mangling-version=v0 -C save-temps"
MEDIAN, SORT = 0x452AEC0, 0x36EEBA0
MEDIAN_SYM = "5recon5stats6median"
SORT_SYM = "3cmp3Ord3cmpE0INtNtB18_3vec3VecyEECsb2zURYN39ht_5recon"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def build():
    env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR), RUSTFLAGS=FLAGS)
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked",
                    "--bin", "recon"], cwd=HERE / "recon", env=env, check=True)
    return TARGET_DIR / "release" / "recon"


def symbol_bytes(elf, suffix):
    out = subprocess.run(["nm", "-S", "--defined-only", str(elf)], capture_output=True,
                         text=True, check=True).stdout
    rows = [l.split() for l in out.splitlines()
            if len(l.split()) == 4 and l.split()[3].endswith(suffix)]
    assert len(rows) == 1, (suffix, rows)
    addr, size = int(rows[0][0], 16), int(rows[0][1], 16)
    data = elf.read_bytes()
    shoff, = struct.unpack_from("<Q", data, 0x28)
    entsize, count = struct.unpack_from("<HH", data, 0x3A)
    for i in range(count):
        _, kind, _, sa, so, ss = struct.unpack_from("<IIQQQQ", data, shoff + i * entsize)
        if kind == 1 and sa <= addr < sa + ss:
            return addr, data[so + addr - sa:so + addr - sa + size]
    raise ValueError(suffix)


def rows(code, base):
    ins = list(MD.disasm(code, base))
    index = {i.address: k for k, i in enumerate(ins)}
    out = []
    for i in ins:
        b = bytearray(i.bytes)
        kind = "plain"
        if i.mnemonic == "call":
            kind, b = "call", None
        elif i.group(capstone.CS_GRP_JUMP) and i.operands and i.operands[0].type == capstone.CS_OP_IMM:
            kind = "branch"
            b = (i.mnemonic, index.get(i.operands[0].imm, -1))
        elif "rip" in i.op_str and i.disp_size:
            b[i.disp_offset:i.disp_offset + i.disp_size] = bytes(i.disp_size)
        out.append((kind, bytes(b) if isinstance(b, bytearray) else b, i))
    return out


def compare(target, mine, s, addr):
    a, b = rows(target, s), rows(mine, addr)
    diffs = [k for k, (x, y) in enumerate(zip(a, b)) if x[1] != y[1] or x[0] != y[0]]
    diffs += list(range(min(len(a), len(b)), max(len(a), len(b))))
    calls = [(x[2].bytes.hex(), y[2].bytes.hex()[:2]) for x, y in zip(a, b) if x[0] == "call"]
    return len(a), len(b), diffs, calls


def main():
    image = load_image()
    elf = build()
    ok = True
    lines = []
    for name, start, suffix in (("median", MEDIAN, MEDIAN_SYM), ("driftsort_main", SORT, SORT_SYM)):
        s, e = image.exact_fde(start)
        off = image.offset(s)
        target = bytes(image.blob[off:off + e - s])
        addr, mine = symbol_bytes(elf, suffix)
        na, nb, diffs, calls = compare(target, mine, s, addr)
        raw = sum(1 for x, y in zip(target, mine) if x == y)
        lines.append("%s %#x: target %d B / %d insns, rebuilt %d B / %d insns, raw-equal %d, "
                     "instruction differences %d" % (name, s, len(target), na, len(mine), nb, raw,
                                                     len(diffs)))
        lines.append("  call encodings (target, rebuilt opcode): %s" % calls)
        ok &= not diffs
        # Control 1: one flipped non-relocation byte of the target copy must be detected.
        flipped = bytearray(target)
        first = next(r[2] for r in rows(target, s) if r[0] == "plain" and "rip" not in r[2].op_str
                     and r[2].mnemonic.startswith("mov"))
        flipped[first.address - s + len(first.bytes) - 1] ^= 0x01
        detected = bool(compare(bytes(flipped), mine, s, addr)[2])
        lines.append("  control flipped byte at %#x detected: %s" % (first.address + len(first.bytes) - 1,
                                                                     detected))
        ok &= detected
    # Control 2: the median against the sort FDE must differ.
    s, e = image.exact_fde(SORT)
    off = image.offset(s)
    addr, mine = symbol_bytes(elf, MEDIAN_SYM)
    wrong = compare(bytes(image.blob[off:off + e - s]), mine, s, addr)[2]
    lines.append("control median vs 0x36eeba0 differs: %s" % bool(wrong))
    ok &= bool(wrong)
    # The sort call in the post-LTO object.
    objs = sorted((TARGET_DIR / "release" / "deps").glob("recon-*.recon.*-cgu.*.rcgu.o"))
    for obj in objs:
        dump = subprocess.run(["objdump", "-dr", str(obj)], capture_output=True, text=True).stdout
        m = re.search(r"R_X86_64_(\w+)\s+\S*driftsort_main\S*Ord3cmp\S*", dump)
        if m and MEDIAN_SYM in dump:
            lines.append("object %s: sort call relocation R_X86_64_%s" % (obj.name.split(".recon.")[1], m.group(1)))
    print("\n".join(lines))
    print("OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
