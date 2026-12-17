"""PARTIAL: localize node 115 leaf 0x38bee80 (660 B), a 96-byte ABI head check. Not a byte match.

Static only: reads the authenticated 115 image and the committed build output (built.bin).
--rebuild rebuilds harness/ with cargo +1.95.0 and re-extracts the function before comparing.
"""
import argparse
import difflib
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x38bee80
CALLER = (0x38bf120, 0x38c044c)
BUILT = PACKET / "built.bin"
NEEDLE = "22evm_head_check_38bee8010head_check"
WANT = set(range(0, 12)) | set(range(0x20, 0x3F)) | set(range(0x40, 0x5F))


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == TARGET_SHA, "Target digest differs")
        self.data = data
        self.sections = sections(data)

    def read(self, va, size):
        for s in self.sections:
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.data[at:at + size]
        raise ValueError("Unmapped %x" % va)

    def extent(self, start):
        _, fdes = eh_frame_records(self.data, self.sections)
        hits = [f for f in fdes if f["start"] == start]
        require(len(hits) == 1, "Expected one FDE at %x" % start)
        return hits[0]


def insns(code, base):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    return [i for i in md.disasm(code, base) if i.mnemonic != "int3"]


def zero_checked(code):
    """Displacements of rdi bytes compared with zero, in code order."""
    out = []
    for i in insns(code, 0):
        if i.mnemonic == "cmp" and i.op_str.startswith("byte ptr [rdi") and i.op_str.endswith("], 0"):
            inner = i.op_str[len("byte ptr [rdi"):-len("], 0")]
            out.append(int(inner[3:], 16) if inner else 0)
    return out


def shape(code, base):
    return ["%s %s" % (i.mnemonic, "L" if i.mnemonic.startswith("j") else i.op_str) for i in insns(code, base)]


def callers(image):
    lo, hi = CALLER
    code = image.read(lo, hi - lo)
    return [lo + at for at in range(len(code) - 4)
            if code[at] == 0xE8 and lo + at + 5 + struct.unpack_from("<i", code, at + 1)[0] == START]


def facts(image, built):
    f = image.extent(START)
    target = image.read(START, f["end"] - START)
    t_shape, b_shape = shape(target, START), shape(built, 0)
    require(not any(s.startswith("call") for s in t_shape + b_shape), "Leaf expected: a call appeared")
    diff = [d for d in difflib.ndiff(t_shape, b_shape) if d[:1] in "+-"]
    tz, bz = zero_checked(target), zero_checked(built)
    require(set(tz) == WANT, "Target zero-checked bytes differ from the head-check model")
    require(set(bz) == WANT, "Built zero-checked bytes differ from the head-check model")
    return {
        "target": {"start": hex(START), "size": len(target), "lsda": f["lsda"]},
        "built_size": len(built),
        "byte_match": target == built,
        "callers": [hex(c) for c in callers(image)],
        "first_insn": {"target": t_shape[0], "built": b_shape[0]},
        "zero_checked_bytes": len(WANT),
        "zero_compares": {"target": len(tz), "built": len(bz)},
        "zero_check_order_equal": tz == bz,
        "compares_with_0x40": {"target": sum(s.endswith(", 0x40") for s in t_shape),
                                "built": sum(s.endswith(", 0x40") for s in b_shape)},
        "instructions": {"target": len(t_shape), "built": len(b_shape)},
        "shape_diff_lines": len(diff),
    }


def rebuild():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", "x86_64-unknown-linux-gnu",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml")], check=True, env=env)
        exe = Path(tmp) / "x86_64-unknown-linux-gnu/release/evm_head_check_38bee80"
        data = exe.read_bytes()
        syms = subprocess.run(["nm", "-S", str(exe)], check=True, capture_output=True, text=True).stdout
        line = [l for l in syms.splitlines() if NEEDLE in l]
        require(len(line) == 1, "head_check symbol not found once")
        va, size = (int(x, 16) for x in line[0].split()[:2])
        for s in sections(data):
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return data[at:at + size]
        raise ValueError("built symbol unmapped")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    built = rebuild() if args.rebuild else BUILT.read_bytes()
    if args.rebuild:
        print("rebuilt sha256", hashlib.sha256(built).hexdigest())
    print("built.bin sha256", hashlib.sha256(BUILT.read_bytes()).hexdigest())
    print(json.dumps(facts(image, built), indent=1))


if __name__ == "__main__":
    main()
