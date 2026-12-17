"""Shape check of node 115 0x38bebf0, 651 B, the HyperEVM perp position read helper, against the linked
harness body built.bin. The linked body differs in call and rip displacements only. The byte-level,
relocation-qualified comparison of the post-ThinLTO object is qualify.py.

Static only: reads the authenticated 115 image and the committed build output (built.bin).
--rebuild rebuilds harness/ with cargo +1.95.0 and re-extracts the function before comparing.
"""
import argparse
import collections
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

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  #noqa: E402
from fde_extents import eh_frame_records  #noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x38bebf0
BUILT = PACKET / "built.bin"
NEEDLE = "20evm_position_38bebf08position"
CONSTANTS = (0xd1b71759, 0x510, 0x2710, 0x156, 0x1a2, 0x64, 0x100)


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


def insns(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = list(md.disasm(code, 0))
    require(sum(i.size for i in out) == len(code), "Code does not decode to its end")
    return out


def norm(i):
    if i.mnemonic == "call":
        return "call GOT" if i.op_str.startswith("qword ptr [rip") else "call L"
    if i.mnemonic.startswith("j"):
        return i.mnemonic + " L"
    return (i.mnemonic + " " + re.sub(r"rip [-+] 0x[0-9a-f]+", "rip + X", i.op_str)).strip()


def immediates(code):
    found = set()
    for i in insns(code):
        for tok in re.findall(r"0x[0-9a-f]+", i.op_str):
            found.add(int(tok, 16))
    return found


def facts(image, built):
    fde = image.extent(START)
    size = fde["end"] - fde["start"]
    target = image.read(START, size)
    t, b = [norm(i) for i in insns(target)], [norm(i) for i in insns(built)]
    diff = [d for d in difflib.unified_diff(t, b, n=0, lineterm="")
            if not d.startswith(("@@", "---", "+++"))]
    tc, bc = collections.Counter(x for x in t if x.startswith("call")), collections.Counter(x for x in b if x.startswith("call"))
    ti, bi = immediates(target), immediates(built)
    return {
        "target": {"start": hex(START), "size": size},
        "built_size": len(built),
        "byte_match": target == built,
        "instructions": {"target": len(t), "built": len(b)},
        "calls": {"target": dict(sorted(tc.items())), "built": dict(sorted(bc.items()))},
        "call_order_equal": [x for x in t if x.startswith("call")] == [x for x in b if x.startswith("call")],
        "constants_in_both": [hex(c) for c in CONSTANTS if c in ti and c in bi],
        "shape_diff": diff,
    }


def rebuild():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp)
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", "x86_64-unknown-linux-gnu",
                        "--manifest-path", str(PACKET / "harness/Cargo.toml")], check=True, env=env)
        exe = Path(tmp) / "x86_64-unknown-linux-gnu/release/evm_position_38bebf0"
        data = exe.read_bytes()
        syms = subprocess.run(["nm", "-S", str(exe)], check=True, capture_output=True, text=True).stdout
        line = [l for l in syms.splitlines() if NEEDLE in l]
        require(len(line) == 1, "position symbol not found once")
        va, size = (int(x, 16) for x in line[0].split()[:2])
        for s in sections(data):
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return data[at:at + size]
        raise ValueError("built symbol unmapped")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true", help="with --rebuild, store the rebuilt bytes as built.bin")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    built = rebuild() if args.rebuild else BUILT.read_bytes()
    if args.rebuild:
        print("rebuilt sha256", hashlib.sha256(built).hexdigest())
        if args.write:
            BUILT.write_bytes(built)
    print("built.bin sha256", hashlib.sha256(BUILT.read_bytes()).hexdigest())
    print(json.dumps(facts(image, built), indent=1))


if __name__ == "__main__":
    main()
