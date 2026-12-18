"""Check the key-width hypothesis at the three sequence-to-builder edges."""
import json
from pathlib import Path
import sys

import capstone
sys.path.insert(0, "research/work-items/RE-001-map-seq-37b4e20")
import census

require = census.require
HERE = census.HERE


def compare_loop(data, pc, stride):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(decoder.disasm(data, pc, count=11))
    expected = [
        "movdqu xmm0, xmmword ptr [rcx]",
        f"movdqu xmm1, xmmword ptr [rcx + {stride:#x}]",
        "pcmpeqb xmm1, xmm0",
        "movd xmm0, dword ptr [rcx + 0x10]",
        f"movd xmm2, dword ptr [rcx + {stride + 16:#x}]",
        f"add rcx, {stride:#x}",
        "pcmpeqb xmm2, xmm0",
        "pand xmm2, xmm1",
        "pmovmskb edx, xmm2",
        "cmp edx, 0xffff",
        f"jne {pc - 9:#x}",
    ]
    return [f"{i.mnemonic} {i.op_str}" for i in insns] == expected


def follow(directory, image, frames):
    objects = census.model.Objects(directory / "objects")
    functions = list(objects.functions())
    checks = {}
    for va, role in [(0x3CAA540, census.model.ROOT), (0x3CBD520, "build"),
                     (0x3CB8B40, "build"), (0x3CC50F0, "build")]:
        code = image.read(va, frames[va]["end"] - va, ".text")
        matches = [m for m in functions if m["role"] == role and census.model.same(m, code)]
        require(matches and all(m == matches[0] for m in matches), "ambiguous compiled body")
        m = matches[0]
        edges = census.model.match(m, code, va, image)
        require(edges, "unresolved binding")
        body = bytes.fromhex(m["body"])
        if role == census.model.ROOT:
            path = HERE.parent / "RE-001-map-reader-3caa540/bodies.bin"
            require(body == path.read_bytes() and ("MapVisitor::visit_seq", 0x37B4E20) in edges,
                    "41-byte reader")
        checks[va] = (census.digest(body), sum(x == y for x, y in zip(body, code)),
                      len(code), len(m["fields"]), [(r, hex(a)) for r, a in edges])
    return checks


def main(a, b):
    require(a.resolve() != b.resolve(), "distinct builds")
    image = census.model.Image()
    frames = {f["start"]: f for f in census.model.visitors.eh_frame_records(image.data)[1]}
    print("RE-001 #3906", census.model.SHA, "Capstone", capstone.__version__)
    body, rows = census.inspect(a, image, frames)
    require(census.inspect(b, image, frames) == (body, rows), "build drift")
    require(body == (HERE / "bodies.bin").read_bytes(), "visitor code drift")
    original = json.loads((HERE / "census.json").read_bytes())["records"]
    for row, old in zip(rows, original, strict=True):
        print(hex(row["start"]), row["symbol"])
        require("MapVisitor<[u8; 20: usize]," in row.pop("symbol"), "model key")
        old.pop("symbol")
        require(row == old, "relocation, unwind or body drift")
        entry = int(row["relocations"][3]["destination"], 16)
        end = frames[entry]["end"]
        pc = entry + 0x49
        require(pc + 47 <= end, "loop outside builder")
        loop = image.read(pc, 47, ".text")
        stride = row["stride"]
        require(compare_loop(loop, pc, stride), "key comparison")
        require(not compare_loop(loop, pc, stride + 1), "wrong stride accepted")
        altered = bytearray(loop)
        altered[22] ^= 1  # second short load's displacement
        require(not compare_loop(altered, pc, stride), "changed key tail accepted")
        print("builder", hex(entry), hex(end), "stride", stride, "loop", hex(pc), loop.hex())
    checks = follow(a, image, frames)
    require(follow(b, image, frames) == checks, "two-build helper drift")
    for va, values in checks.items():
        print(hex(va), *values)
    print("PASS two 20-byte-key builds, retained visitors and operands, 16+4 comparisons, six controls")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
