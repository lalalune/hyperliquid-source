"""Static evidence for the bridge2.rs:477 twin FDEs 0x5afedf0 / 0x5aff7c0 on node #115 (partial).

Reads the captured ELF only (never executes it). Writes or checks twins.json.
"""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, B, SIZE = 0x5afedf0, 0x5aff7c0, 2509
LOCATIONS = {"caller": 0x64bc8a8, "indexmap_get_mut": 0x649e930,
             "navigate_161": 0x64a2068, "navigate_534": 0x64a3718}
HASH_FN = 0x4ef4560


def loader(image):
    secs = {s["name"]: s for s in sections(image)}
    loads = []
    e_phoff, = struct.unpack_from("<Q", image, 0x20)
    e_phnum, = struct.unpack_from("<H", image, 0x38)
    for i in range(e_phnum):
        p_type, _, off, vaddr, _, filesz = struct.unpack_from("<IIQQQQ", image, e_phoff + 56 * i)
        if p_type == 1:
            loads.append((vaddr, off, filesz))

    def read(va, n):
        for vaddr, off, filesz in loads:
            if vaddr <= va < vaddr + filesz:
                require(n >= 0 and va + n <= vaddr + filesz, "read past load segment")
                return image[off + va - vaddr: off + va - vaddr + n]
        raise ValueError(hex(va))
    rel = secs[".rela.dyn"]
    relative = {}
    for va, info, add in struct.iter_unpack("<QQq", image[rel["offset"]:rel["offset"] + rel["size"]]):
        if info == 8:
            relative[va] = add
    return read, relative


def location(read, relative, va):
    ptr = relative[va]
    length, line, col = struct.unpack("<QII", read(va + 8, 16))
    return {"file": read(ptr, length).decode(), "line": line, "col": col}


def insns(read, start, size):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return list(md.disasm(read(start, size), start))


def twin_diff(read):
    ia, ib = insns(read, A, SIZE), insns(read, B, SIZE)
    require(len(ia) == len(ib), "instruction counts differ")
    pos_only, field, other = 0, [], []
    for x, y in zip(ia, ib):
        require(x.mnemonic == y.mnemonic and x.size == y.size, "shape differs at " + hex(x.address))
        if x.op_str == y.op_str:
            continue
        if "rip" in x.op_str or x.group(1) or x.group(2) or x.group(7):
            pos_only += 1
            continue
        da = [o.mem.disp for o in x.operands if o.type == 3]
        db = [o.mem.disp for o in y.operands if o.type == 3]
        ea = [o.imm for o in x.operands if o.type == 2]
        eb = [o.imm for o in y.operands if o.type == 2]
        if da and len(da) == len(db):
            field.append([hex(x.address - A), hex(da[0]), hex(db[0])])
        elif ea and len(ea) == len(eb):
            field.append([hex(x.address - A), hex(ea[0]), hex(eb[0])])
        else:
            other.append(hex(x.address - A))
    raw = sum(1 for p, q in zip(read(A, SIZE), read(B, SIZE)) if p != q)
    return dict(instructions=len(ia), differing_bytes=raw, position_only_insns=pos_only,
                ctx_field_offsets=field, unexplained=other)


def callees(read, start, size):
    out = []
    for i in insns(read, start, size):
        if i.mnemonic == "call" and i.operands[0].type == 2:
            out.append(hex(i.operands[0].imm))
    return out


def build(image):
    require(digest(image) == SHA, "artifact hash")
    fdes = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    require(fdes.get(A) == A + 0x9cd and fdes.get(B) == B + 0x9cd, "twin FDE extents")
    read, relative = loader(image)
    locs = {k: location(read, relative, v) for k, v in LOCATIONS.items()}
    hcalls = [i for i in insns(read, HASH_FN, fdes[HASH_FN] - HASH_FN) if i.mnemonic == "call"]
    return dict(sha256=SHA, twin_a=[hex(A), hex(A + SIZE)], twin_b=[hex(B), hex(B + SIZE)],
                fde_sizes=[fdes[A] - A, fdes[B] - B], twin=twin_diff(read), locations=locs,
                direct_callees_a=callees(read, A, SIZE), direct_callees_b=callees(read, B, SIZE),
                hash_fn=dict(va=hex(HASH_FN), size=fdes[HASH_FN] - HASH_FN, calls=len(hcalls)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    report = build(image)
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    out = HERE / "twins.json"
    if args.write:
        out.write_text(text)
    else:
        require(out.read_text() == text, "twins.json drift")
    t = report["twin"]
    print("twin instructions", t["instructions"], "differing bytes", t["differing_bytes"],
          "position-only", t["position_only_insns"], "ctx-field", len(t["ctx_field_offsets"]),
          "unexplained", len(t["unexplained"]))
    for k, v in report["locations"].items():
        print(k, v["file"], v["line"], v["col"])
    print("hash fn", report["hash_fn"])
    pairs = list(zip(report["direct_callees_a"], report["direct_callees_b"]))
    print("direct calls", len(pairs), "differing pairs", [p for p in pairs if p[0] != p[1]])


if __name__ == "__main__":
    main()
