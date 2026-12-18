"""Compare whole objects and the branch graph. No credit for unequal extents."""
import json
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, "research/work-items/RE-007-node115-risk-question-entry")
import verify as elf

VA = 0x3d4e560
SCALE = 0x3c4b280
HERE = Path(__file__).resolve().parent


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(blob, size):
    need(len(blob) == size, "length")
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    rows = list(dis.disasm(blob, 0))
    need(sum(r.size for r in rows) == size, "decode")
    return rows


def compare(t, s, rel):
    a, b = decode(t, 927), decode(s, 921)
    need((len(a), len(b)) == (210, 208), "instruction counts")
    # The target spills the index across scale and division. Its offset
    # zeroing precedes division. The candidate zeroes after checking rdx.
    need([a[i].mnemonic+" "+a[i].op_str for i in (30, 36, 50)] ==
         ["mov qword ptr [rsp + 0x28], rdx", "xor ebp, ebp",
          "mov rdx, qword ptr [rsp + 0x28]"], "index spill and zero")
    need(b[43].mnemonic+" "+b[43].op_str == "xor eax, eax", "candidate zero")
    links = {r["offset"]: r for r in rel}
    left = [i for j, i in enumerate(a) if j not in (30, 36, 50)]
    right = [i for j, i in enumerate(b) if j != 43]
    mapping = {i.address: j.address for i, j in zip(left, right, strict=True)}
    fields, changes, edges = [], [], []
    for i, j in zip(left, right, strict=True):
        need(i.mnemonic == j.mnemonic, "opcode")
        if i.group(cs.CS_GRP_JUMP):
            dst = i.operands[0].imm
            need(mapping.get(dst) == j.operands[0].imm, "branch destination")
            edges.append((i.address, j.address, dst))
        elif j.address+j.size-4 in links:
            r = links[j.address+j.size-4]
            direct = i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
            kind = 4 if direct else 9 if i.mnemonic == "call" else 2
            need(r["kind"] == kind and r["addend"] == -4 and r["width"] == 4 and
                 i.bytes[:-4] == j.bytes[:-4] and j.bytes[-4:] == bytes(4), "RELA")
            fields.append((i.address+i.size-4, VA+i.address+i.size+struct.unpack("<i", i.bytes[-4:])[0]))
        elif i.bytes != j.bytes:
            need(i.address < 0x16b, "late difference")
            changes.append((i.address, i.op_str, j.address, j.op_str))
    need(len(fields) == len(rel) == 39, "relocation count")
    return fields, changes, edges


def main():
    target = elf.Target()
    need(target.fde_extent(VA) == 927 and target.fde_extent(SCALE) == 140, "FDE")
    for start, size, site in [(0x3c0c8b0, 4670, 0x3c0d3c8), (0x3c0e500, 4205, 0x3c0ed32)]:
        need(target.fde_extent(start) == size and start <= site < start+size and
             target.read(site, 5) == b"\xe8"+struct.pack("<i", VA-site-5), "caller")
    obj, second = [elf.functions((Path(p)/"fill.o").read_bytes()) for p in sys.argv[1:3]]
    need(obj == second, "two builds")
    s, rel = obj["accumulate"]
    t = target.read(VA, 927)
    print("node #115", elf.TARGET_SHA256)
    print("target", len(t), elf.sha(t), t.hex())
    print("object", len(s), elf.sha(s), s.hex())
    fields, changes, edges = compare(t, s, rel)
    print("paired branches", len(edges), edges)
    print("unresolved operand differences", len(changes))
    for row in changes:
        print(*row)
    expected = [SCALE, 0x64dfaf8]*2+[0x64768d8, 0x64df830]
    for loc in [0x6479c50, 0x6479c68, 0x6479cb0, 0x6479c80, 0x6479c98]:
        expected.extend([0x7bd58a, 0x6479d10, loc, 0x64df6a0])
        if loc == 0x6479c50:
            expected.extend([0x6479cc8, 0x64df830])
    expected.extend([0x3d57b80, 0x64df4c0]*4+[0x3d57b80, 0x63f0a50, 0x64df4c0])
    need([addr for off, addr in fields] == expected, "target operand sequence")
    dyn = target.secs[".rela.dyn"]
    ptr = {p: v for p, k, v in struct.iter_unpack("<QQq", elf.rodata(target, dyn["addr"], dyn["size"])) if k == 8}
    for slot, dest in [(0x64dfaf8, 0x63efec0), (0x64df830, 0x1680c10), (0x64df6a0, 0x1680c30),
                       (0x64df4c0, 0x1680cab), (0x6479d10, 0x3d57b80), (0x6479d28, 0x46ef6d0)]:
        need(ptr[slot] == dest, "dynamic pointer")
        print("RELATIVE", hex(slot), hex(dest))
    need(elf.rodata(target, 0x6479d18, 16) == struct.pack("<QQ", 112, 16), "vtable")
    need(elf.rodata(target, 0x7bd58a, 43) == b"called `Result::unwrap()` on an `Err` value", "panic")
    for idx, line in enumerate([995, 1003, 1015, 1023, 1031, 940]):
        loc = 0x6479c50+24*idx
        n, l, c = struct.unpack("<QII", elf.rodata(target, loc+8, 16))
        need(l == line and elf.rodata(target, ptr[loc], n) == b"l1/src/spot_clearinghouse/cl_trait.rs", "location")
        print(hex(loc), l, c)
    helper, hr = obj[rel[0]["symbol"].removeprefix(".text.")]
    census = Path("research/work-items/RE-001-node115-first-party-byte-census/bodies.bin").read_bytes()
    need(helper == census[120683:120823] and [r["offset"] for r in hr] == [130, 136], "scale reuse")
    captured = target.read(SCALE, 140)
    need(helper[:130] == captured[:130] and helper[134:136] == captured[134:136], "scale non-RELA")
    print("scale", elf.sha(helper), "132/132 outside", hr)
    for raw, original in [(t, True), (s, False)]:
        bad = [raw[:-1], raw+b"\0"]
        for left, right, dst in edges:
            off = left if original else right
            if raw[off] in (0xeb, 0xe9):
                continue
            changed = bytearray(raw)
            changed[off+(raw[off] == 15)] ^= 1
            bad.append(bytes(changed))
        for changed in bad:
            try:
                compare(changed if original else t, s if original else changed, rel)
            except ValueError:
                continue
            raise ValueError("accepted corrupt branch or length")
        print("rejected", len(bad), "controls on", len(raw))
    record = dict(target_sha256=elf.TARGET_SHA256, start=VA, end=VA+927, target_body_sha256=elf.sha(t),
                  source_body_sha256=elf.sha(s), source_length=len(s), symbol="accumulate",
                  object_rela=rel, target_operands=fields, scale_sha256=elf.sha(helper))
    for name, data in [("records.json", (json.dumps(record, indent=2)+"\n").encode()), ("bodies.bin", s)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(data)
        need((HERE/name).read_bytes() == data, name)
    print("extent mismatch, no aligned-byte credit")


if __name__ == "__main__":
    main()
