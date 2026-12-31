"""Compare the whole compiled accumulate body with the #115 FDE extent."""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, "research/work-items/RE-007-node115-risk-question-entry")
import verify as elf
sys.path.insert(0, "tools")
import byte_progress as bp

VA = 0x3d4e560
SCALE = 0x3c4b280
HERE = Path(__file__).resolve().parent


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def compare(t, s, rel):
    """Whole-body comparison. Returns every relocated operand's target address."""
    row = bp.compare(s, t, rel)
    need(row["relocation_qualified"], "non-relocation bytes differ")
    fields = []
    for r in rel:
        at = r["offset"]
        need(r["kind"] in (2, 4, 9) and r["addend"] == -4 and s[at:at+4] == bytes(4), "RELA")
        fields.append((at, VA+at+4+struct.unpack("<i", t[at:at+4])[0]))
    return fields, row


def operands(fields, rel):
    """Target operands must follow the compiler's order and share its symbols one to one."""
    names = {}
    for (at, addr), r in zip(fields, rel, strict=True):
        need(names.setdefault(r["symbol"], addr) == addr, "symbol alias")
    return [addr for _, addr in fields]


def main():
    target = elf.Target()
    need(target.fde_extent(VA) == 927 and target.fde_extent(SCALE) == 140, "FDE")
    for start, size, site in [(0x3c0c8b0, 4670, 0x3c0d3c8), (0x3c0e500, 4205, 0x3c0ed32)]:
        need(target.fde_extent(start) == size and start <= site < start+size and
             target.read(site, 5) == b"\xe8"+struct.pack("<i", VA-site-5), "caller")
    obj, second = [elf.functions((Path(p)/"fill.o").read_bytes()) for p in sys.argv[1:3]]
    need(obj["accumulate"] == second["accumulate"], "two builds")
    s, rel = obj["accumulate"]
    t = target.read(VA, 927)
    print("node #115", elf.TARGET_SHA256)
    print("target", len(t), elf.sha(t), t.hex())
    print("object", len(s), elf.sha(s), s.hex())
    fields, row = compare(t, s, rel)
    print("equal outside relocations", row["equal_non_relocation_bytes"], "of", row["non_relocation_bytes"],
          "relocation bytes", row["relocation_bytes"])
    expected = [SCALE, 0x64dfaf8]*2+[0x64768d8, 0x64df830]
    for loc in [0x6479c50, 0x6479c68, 0x6479cb0, 0x6479c80, 0x6479c98]:
        expected.extend([0x7bd58a, 0x6479d10, loc, 0x64df6a0])
        if loc == 0x6479c50:
            expected.extend([0x6479cc8, 0x64df830])
    expected.extend([0x3d57b80, 0x64df4c0]*4+[0x3d57b80, 0x63f0a50, 0x64df4c0])
    need(operands(fields, rel) == expected, "target operand sequence")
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
    masked = {r["offset"]+i for r in rel for i in range(4)}
    flips = 0
    for off in sorted(set(range(len(t)))-masked):
        for bit in range(8):
            bad = bytearray(t)
            bad[off] ^= 1 << bit
            need(not bp.compare(s, bytes(bad), rel)["relocation_qualified"], "accepted a flipped bit")
            flips += 1
    for bad in (t[:-1], t+b"\0"):
        try:
            compare(bad, s, rel)
        except ValueError:
            continue
        raise ValueError("accepted a changed extent")
    # A flipped relocated operand must leave the expected destination list.
    for off in sorted(masked):
        bad = bytearray(t)
        bad[off] ^= 1
        need([a for _, a in compare(bytes(bad), s, rel)[0]] != expected, "accepted a moved operand")
    print("rejected", flips, "single-bit flips,", len(masked), "operand changes and 2 extents")
    rows = [dict(r, symbol=r["symbol"], target=addr) for r, (_, addr) in zip(rel, fields, strict=True)]
    record = dict(target_sha256=elf.TARGET_SHA256, scale_sha256=elf.sha(helper), records=[dict(
        start=VA, end=VA+927, symbol="accumulate", target_body_sha256=elf.sha(t), source_offset=0,
        source_body_sha256=elf.sha(s), size=len(s), relocations=rows)])
    for name, data in [("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", s)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(data)
        need((HERE/name).read_bytes() == data, name)
    print("relocation qualified over the whole FDE")


if __name__ == "__main__":
    main()
