"""Static RE-004 comparison for the perp registration price record."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
from compare import ELFFile, c, extract, operands

VA, SIZE = 0x3c42660, 542
SLOTS = {0x64e6468: 0x421e9d0, 0x64df830: 0x1680c10, 0x64df848: 0x1681e40}
LOCATIONS = {0x64768a8: (163, 38), 0x6478258: (287, 28)}
DROP = 0x3d57b80
FIELDS = [
    (0x86, 9, "scaled", 0x64e6468, -4),
    (0xb4, 4, "drop_in_place", DROP, -4),
    (0x129, 4, "drop_in_place", DROP, -4),
    (0x207, 2, "anon", 0x64768a8, -4),
    (0x20d, 9, "unwrap_failed", 0x64df830, -4),
    (0x214, 2, "anon", 0x6478258, -4),
    (0x21a, 9, "panic_const_sub_overflow", 0x64df848, -4),
]


def load(directory):
    found = []
    for path in directory.glob("*.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                if section.name.startswith(".text._ZN5price6record17h"):
                    if not (not elf.get_section_by_name(".gcc_except_table." + section.name[6:])):
                        raise AssertionError()
                    found.append((section.name, *extract(elf, section.name)))
    item, = found
    return item


def measure(directory):
    image = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (c.sha(image) == c.DIGEST):
        raise AssertionError()
    print("RE-004 #3908 Linux x86-64 node #115", c.DIGEST)
    sections = {s["name"]: s for s in c.sections(image)}
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}

    def read(a, n):
        s, = [s for s in sections.values() if s["address"] and
              s["address"] <= a and a + n <= s["address"] + s["size"]]
        off = a - s["address"] + s["offset"]
        return image[off:off+n]

    rela = sections[".rela.dyn"]
    ptr = {}
    for pos, kind, dst in struct.iter_unpack("<QQq", read(rela["address"], rela["size"])):
        if pos in SLOTS or pos in LOCATIONS:
            if not (kind == 8 and pos not in ptr):
                raise AssertionError()
            ptr[pos] = dst
    for pos, dst in SLOTS.items():
        if not (ptr[pos] == dst and dst in fdes):
            raise AssertionError()
        print(hex(pos), "->", hex(dst))
    if not (DROP in fdes):
        raise AssertionError()
    locations = []
    for pos, coords in LOCATIONS.items():
        raw = read(pos, 24)
        _, length, line, column = struct.unpack("<QQII", raw)
        path = read(ptr[pos], length)
        if not ((line, column) == coords and path == b"l1/src/perp_meta.rs"):
            raise AssertionError()
        print(hex(pos), path.decode(), line, column)
        locations.append(dict(start=pos, raw=raw.hex(), path_va=ptr[pos], path=path.decode()))

    start, begin, stop = 0x3c42130, 0x3c42371, 0x3c423b1
    if not (start < begin < stop <= fdes[start]["end"]):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = {a: (m, op) for a, _, m, op in md.disasm_lite(read(start, stop-start), start)}
    if not (code[begin] == ("lea", "rdi, [rsp + 0xb0]")):
        raise AssertionError()
    if not (code[0x3c42379] == ("lea", "rsi, [rsp + 0x130]")):
        raise AssertionError()
    if not (code[0x3c42381] == ("mov", "rdx, rcx")):
        raise AssertionError()
    if not (code[0x3c42384] == ("call", hex(VA))):
        raise AssertionError()
    if not (code[0x3c42389] == ("cmp", "word ptr [rsp + 0xb0], 0x1a2")):
        raise AssertionError()
    if not (code[0x3c42393] == ("jne", "0x3c42526")):
        raise AssertionError()
    if not (code[0x3c42399] == ("movups", "xmm0, xmmword ptr [rsp + 0xb8]")):
        raise AssertionError()
    if not (code[0x3c423a1] == ("movups", "xmmword ptr [r14 + 8], xmm0")):
        raise AssertionError()
    caller = dict(fde=fdes[start], start=begin, raw=read(begin, stop-begin).hex())
    print("0x3c42384 result consumption", caller["raw"])

    main, alt = [load(directory / "first" / t) for t in ("0", "6")]
    if not ([main, alt] == [load(directory / "second" / t) for t in ("0", "6")]):
        raise AssertionError()
    if not (len(alt[1]) == 545):
        raise AssertionError()
    print("Rejected threshold 6:", len(alt[1]), "vs", SIZE)
    section, body, rel, frame, cie = main
    f = fdes[VA]
    if not (len(body) == f["end"] - VA == SIZE):
        raise AssertionError()
    target = read(VA, SIZE)
    if not (rel[1]["symbol"] == rel[2]["symbol"] and "L1Err" in rel[1]["symbol"]):
        raise AssertionError()
    placed = c.place(VA, body, rel, FIELDS, target)
    operands(VA, target, FIELDS)
    stats = c.compare(body, target, rel)
    if not (stats["relocation_qualified"] and stats["raw_equal_bytes"] == 516):
        raise AssertionError()
    linked, common = (c.frame(image, f[k]) for k in ("fde", "cie"))
    if not (f["fde"] + 8 + c.word(linked, 8) == VA and f["fde"] + 4 - c.word(linked, 4) == f["cie"]):
        raise AssertionError()
    if not (f["lsda"] is None and cie == common and frame[12:] == linked[12:]):
        raise AssertionError()
    if not (c.word(frame, 12) == SIZE):
        raise AssertionError()
    peers = [a for a, r in fdes.items() if r["end"] - a == SIZE]
    twins = [a for a in peers if c.compare(body, read(a, SIZE), rel)["relocation_qualified"]]
    if not (twins == [VA]):
        raise AssertionError()
    for i in range(SIZE + len(FIELDS)):
        damaged = bytearray(target)
        fields = FIELDS.copy()
        if i < SIZE:
            damaged[i] ^= 1
        else:
            j = i - SIZE
            off, k, role, dst, add = fields[j]
            fields[j] = (off, k, role, dst+1, add)
        try:
            c.place(VA, body, rel, fields, damaged)
        except AssertionError:
            continue
        raise ValueError(f"accepted mutation {i}")
    print(hex(VA), "516/542 raw, 7 placed, CFI checked, unique among", len(peers),
          "equal-size FDEs, 542 mutations and 7 shifts rejected")
    record = dict(symbol=section, start=VA, end=f["end"], fde=f, source_body_sha256=c.sha(body),
                  source_offset=0, target_body_sha256=c.sha(target), placed_sha256=placed,
                  target_hex=target.hex(), source_frame=frame.hex(), target_frame=linked.hex(),
                  source_cie=cie.hex(), target_cie=common.hex(), relocations=rel, placements=FIELDS,
                  comparison=stats, masked_matches=twins)
    return body, dict(target_sha256=c.DIGEST, records=[record], caller=caller, locations=locations,
                      helpers=[fdes[a] for a in [DROP, *SLOTS.values()]], slots=SLOTS,
                      negative=dict(threshold=6, source_hex=alt[1].hex(), relocations=alt[2]))
if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    blob, doc = measure(Path(sys.argv[1]))
    for filename, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[2:] == ["--generate"]:
            (HERE / filename).write_bytes(data)
        if not ((HERE / filename).read_bytes() == data):
            raise AssertionError()
        print(filename, c.sha(data))
